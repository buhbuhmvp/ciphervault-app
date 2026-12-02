// CipherVault — C++ port. vault.cpp
// Vault format v1 (SPEC §3): header is AAD; tmp+fsync+rename save.
#include "vault.hpp"

#include <openssl/crypto.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <sys/stat.h>

#ifdef _WIN32
#include <windows.h>
#include <io.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

namespace cv {

static const char MAGIC[MAGIC_LEN] = {'C','I','P','H','E','R','V','1'};

const char* err_text(Err e) {
    switch (e) {
        case Err::Ok:             return "ok";
        case Err::NotFound:       return "vault file not found";
        case Err::NotAVault:      return "not a CipherVault file (bad magic)";
        case Err::WrongVersion:   return "unsupported vault version (expected magic CIPHERV1)";
        case Err::WrongPassword:  return "wrong master password or vault has been tampered with (GCM authentication failed)";
        case Err::Corrupt:        return "vault file is corrupt or truncated";
        case Err::UnsupportedKdf: return "vault uses a KDF this build cannot perform (argon2id not linked)";
        case Err::Io:             return "file I/O error";
    }
    return "unknown error";
}

// ---- in-memory vault -------------------------------------------------------

Entry* Vault::find(const std::string& name) {
    for (auto& e : entries) if (e.name == name) return &e;
    return nullptr;
}
const Entry* Vault::find(const std::string& name) const {
    for (auto& e : entries) if (e.name == name) return &e;
    return nullptr;
}
void Vault::other(const std::string& name, const Entry& src) {
    Entry e = src; e.name = name;
    if (Entry* ex = find(name)) { *ex = e; return; }
    entries.push_back(e);
}
bool Vault::remove(const std::string& name) {
    for (auto it = entries.begin(); it != entries.end(); ++it) {
        if (it->name == name) { entries.erase(it); return true; }
    }
    return false;
}

// ---- little-endian field packing -------------------------------------------

static uint16_t rd_u16(const unsigned char* p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static uint32_t rd_u32(const unsigned char* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void build_header_bytes(const Header& h, std::vector<unsigned char>& out) {
    out.assign(HEADER_BYTES, 0);
    std::memcpy(out.data(), MAGIC, MAGIC_LEN);
    out[8]  = h.kdf_id;
    out[9]  = h.cipher_id;
    // 10..11 kdf param (LE 16)
    out[10] = (unsigned char)(h.kdf_mem_kib & 0xff);
    out[11] = (unsigned char)((h.kdf_mem_kib >> 8) & 0xff);
    // 12..15 kdf iterations (LE 32)
    out[12] = (unsigned char)(h.kdf_iters & 0xff);
    out[13] = (unsigned char)((h.kdf_iters >> 8) & 0xff);
    out[14] = (unsigned char)((h.kdf_iters >> 16) & 0xff);
    out[15] = (unsigned char)((h.kdf_iters >> 24) & 0xff);
    // 16..31 salt
    std::memcpy(out.data() + 16, h.salt, SALT_BYTES);
    // 32 parallelism
    out[32] = h.parallelism;
    // 33..34 reserved = 0
    // 35..46 nonce
    std::memcpy(out.data() + 35, h.nonce, NONCE_BYTES);
    // 47..50 plaintext length (LE 32)
    out[47] = (unsigned char)(h.pt_len & 0xff);
    out[48] = (unsigned char)((h.pt_len >> 8) & 0xff);
    out[49] = (unsigned char)((h.pt_len >> 16) & 0xff);
    out[50] = (unsigned char)((h.pt_len >> 24) & 0xff);
}

Err parse_header(const std::vector<unsigned char>& b, Header& h) {
    // Magic/version first: a file that isn't ours is reported as such even if it's short.
    if (b.size() >= MAGIC_LEN && std::memcmp(b.data(), MAGIC, MAGIC_LEN) != 0) return Err::NotAVault;
    if (b.size() < HEADER_BYTES + TAG_BYTES) return Err::Corrupt;
    if (std::memcmp(b.data(), MAGIC, MAGIC_LEN) != 0) return Err::NotAVault;
    h.kdf_id      = b[8];
    h.cipher_id   = b[9];
    h.kdf_mem_kib = rd_u16(&b[10]);
    h.kdf_iters   = rd_u32(&b[12]);
    std::memcpy(h.salt, b.data() + 16, SALT_BYTES);
    h.parallelism = b[32];
    std::memcpy(h.nonce, b.data() + 35, NONCE_BYTES);
    h.pt_len      = rd_u32(&b[47]);
    if (h.cipher_id != CIPHER_AES256GCM) return Err::Corrupt;
    // structural sanity before we trust pt_len
    if ((size_t)h.pt_len + HEADER_BYTES + TAG_BYTES != b.size()) return Err::Corrupt;
    return Err::Ok;
}

static std::string json_escape(const std::string& s) {
    std::string o;
    o.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\n': o += "\\n"; break;
            case '\r': o += "\\r"; break;
            case '\t': o += "\\t"; break;
            case '\b': o += "\\b"; break;
            case '\f': o += "\\f"; break;
            default:
                if (c < 0x20) {
                    char buf[8]; std::snprintf(buf, sizeof buf, "\\u%04x", c); o += buf;
                } else {
                    o.push_back((char)c);
                }
        }
    }
    return o;
}

std::string vault_to_json(const Vault& v) {
    std::string o = "{\"version\":1,\"entries\":[";
    bool first = true;
    for (const auto& e : v.entries) {
        if (!first) o += ",";
        first = false;
        o += "{\"name\":\"" + json_escape(e.name) + "\"";
        o += ",\"username\":\"" + json_escape(e.username) + "\"";
        o += ",\"password\":\"" + json_escape(e.password) + "\"";
        o += ",\"url\":\"" + json_escape(e.url) + "\"";
        o += ",\"notes\":\"" + json_escape(e.notes) + "\"}";
    }
    o += "]}";
    return o;
}

// --- minimal JSON reader for the exact shape we write ------------------------
namespace {

struct P {
    const std::string& s;
    size_t i = 0;
    explicit P(const std::string& str) : s(str) {}
    void ws() { while (i < s.size() && (s[i]==' '||s[i]=='\t'||s[i]=='\n'||s[i]=='\r')) ++i; }
    bool ch(char c) { ws(); if (i < s.size() && s[i] == c) { ++i; return true; } return false; }
    bool str(std::string& out) {
        ws();
        if (i >= s.size() || s[i] != '"') return false;
        ++i; out.clear();
        while (i < s.size()) {
            char c = s[i++];
            if (c == '"') return true;
            if (c == '\\') {
                if (i >= s.size()) return false;
                char e = s[i++];
                switch (e) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        if (i + 4 > s.size()) return false;
                        unsigned cp = 0;
                        for (int k = 0; k < 4; ++k) {
                            char h = s[i++]; cp <<= 4;
                            if (h >= '0' && h <= '9') cp |= (unsigned)(h - '0');
                            else if (h >= 'a' && h <= 'f') cp |= (unsigned)(h - 'a' + 10);
                            else if (h >= 'A' && h <= 'F') cp |= (unsigned)(h - 'A' + 10);
                            else return false;
                        }
                        if (cp < 0x80) out.push_back((char)cp);
                        else if (cp < 0x800) {
                            out.push_back((char)(0xC0 | (cp >> 6)));
                            out.push_back((char)(0x80 | (cp & 0x3F)));
                        } else {
                            out.push_back((char)(0xE0 | (cp >> 12)));
                            out.push_back((char)(0x80 | ((cp >> 6) & 0x3F)));
                            out.push_back((char)(0x80 | (cp & 0x3F)));
                        }
                        break;
                    }
                    default: return false;
                }
            } else {
                out.push_back(c);
            }
        }
        return false;
    }
    bool num(int& out) {
        ws(); bool neg = false;
        if (i < s.size() && s[i] == '-') { neg = true; ++i; }
        if (i >= s.size() || !(s[i] >= '0' && s[i] <= '9')) return false;
        int v = 0;
        while (i < s.size() && s[i] >= '0' && s[i] <= '9') { v = v * 10 + (s[i] - '0'); ++i; }
        out = neg ? -v : v;
        return true;
    }
};

} // namespace

bool vault_from_json(const std::string& json, Vault& v) {
    P p(json);
    v.entries.clear();
    if (!p.ch('{')) return false;
    int version = 0;
    bool have_entries = false;
    while (true) {
        std::string key;
        p.ws();
        if (p.ch('}')) break;
        if (!p.str(key) || !p.ch(':')) return false;
        if (key == "version") {
            if (!p.num(version)) return false;
            if (version != 1) return false;
        } else if (key == "entries") {
            if (!p.ch('[')) return false;
            have_entries = true;
            p.ws();
            if (!p.ch(']')) {
                while (true) {
                    if (!p.ch('{')) return false;
                    Entry e;
                    while (true) {
                        p.ws();
                        if (p.ch('}')) break;
                        std::string k2, val;
                        if (!p.str(k2) || !p.ch(':')) return false;
                        if (!p.str(val)) return false;
                        if (k2 == "name") e.name = val;
                        else if (k2 == "username") e.username = val;
                        else if (k2 == "password") e.password = val;
                        else if (k2 == "url") e.url = val;
                        else if (k2 == "notes") e.notes = val;
                        if (!p.ch(',')) { if (!p.ch('}')) return false; break; }
                    }
                    if (e.name.empty()) return false;
                    v.entries.push_back(e);
                    if (!p.ch(',')) { if (!p.ch(']')) return false; break; }
                }
            }
        } else {
            // skip unknown scalar (string or number)
            std::string tmp; int n;
            p.ws();
            if (!(p.str(tmp) || p.num(n))) return false;
        }
        if (!p.ch(',')) { if (!p.ch('}')) return false; break; }
    }
    return have_entries && version == 1;
}

// ---- sealing ---------------------------------------------------------------

Err seal_vault(const Vault& v, const std::string& password,
               std::vector<unsigned char>& out) {
    std::string plain = vault_to_json(v);
    // CipherVault stores only JSON; keep NUL-free.
    Header h;
    h.kdf_id     = KDF_PBKDF2;
    h.kdf_mem_kib = PBKDF2_ITERS_K;
    h.kdf_iters  = 0;
    h.parallelism = 1;
    h.pt_len     = (uint32_t)plain.size();

    if (!random_bytes(h.salt, SALT_BYTES)) return Err::Io;
    if (!random_bytes(h.nonce, NONCE_BYTES)) return Err::Io;

    unsigned char key[32];
    if (!derive_key(h.kdf_id, password, h.salt, SALT_BYTES, h.kdf_mem_kib, h.kdf_iters,
                    h.parallelism, key)) {
        OPENSSL_cleanse(key, sizeof key);
        return Err::Io;
    }

    std::vector<unsigned char> hdr;
    build_header_bytes(h, hdr);

    std::vector<unsigned char> ct;
    unsigned char tag[TAG_BYTES];
    bool ok = gcm_encrypt(key, h.nonce, NONCE_BYTES,
                          hdr.data(), hdr.size(),
                          (const unsigned char*)plain.data(), plain.size(),
                          ct, tag);
    OPENSSL_cleanse(key, sizeof key);
    secure_wipe(plain);
    if (!ok) return Err::Io;

    out = hdr;
    out.insert(out.end(), ct.begin(), ct.end());
    out.insert(out.end(), tag, tag + TAG_BYTES);
    return Err::Ok;
}

Err open_vault(const std::vector<unsigned char>& bytes, const std::string& password,
               Vault& out) {
    Header h;
    Err e = parse_header(bytes, h);
    if (e != Err::Ok) return e;
    if (!kdf_supported(h.kdf_id)) return Err::UnsupportedKdf;

    unsigned char key[32];
    if (!derive_key(h.kdf_id, password, h.salt, SALT_BYTES, h.kdf_mem_kib, h.kdf_iters,
                    h.parallelism, key)) {
        OPENSSL_cleanse(key, sizeof key);
        return Err::Io;
    }

    std::vector<unsigned char> hdr(bytes.begin(), bytes.begin() + HEADER_BYTES);
    const unsigned char* ct = bytes.data() + HEADER_BYTES;
    const unsigned char* tag = bytes.data() + bytes.size() - TAG_BYTES;

    std::vector<unsigned char> pt;
    bool ok = gcm_decrypt(key, h.nonce, NONCE_BYTES, hdr.data(), hdr.size(),
                          ct, h.pt_len, tag, pt);
    OPENSSL_cleanse(key, sizeof key);
    if (!ok) return Err::WrongPassword;

    std::string js((const char*)pt.data(), pt.size());
    bool parsed = vault_from_json(js, out);
    secure_wipe(js);
    if (!parsed) { out.entries.clear(); return Err::Corrupt; }
    return Err::Ok;
}

// ---- file I/O --------------------------------------------------------------

Err read_file(const std::string& path, std::vector<unsigned char>& out) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return Err::NotFound;
    f.seekg(0, std::ios::end);
    std::streamoff n = f.tellg();
    f.seekg(0, std::ios::beg);
    if (n < 0) return Err::Io;
    out.assign((size_t)n, 0);
    if (n > 0) f.read((char*)out.data(), n);
    if (!f && !f.eof()) return Err::Io;
    return Err::Ok;
}

// SIGKILL-testable save: if the env var CIPHERV_CRASH_AFTER_TMP is set, the process
// aborts *after* the temp file is written but *before* the rename — used by selftest to
// prove an interrupted save leaves the original vault intact.
static void crash_point_after_tmp() {
    const char* v = std::getenv("CIPHERV_CRASH_AFTER_TMP");
    if (v && *v) {
        std::fprintf(stderr, "[selftest] simulated crash after temp write\n");
        std::fflush(stderr);
        std::_Exit(9);
    }
}

#ifdef _WIN32

// Convert UTF-8 -> wide for the Win32 API so paths with non-ASCII work.
static std::wstring wpath(const std::string& s) {
    if (s.empty()) return std::wstring();
    int need = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring w((size_t)need, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], need);
    return w;
}

// Atomic replace via MoveFileEx(MOVEFILE_REPLACE_EXISTING) — same guarantee as rename(),
// and it works on Windows where rename() fails if the target exists.
static bool replace_file(const std::wstring& from, const std::wstring& to) {
    return MoveFileExW(from.c_str(), to.c_str(),
                       MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
}

Err write_atomic(const std::string& path, const std::vector<unsigned char>& data) {
    std::string tmp = path + ".tmp";
    {
        std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
        if (!f) return Err::Io;
        if (!data.empty()) f.write((const char*)data.data(), (std::streamsize)data.size());
        f.flush();
        if (!f) { std::remove(tmp.c_str()); return Err::Io; }
    }
    // fsync the temp file through a handle opened just for FlushFileBuffers
    HANDLE h = CreateFileW(wpath(tmp).c_str(), GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) { std::remove(tmp.c_str()); return Err::Io; }
    BOOL flushed = FlushFileBuffers(h);
    CloseHandle(h);
    if (!flushed) { std::remove(tmp.c_str()); return Err::Io; }
    crash_point_after_tmp();
    if (!replace_file(wpath(tmp), wpath(path))) {
        std::remove(tmp.c_str());
        return Err::Io;
    }
    return Err::Ok;
}

#else

Err write_atomic(const std::string& path, const std::vector<unsigned char>& data) {
    std::string tmp = path + ".tmp";
    int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return Err::Io;
    size_t off = 0;
    while (off < data.size()) {
        ssize_t w = ::write(fd, data.data() + off, data.size() - off);
        if (w <= 0) { ::close(fd); ::unlink(tmp.c_str()); return Err::Io; }
        off += (size_t)w;
    }
    if (::fsync(fd) != 0) { ::close(fd); ::unlink(tmp.c_str()); return Err::Io; }
    if (::close(fd) != 0) { ::unlink(tmp.c_str()); return Err::Io; }
    crash_point_after_tmp();
    if (::rename(tmp.c_str(), path.c_str()) != 0) { ::unlink(tmp.c_str()); return Err::Io; }
    return Err::Ok;
}

#endif

} // namespace cv
