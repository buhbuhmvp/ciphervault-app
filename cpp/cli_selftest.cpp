// CipherVault — C++ port. cli_selftest.cpp
// `cvault selftest`: real assertions against the real crypto and the real file format.
// Exit 0 = all PASS, 1 = any FAIL. Nothing here is mocked.
#include "vault.hpp"

#include <openssl/crypto.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <strings.h>
#include <string>
#include <vector>

#ifdef _WIN32
#include <direct.h>
#include <windows.h>
#define CV_GETCWD _getcwd
#define CV_CHDIR  _chdir
#define CV_MKDIR(p) _mkdir(p)
#define CV_RMDIR  _rmdir
#else
#include <unistd.h>
#include <sys/wait.h>
#define CV_GETCWD getcwd
#define CV_CHDIR  chdir
#define CV_MKDIR(p) mkdir(p, 0700)
#define CV_RMDIR  rmdir
#endif

namespace cv {

namespace {

int g_pass = 0, g_fail = 0;

void check(bool cond, const char* name, const std::string& detail = "") {
    if (cond) {
        ++g_pass;
        std::printf("PASS  %s%s%s\n", name, detail.empty() ? "" : " — ", detail.c_str());
    } else {
        ++g_fail;
        std::printf("FAIL  %s%s%s\n", name, detail.empty() ? "" : " — ", detail.c_str());
    }
}

// Hex dump of the first n bytes, for reporting what differed.
std::string hex(const unsigned char* p, size_t n) {
    static const char* D = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < n; ++i) { s.push_back(D[p[i] >> 4]); s.push_back(D[p[i] & 0xf]); }
    return s;
}

bool file_exists(const std::string& p) {
    std::FILE* f = std::fopen(p.c_str(), "rb");
    if (f) { std::fclose(f); return true; }
    return false;
}

std::string dirname(const std::string& p) {
    size_t k = p.find_last_of("\\/");
    return (k == std::string::npos) ? std::string(".") : p.substr(0, k);
}

std::string tmpdir() {
    // %TEMP% is always a native drive-letter path; cwd may be an MSYS "/f/..." form that
    // cmd.exe cannot use. Fall back to the exe's folder, never to ".".
    const char* t = std::getenv("TEMP");
    if (!t || !*t) t = std::getenv("TMP");
    std::string d;
    if (t && *t) {
        d = t;
    } else {
        char exebuf[MAX_PATH];
        DWORD n = GetModuleFileNameA(nullptr, exebuf, MAX_PATH);
        d = (n > 0 && n < MAX_PATH) ? dirname(std::string(exebuf, n)) : std::string(".");
    }
    for (char& c : d) if (c == '/') c = '\\';
    d += "\\cv_selftest_tmp";
    CV_MKDIR(d.c_str()); // ignore EEXIST
    return d;
}

// Deep-ish copy for tampering.
std::vector<unsigned char> dup(const std::vector<unsigned char>& b) { return b; }

// Absolute path of the running exe, so the selftest can re-exec itself for the crash test.
std::string self_path() {
#ifdef _WIN32
    char buf[4096];
    DWORD n = GetModuleFileNameA(nullptr, buf, (DWORD)sizeof buf);
    if (n > 0 && n < sizeof buf) return std::string(buf, n);
    return "ciphervault-cpp.exe";
#else
    char buf[4096];
    ssize_t n = readlink("/proc/self/exe", buf, sizeof buf - 1);
    return (n > 0) ? std::string(buf, (size_t)n) : std::string("ciphervault-cpp");
#endif
}

std::vector<unsigned char> sealed_for(const Vault& v, const std::string& pw) {
    std::vector<unsigned char> b;
    seal_vault(v, pw, b);
    return b;
}

// Run our own exe: args + stdout capture (stdout to a temp file), stderr discarded.
// Windows path uses CreateProcessA with an explicit environment block, because
// _popen() goes through cmd.exe and `VAR=value prog` prefix syntax is POSIX-only.
#ifdef _WIN32
int run_self_impl(const std::string& args, const std::vector<std::string>& env_set,
                  const std::string& stdin_path, std::string& out, int* out_status) {
    std::string dir = tmpdir();
    std::string outp = dir + "\\child.out";
    std::string errp = dir + "\\child.err";
    std::remove(outp.c_str());
    std::remove(errp.c_str());

    // Inherit our environment: set vars, spawn, restore afterwards.
    std::vector<std::pair<std::string, std::string>> saved;
    for (const auto& a : env_set) {
        size_t eq = a.find('=');
        std::string k = a.substr(0, eq), v = a.substr(eq + 1);
        const char* old = std::getenv(k.c_str());
        saved.push_back(std::make_pair(k, old ? std::string(old) : std::string("")));
        _putenv_s(k.c_str(), v.c_str());
    }

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof sa;
    sa.bInheritHandle = TRUE;
    HANDLE ho = CreateFileA(outp.c_str(), GENERIC_WRITE, FILE_SHARE_READ, &sa,
                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    HANDLE he = CreateFileA(errp.c_str(), GENERIC_WRITE, FILE_SHARE_READ, &sa,
                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    HANDLE hi = INVALID_HANDLE_VALUE;
    if (!stdin_path.empty()) {
        std::string sp = stdin_path;
        if (sp == "/dev/null") {
            hi = CreateFileA("NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                             OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        } else {
            hi = CreateFileA(sp.c_str(), GENERIC_READ, FILE_SHARE_READ, &sa,
                             OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        }
    }
    if (ho == INVALID_HANDLE_VALUE || he == INVALID_HANDLE_VALUE) {
        if (ho != INVALID_HANDLE_VALUE) CloseHandle(ho);
        if (he != INVALID_HANDLE_VALUE) CloseHandle(he);
        if (hi != INVALID_HANDLE_VALUE) CloseHandle(hi);
        for (const auto& kv : saved) _putenv_s(kv.first.c_str(), kv.second.c_str());
        out.clear();
        return -1;
    }

    std::string cmdline = "\"" + self_path() + "\" " + args;
    std::vector<char> cl(cmdline.begin(), cmdline.end());
    cl.push_back('\0');

    STARTUPINFOA si{};
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = ho;
    si.hStdError = he;
    si.hStdInput = (hi == INVALID_HANDLE_VALUE) ? GetStdHandle(STD_INPUT_HANDLE) : hi;

    PROCESS_INFORMATION pi{};
    BOOL ok = CreateProcessA(nullptr, cl.data(), nullptr, nullptr, TRUE, 0,
                             nullptr, nullptr, &si, &pi);
    for (const auto& kv : saved) _putenv_s(kv.first.c_str(), kv.second.c_str());
    CloseHandle(ho);
    CloseHandle(he);
    if (hi != INVALID_HANDLE_VALUE) CloseHandle(hi);
    if (!ok) { out.clear(); return -1; }

    WaitForSingleObject(pi.hProcess, 60000);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    out.clear();
    std::FILE* f = std::fopen(outp.c_str(), "rb");
    if (f) {
        char buf[512]; size_t got;
        while ((got = std::fread(buf, 1, sizeof buf, f)) > 0) out.append(buf, got);
        std::fclose(f);
    }
    std::remove(outp.c_str());
    std::remove(errp.c_str());
    if (out_status) *out_status = (int)code;
    return (int)code;
}
#else
int run_self_impl(const std::string& args, const std::vector<std::string>& env_set,
                  const std::string& stdin_path, std::string& out, int* out_status) {
    std::string p = self_path();
    std::string errp = tmpdir() + "/child.err";
    std::string cmd;
    for (const auto& a : env_set) cmd += a + " ";
    cmd += "\"" + p + "\" " + args;
    if (!stdin_path.empty()) cmd += " <\"" + stdin_path + "\"";
    cmd += " 2>\"" + errp + "\"";
    std::FILE* f = popen(cmd.c_str(), "r");
    out.clear();
    if (!f) return -1;
    char buf[512];
    size_t got;
    while ((got = std::fread(buf, 1, sizeof buf, f)) > 0) out.append(buf, got);
    int rc = pclose(f);
    std::remove(errp.c_str());
    int code = WIFEXITED(rc) ? WEXITSTATUS(rc) : 128;
    if (out_status) *out_status = code;
    return code;
}
#endif

int run_self(const std::string& args, const std::vector<std::string>& env_set, std::string& out) {
    return run_self_impl(args, env_set, "", out, nullptr);
}

Vault sample_vault() {
    Vault v;
    Entry a;
    a.name = "github"; a.username = "alice@example.com";
    a.password = "Tr0ub4dor&3-zx9QqLm"; a.url = "https://github.com"; a.notes = "2fa on";
    v.entries.push_back(a);
    Entry b;
    b.name = "mail"; b.username = "alice";
    b.password = "correct horse battery staple"; b.url = "https://mail.example.com";
    b.notes = "quoted \"text\" and unicode \xc3\xa9\xc3\xa8";
    v.entries.push_back(b);
    return v;
}

} // namespace

int selftest() {
    const std::string PASSWORD = "selftest master password #1";
    const std::string DIR = tmpdir();
    std::printf("CipherVault selftest (C++ port)\n");
    std::printf("  binary kdf: %s\n", kdf_supported(KDF_ARGON2ID)
                  ? "argon2id linked" : "pbkdf2-hmac-sha256 only (libargon2 not linked)");
    std::printf("  pbkdf2 iterations: %u\n", (unsigned)PBKDF2_ITERS);
    std::printf("  workdir: %s\n\n", DIR.c_str());

    // 1. raw AES-256-GCM round-trip
    {
        unsigned char key[32], nonce[NONCE_BYTES], tag[TAG_BYTES];
        bool rnd = random_bytes(key, 32) && random_bytes(nonce, NONCE_BYTES);
        std::string msg = "the quick brown fox jumps over the lazy dog";
        unsigned char aad[8] = {'A','A','D','-','T','E','S','T'};
        std::vector<unsigned char> ct, pt;
        bool enc = gcm_encrypt(key, nonce, NONCE_BYTES, aad, sizeof aad,
                               (const unsigned char*)msg.data(), msg.size(), ct, tag);
        bool dec = gcm_decrypt(key, nonce, NONCE_BYTES, aad, sizeof aad, ct.data(), ct.size(), tag, pt);
        check(rnd && enc && dec && pt.size() == msg.size() &&
              memcmp(pt.data(), msg.data(), msg.size()) == 0,
              "aes-256-gcm round-trip", "ct=" + std::to_string(ct.size()) + "B");
        // ciphertext must differ from plaintext
        check(memcmp(ct.data(), msg.data(), msg.size()) != 0, "ciphertext differs from plaintext");
        // flip one ciphertext bit => tag failure
        auto bad = ct; bad[3] ^= 0x01;
        std::vector<unsigned char> pt2;
        check(!gcm_decrypt(key, nonce, NONCE_BYTES, aad, sizeof aad, bad.data(), bad.size(), tag, pt2),
              "gcm rejects 1-bit ciphertext flip");
        // AAD is authenticated
        unsigned char aad2[8]; memcpy(aad2, aad, 8); aad2[0] ^= 0x80;
        check(!gcm_decrypt(key, nonce, NONCE_BYTES, aad2, sizeof aad2, ct.data(), ct.size(), tag, pt2),
              "gcm rejects modified AAD");
    }

    // 2. full vault round-trip
    Vault src = sample_vault();
    std::vector<unsigned char> sealed;
    Err e = seal_vault(src, PASSWORD, sealed);
    check(e == Err::Ok, "seal_vault succeeds", "bytes=" + std::to_string(sealed.size()));
    {
        Header h;
        Err he = parse_header(sealed, h);
        check(he == Err::Ok && sealed.size() == HEADER_BYTES + h.pt_len + TAG_BYTES,
              "file size == 51 + pt_len + 16", "pt_len=" + std::to_string(h.pt_len));
        check(h.kdf_id == KDF_PBKDF2 && h.cipher_id == CIPHER_AES256GCM,
              "header records kdf=2 (pbkdf2) cipher=1 (aes-256-gcm)");
    }

    Vault opened;
    e = open_vault(sealed, PASSWORD, opened);
    check(e == Err::Ok, "open_vault with correct password");
    check(opened.entries.size() == src.entries.size(), "entry count preserved");
    bool same = opened.entries.size() == src.entries.size();
    for (size_t i = 0; same && i < src.entries.size(); ++i) {
        same = opened.entries[i].name == src.entries[i].name &&
               opened.entries[i].username == src.entries[i].username &&
               opened.entries[i].password == src.entries[i].password &&
               opened.entries[i].url == src.entries[i].url &&
               opened.entries[i].notes == src.entries[i].notes;
    }
    check(same, "every field survives round-trip (incl. quotes/unicode)");
    check(vault_to_json(src) == vault_to_json(opened), "JSON plaintext identical after round-trip");

    // 3. wrong password fails cleanly (distinct error, no crash)
    Vault bad;
    e = open_vault(sealed, "definitely-not-the-password", bad);
    check(e == Err::WrongPassword, "wrong password -> GCM auth failure",
          std::string("err=") + err_text(e));
    check(bad.entries.empty(), "wrong password yields no partial plaintext");

    // 4. tampered ciphertext fails the tag
    {
        auto t = dup(sealed);
        t[HEADER_BYTES + 2] ^= 0xFF;
        Vault v2;
        Err r = open_vault(t, PASSWORD, v2);
        check(r == Err::WrongPassword, "tampered ciphertext rejected");
    }
    // 5. tampered tag
    {
        auto t = dup(sealed);
        t[t.size() - 1] ^= 0x01;
        Vault v2;
        check(open_vault(t, PASSWORD, v2) == Err::WrongPassword, "tampered GCM tag rejected");
    }
    // 6. header tamper: flip the kdf id byte (downgrade attempt)
    {
        auto t = dup(sealed);
        unsigned char orig_kdf = t[8];
        t[8] = (orig_kdf == KDF_ARGON2ID) ? (unsigned char)KDF_PBKDF2 : (unsigned char)KDF_ARGON2ID;
        Vault v2;
        Err r = open_vault(t, PASSWORD, v2);
        check(r != Err::Ok, "tampered kdf byte (downgrade) rejected",
              std::string("kdf ") + std::to_string(orig_kdf) + "->" + std::to_string(t[8]) +
              ", err=" + err_text(r));
    }
    // 6b. header tamper: flip a salt byte and the length field
    {
        auto t = dup(sealed); t[20] ^= 0x40;
        Vault v2; check(open_vault(t, PASSWORD, v2) != Err::Ok, "tampered salt byte rejected");
    }
    {
        auto t = dup(sealed);
        // length +1 makes the structure inconsistent: rejected as Corrupt before any decrypt
        uint32_t n = (uint32_t)t[47] | ((uint32_t)t[48] << 8) | ((uint32_t)t[49] << 16) | ((uint32_t)t[50] << 24);
        uint32_t m = n + 1;
        t[47] = (unsigned char)(m & 0xff); t[48] = (unsigned char)((m >> 8) & 0xff);
        t[49] = (unsigned char)((m >> 16) & 0xff); t[50] = (unsigned char)((m >> 24) & 0xff);
        Vault v2;
        Err r = open_vault(t, PASSWORD, v2);
        check(r != Err::Ok, "tampered length field rejected", std::string("err=") + err_text(r));
    }
    // 7. nonce (and salt) differ per save
    {
        std::vector<unsigned char> s2, s3;
        seal_vault(src, PASSWORD, s2);
        seal_vault(src, PASSWORD, s3);
        std::string n1 = hex(&sealed[35], NONCE_BYTES), n2 = hex(&s2[35], NONCE_BYTES),
                    n3 = hex(&s3[35], NONCE_BYTES);
        check(n1 != n2 && n2 != n3, "nonce differs per save", n1.substr(0, 8) + " / " + n2.substr(0, 8));
        std::string a1 = hex(&sealed[16], SALT_BYTES), a2 = hex(&s2[16], SALT_BYTES);
        check(a1 != a2, "salt differs per save");
        check(sealed != s2, "ciphertext differs per save (fresh nonce)");
        // both open
        Vault o2, o3;
        check(open_vault(s2, PASSWORD, o2) == Err::Ok && open_vault(s3, PASSWORD, o3) == Err::Ok,
              "both fresh seals open");
    }

    // 8. atomic save: file written, no .tmp left; simulated crash keeps original intact
    {
        std::string vp = DIR + "/atomic.cvault";
        std::remove(vp.c_str()); std::remove((vp + ".tmp").c_str());
        Err w = write_atomic(vp, sealed);
        check(w == Err::Ok, "write_atomic writes the vault");
        check(file_exists(vp), "vault file exists after atomic save");
        check(!file_exists(vp + ".tmp"), "no .tmp left behind after successful save");

        // Simulated crash: re-exec this binary as a child doing an `add` with the crash
        // point armed. The child writes <vault>.tmp, then _Exit(9) — before the rename.
        std::string child = DIR + "/crash-child.cvault";
        std::remove(child.c_str()); std::remove((child + ".tmp").c_str());
        Vault one; Entry en; en.name = "keep"; en.username = "u"; en.password = "fixture-not-secret-original";
        write_atomic(child, sealed_for(one, PASSWORD));

        std::vector<unsigned char> before, after;
        read_file(child, before);

        std::string cout_;
        int exit_code = run_self_impl("add \"" + child + "\" newentry",
                                      {"CIPHERV_PASSWORD=" + PASSWORD,
                                       "CIPHERV_CRASH_AFTER_TMP=1"},
                                      "/dev/null", cout_, nullptr);
        check(exit_code == 9, "child process crashed mid-save (exit 9)",
              "rc=" + std::to_string(exit_code));
        check(file_exists(child + ".tmp"), "orphaned .tmp exists after the crash");
        read_file(child, after);
        check(before == after && !before.empty(),
              "original vault byte-identical after crash (rename never happened)");
        Vault surv;
        check(open_vault(after, PASSWORD, surv) == Err::Ok && surv.find("keep") != nullptr &&
              surv.find("newentry") == nullptr,
              "original vault still opens and lacks the unsaved entry");
        std::remove((child + ".tmp").c_str());

        // Non-crash path leaves no .tmp
        std::string okp = DIR + "/ok-child.cvault";
        std::remove(okp.c_str());
        write_atomic(okp, before);
        check(!file_exists(okp + ".tmp"), "no .tmp after a clean save");
        std::remove(okp.c_str());
    }

    // 9. format rejection
    {
        Vault v2;
        std::vector<unsigned char> notvault = {'N','O','T','A','V','A','U','L','T',0,0,0,0};
        check(open_vault(notvault, PASSWORD, v2) == Err::NotAVault, "bad magic rejected");
        std::vector<unsigned char> trunc(sealed.begin(), sealed.begin() + 40);
        check(open_vault(trunc, PASSWORD, v2) == Err::Corrupt, "truncated file rejected");
    }

    // 10. CLI-level: `list` never prints a password; `export` requires --force
    {
        std::string vp = DIR + "/cli.cvault";
        std::remove(vp.c_str());
        write_atomic(vp, sealed);
        std::vector<std::string> env = {"CIPHERV_PASSWORD=" + PASSWORD};
        std::string secret = sample_vault().entries[0].password;

        std::string lout;
        int lrc = run_self("list \"" + vp + "\"", env, lout);
        check(lrc == 0 && lout.find("github") != std::string::npos &&
              lout.find("alice@example.com") != std::string::npos,
              "list shows names + usernames", "rc=" + std::to_string(lrc));
        check(lout.find(secret) == std::string::npos &&
              lout.find(sample_vault().entries[1].password) == std::string::npos,
              "list NEVER prints a password (stdout checked for both secrets)");

        std::string gout;
        int grc = run_self("get \"" + vp + "\" github", env, gout);
        // get prints exactly "password\n"
        check(grc == 0 && gout == secret + "\n", "get prints exactly the password",
              "rc=" + std::to_string(grc));

        std::string xp = DIR + "/exported.json";
        std::remove(xp.c_str());
        std::string xout;
        int xrc = run_self("export \"" + vp + "\" \"" + xp + "\"", env, xout);
        check(xrc != 0 && !file_exists(xp), "export without --force is refused",
              "rc=" + std::to_string(xrc));

        // plaintext leakage check on the on-disk bytes themselves
        std::string hdr_ascii((const char*)sealed.data(), HEADER_BYTES);
        check(hdr_ascii.find(secret) == std::string::npos, "plaintext absent from header region");
        check(hex(sealed.data(), HEADER_BYTES).find(
                  hex((const unsigned char*)secret.data(), secret.size())) == std::string::npos,
              "password bytes absent from header");
        std::remove(xp.c_str());
    }

    std::printf("\n%d passed, %d failed\n", g_pass, g_fail);
    // cleanup our workdir files
    std::remove((DIR + "/atomic.cvault").c_str());
    std::remove((DIR + "/cli.cvault").c_str());
    std::remove((DIR + "/crash-child.cvault").c_str());
    std::remove((DIR + "/crash-child.cvault.tmp").c_str());
    CV_RMDIR(DIR.c_str());
    return g_fail == 0 ? 0 : 1;
}

} // namespace cv
