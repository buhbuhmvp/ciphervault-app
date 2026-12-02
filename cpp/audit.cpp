// CipherVault — C++ port. audit.cpp
// SHA-256 / HMAC via OpenSSL EVP. Hash-chained append-only audit log.
//
// Chain construction:  hash_n = SHA-256( hash_{n-1} raw 32 bytes || canonical_bytes(entry_n) )
// where canonical_bytes = "<seq>|<ts>|<event>|<method>|<detail>" with '|' and newlines
// percent-escaped inside fields, so no field can forge a separator.
// The stored prev_hash is hash_{n-1} and is re-checked against the previous entry's hash,
// which makes middle-entry deletion, reordering and field edits all detectable.
//
// This tool never truncates, rewrites or deletes audit lines. If the log fails to verify,
// appends are REFUSED (fail closed and in the open) rather than "repaired" over the evidence.
#include "audit.hpp"

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/crypto.h>

#include <cstdio>
#include <cstring>
#include <ctime>

namespace cv {

// ---- hashing ---------------------------------------------------------------

bool sha256_multi(const std::vector<std::pair<const unsigned char*, size_t>>& parts,
                  unsigned char out[32]) {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return false;
    bool ok = false;
    unsigned int len = 0;
    if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1) {
        ok = true;
        for (const auto& p : parts) {
            if (p.second && EVP_DigestUpdate(ctx, p.first, p.second) != 1) { ok = false; break; }
        }
        if (ok && EVP_DigestFinal_ex(ctx, out, &len) == 1 && len == 32) ok = true;
        else ok = false;
    }
    EVP_MD_CTX_free(ctx);
    return ok;
}

bool sha256_buf(const unsigned char* data, size_t len, unsigned char out[32]) {
    return sha256_multi({{data, len}}, out);
}

bool hmac_sha1(const unsigned char* key, size_t key_len,
               const unsigned char* msg, size_t msg_len,
               unsigned char out[20]) {
    unsigned int len = 0;
    unsigned char* r = HMAC(EVP_sha1(), key, (int)key_len, msg, msg_len, out, &len);
    return r != nullptr && len == 20;
}

bool hmac_sha256(const unsigned char* key, size_t key_len,
                 const unsigned char* msg, size_t msg_len,
                 unsigned char out[32]) {
    unsigned int len = 0;
    unsigned char* r = HMAC(EVP_sha256(), key, (int)key_len, msg, msg_len, out, &len);
    return r != nullptr && len == 32;
}

std::string to_hex(const unsigned char* data, size_t len) {
    static const char* H = "0123456789abcdef";
    std::string s;
    s.resize(len * 2);
    for (size_t i = 0; i < len; ++i) {
        s[2 * i]     = H[(data[i] >> 4) & 0xf];
        s[2 * i + 1] = H[data[i] & 0xf];
    }
    return s;
}

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool from_hex(const std::string& hex, std::vector<unsigned char>& out) {
    if (hex.size() % 2) return false;
    out.clear();
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        int hi = hexval(hex[i]), lo = hexval(hex[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back((unsigned char)((hi << 4) | lo));
    }
    return true;
}

bool ct_equal_32(const unsigned char a[32], const unsigned char b[32]) {
    return CRYPTO_memcmp(a, b, 32) == 0;
}

// ---- canonical encoding ----------------------------------------------------

static std::string esc(const std::string& s) {
    std::string o;
    for (unsigned char c : s) {
        if (c == '|' || c == '\n' || c == '\r' || c == '%') {
            char b[8]; std::snprintf(b, sizeof b, "%%%02x", c); o += b;
        } else if (c < 0x20) {
            char b[8]; std::snprintf(b, sizeof b, "%%%02x", c); o += b;
        } else {
            o.push_back((char)c);
        }
    }
    return o;
}

static std::string unesc(const std::string& s, bool& ok) {
    ok = true;
    std::string o;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%') {
            if (i + 2 >= s.size()) { ok = false; return o; }
            int hi = hexval(s[i + 1]), lo = hexval(s[i + 2]);
            if (hi < 0 || lo < 0) { ok = false; return o; }
            o.push_back((char)((hi << 4) | lo));
            i += 2;
        } else {
            o.push_back(s[i]);
        }
    }
    return o;
}

std::vector<unsigned char> audit_canonical(const unsigned char prev[32], const AuditEntry& e) {
    char n[64];
    std::snprintf(n, sizeof n, "%llu|%lld|", (unsigned long long)e.seq, (long long)e.ts);
    std::string c = n;
    c += esc(e.event) + "|" + esc(e.method) + "|" + esc(e.detail);
    std::vector<unsigned char> out;
    out.reserve(32 + c.size());
    out.insert(out.end(), prev, prev + 32);
    out.insert(out.end(), c.begin(), c.end());
    return out;
}

static std::string compute_hash(const unsigned char prev[32], const AuditEntry& e, bool& ok) {
    std::vector<unsigned char> msg = audit_canonical(prev, e);
    unsigned char d[32];
    ok = sha256_buf(msg.data(), msg.size(), d);
    OPENSSL_cleanse(msg.data(), msg.size());
    return ok ? to_hex(d, 32) : std::string();
}

// ---- serialization ---------------------------------------------------------

std::string audit_serialize(const std::vector<AuditEntry>& entries) {
    std::string o;
    for (const auto& e : entries) {
        char n[64];
        std::snprintf(n, sizeof n, "A|%llu|%lld|", (unsigned long long)e.seq, (long long)e.ts);
        o += n;
        o += esc(e.event) + "|" + esc(e.method) + "|" + esc(e.detail) + "|" + e.prev_hash + "|" + e.hash;
        o += "\n";
    }
    const char* head = entries.empty() ? "0000000000000000000000000000000000000000000000000000000000000000"
                                       : entries.back().hash.c_str();
    char t[160];
    std::snprintf(t, sizeof t, "T|%llu|%s\n", (unsigned long long)entries.size(), head);
    o += t;
    return o;
}

bool audit_parse(const std::string& text, std::vector<AuditEntry>& entries,
                 bool& have_tail, uint64_t& tail_count, std::string& tail_head) {
    entries.clear();
    have_tail = false;
    tail_count = 0;
    tail_head.clear();
    size_t start = 0;
    while (start < text.size()) {
        size_t nl = text.find('\n', start);
        std::string line = text.substr(start, (nl == std::string::npos ? text.size() : nl) - start);
        start = (nl == std::string::npos) ? text.size() : nl + 1;
        if (line.empty()) continue;
        std::vector<std::string> f;
        size_t p = 0;
        while (true) {
            size_t q = line.find('|', p);
            if (q == std::string::npos) { f.push_back(line.substr(p)); break; }
            f.push_back(line.substr(p, q - p));
            p = q + 1;
        }
        if (f.empty()) return false;
        if (f[0] == "A") {
            if (f.size() != 9) return false;
            AuditEntry e;
            char* end = nullptr;
            e.seq = strtoull(f[1].c_str(), &end, 10);
            if (!end || *end) return false;
            e.ts  = strtoll(f[2].c_str(), &end, 10);
            if (!end || *end) return false;
            bool ok1 = true, ok2 = true, ok3 = true;
            e.event  = unesc(f[3], ok1);
            e.method = unesc(f[4], ok2);
            e.detail = unesc(f[5], ok3);
            if (!ok1 || !ok2 || !ok3) return false;
            e.prev_hash = f[6];
            e.hash      = f[7];
            // f[8] is the trailing empty field from the final '|'
            if (!f[8].empty()) return false;
            if (e.prev_hash.size() != 64 || e.hash.size() != 64) return false;
            entries.push_back(e);
        } else if (f[0] == "T") {
            if (f.size() != 3) return false;
            char* end = nullptr;
            tail_count = strtoull(f[1].c_str(), &end, 10);
            if (!end || *end) return false;
            tail_head = f[2];
            if (tail_head.size() != 64) return false;
            have_tail = true;
        } else {
            return false;
        }
    }
    return true;
}

// ---- verification ----------------------------------------------------------

const char* audit_status_text(AuditStatus s) {
    switch (s) {
        case AuditStatus::Ok:           return "ok";
        case AuditStatus::ParseError:   return "malformed log line";
        case AuditStatus::BadGenesis:   return "first entry does not start from a zero genesis hash";
        case AuditStatus::SeqGap:       return "sequence gap (an entry was removed or reordered)";
        case AuditStatus::ChainBreak:   return "prev_hash does not match the previous entry (entry modified/reordered)";
        case AuditStatus::BadHash:      return "entry hash does not match its content (entry edited)";
        case AuditStatus::TailMissing:  return "tail line missing (log truncated)";
        case AuditStatus::TailMismatch: return "tail count/head does not match the entries present";
    }
    return "unknown";
}

AuditVerifyResult audit_verify(const std::vector<AuditEntry>& entries, bool have_tail,
                               uint64_t tail_count, const std::string& tail_head) {
    AuditVerifyResult r;
    unsigned char prev[32];
    std::memset(prev, 0, 32);
    for (size_t i = 0; i < entries.size(); ++i) {
        const AuditEntry& e = entries[i];
        r.bad_index = i;
        if (e.seq != (uint64_t)(i + 1)) { r.status = AuditStatus::SeqGap; r.count = i; return r; }
        if (e.prev_hash != to_hex(prev, 32)) { r.status = AuditStatus::ChainBreak; r.count = i; return r; }
        bool ok = false;
        std::string want = compute_hash(prev, e, ok);
        if (!ok) { r.status = AuditStatus::BadHash; r.count = i; return r; }
        if (want != e.hash) { r.status = AuditStatus::BadHash; r.count = i; return r; }
        std::vector<unsigned char> raw;
        if (!from_hex(e.hash, raw) || raw.size() != 32) { r.status = AuditStatus::ParseError; r.count = i; return r; }
        std::memcpy(prev, raw.data(), 32);
        r.count = i + 1;
    }
    r.bad_index = 0;
    if (!have_tail) { r.status = AuditStatus::TailMissing; return r; }
    if (tail_count != entries.size()) { r.status = AuditStatus::TailMismatch; return r; }
    if (tail_head != to_hex(prev, 32)) { r.status = AuditStatus::TailMismatch; return r; }
    r.status = AuditStatus::Ok;
    std::memcpy(r.chain.head, prev, 32);
    r.chain.next_seq = entries.size() + 1;
    return r;
}

// ---- file I/O --------------------------------------------------------------

std::string audit_path_for(const std::string& vault_path) {
    return vault_path + ".audit";
}

bool audit_read(const std::string& vault_path, std::vector<AuditEntry>& entries,
                bool& have_tail, uint64_t& tail_count, std::string& tail_head,
                AuditStatus& st) {
    std::string tpath = audit_path_for(vault_path);
    std::vector<unsigned char> raw;
    Err e = read_file(tpath, raw);
    if (e == Err::NotFound) {
        entries.clear(); have_tail = true; tail_count = 0;
        tail_head = std::string(64, '0');
        st = AuditStatus::Ok;
        return true;
    }
    if (e != Err::Ok) { st = AuditStatus::ParseError; return false; }
    std::string text((const char*)raw.data(), raw.size());
    if (!audit_parse(text, entries, have_tail, tail_count, tail_head)) {
        st = AuditStatus::ParseError;
        return false;
    }
    AuditVerifyResult v = audit_verify(entries, have_tail, tail_count, tail_head);
    st = v.status;
    return v.status == AuditStatus::Ok;
}

bool audit_append(const std::string& vault_path, const std::string& event,
                  const std::string& method, const std::string& detail, std::string& err) {
    std::vector<AuditEntry> entries;
    bool have_tail = false;
    uint64_t tail_count = 0;
    std::string tail_head;
    AuditStatus st = AuditStatus::Ok;
    if (!audit_read(vault_path, entries, have_tail, tail_count, tail_head, st)) {
        err = std::string("audit log at ") + audit_path_for(vault_path) +
              " does not verify (" + audit_status_text(st) +
              "); refusing to append, because writing over it would hide the evidence";
        return false;
    }
    AuditVerifyResult v = audit_verify(entries, have_tail, tail_count, tail_head);
    AuditEntry e;
    e.seq    = entries.size() + 1;
    e.ts     = (int64_t)::time(nullptr);
    e.event  = event;
    e.method = method;
    e.detail = detail;
    e.prev_hash = to_hex(v.chain.head, 32);
    bool ok = false;
    e.hash = compute_hash(v.chain.head, e, ok);
    if (!ok) { err = "sha256 failed"; return false; }
    entries.push_back(e);
    std::string text = audit_serialize(entries);
    Err we = write_atomic(audit_path_for(vault_path),
                          std::vector<unsigned char>(text.begin(), text.end()));
    if (we != Err::Ok) { err = "could not write audit log (I/O error)"; return false; }
    return true;
}

} // namespace cv
