// CipherVault — C++ port. totp.cpp
#include "totp.hpp"
#include "audit.hpp"   // hmac_sha1 / to_hex / random via vault.hpp

#include "vault.hpp"

#include <openssl/crypto.h>

#include <cstdio>
#include <cstring>

namespace cv {

uint32_t hotp(const unsigned char* key, size_t key_len, uint64_t counter, int digits) {
    unsigned char msg[8];
    for (int i = 0; i < 8; ++i) msg[7 - i] = (unsigned char)((counter >> (8 * i)) & 0xff); // big-endian
    unsigned char h[20];
    if (!hmac_sha1(key, key_len, msg, sizeof msg, h)) return 0;
    int off = h[19] & 0x0f;                          // dynamic truncation, RFC 4226 §5.3
    uint32_t bin = (((uint32_t)h[off] & 0x7f) << 24) |
                   (((uint32_t)h[off + 1] & 0xff) << 16) |
                   (((uint32_t)h[off + 2] & 0xff) << 8) |
                   ((uint32_t)h[off + 3] & 0xff);
    uint32_t mod = 1;
    for (int i = 0; i < digits; ++i) mod *= 10;
    return bin % mod;
}

uint32_t totp_at(const unsigned char* key, size_t key_len, int64_t t, int digits) {
    uint64_t ctr = (t < 0) ? 0 : (uint64_t)(t / (int64_t)TOTP_STEP);
    return hotp(key, key_len, ctr, digits);
}

std::string totp_format(uint32_t code, int digits) {
    char b[16];
    std::snprintf(b, sizeof b, "%0*u", digits, code);
    return b;
}

static int b32val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a';
    if (c >= '2' && c <= '7') return c - '2' + 26;
    return -1;
}

bool base32_decode(const std::string& in, std::vector<unsigned char>& out) {
    out.clear();
    uint32_t buf = 0;
    int bits = 0;
    for (char c : in) {
        if (c == '=' || c == ' ' || c == '-' || c == '\t' || c == '\n' || c == '\r') continue;
        int v = b32val(c);
        if (v < 0) return false;
        buf = (buf << 5) | (uint32_t)v;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            out.push_back((unsigned char)((buf >> bits) & 0xff));
        }
    }
    // Leftover bits must be zero for a canonical encoding; be lenient and just drop them.
    return !out.empty();
}

std::string base32_encode(const unsigned char* data, size_t len) {
    static const char* A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    std::string o;
    uint32_t buf = 0;
    int bits = 0;
    for (size_t i = 0; i < len; ++i) {
        buf = (buf << 8) | data[i];
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            o.push_back(A[(buf >> bits) & 0x1f]);
        }
    }
    if (bits > 0) o.push_back(A[(buf << (5 - bits)) & 0x1f]);
    return o;
}

bool totp_verify(const std::vector<unsigned char>& key, const std::string& code,
                 int64_t t, int64_t& out_step) {
    if (key.empty()) return false;
    // Normalise: allow "123 456"; require exactly TOTP_DIGITS digits and nothing else.
    std::string d;
    for (char c : code) {
        if (c == ' ' || c == '\t' || c == '-') continue;
        if (c < '0' || c > '9') return false;
        d.push_back(c);
    }
    if ((int)d.size() != TOTP_DIGITS) return false;
    uint32_t want = 0;
    for (char c : d) want = want * 10 + (uint32_t)(c - '0');

    int64_t base = t / (int64_t)TOTP_STEP;
    int matched = 0;
    int64_t hit = -1;
    for (int skew = -1; skew <= 1; ++skew) {          // ±1 step per RFC 6238 §5.2
        int64_t step = base + skew;
        if (step < 0) continue;
        uint32_t got = hotp(key.data(), key.size(), (uint64_t)step, TOTP_DIGITS);
        int eq = (got == want) ? 1 : 0;
        matched += eq;
        if (eq) hit = step;
    }
    // Exactly one window step must match. Zero = wrong code; >1 is unreachable for distinct
    // counters but is treated as failure, never as success.
    if (matched == 1) { out_step = hit; return true; }
    return false;
}

std::string totp_new_secret() {
    unsigned char raw[20];                            // 160 bits, RFC 4226 recommended minimum
    if (!random_bytes(raw, sizeof raw)) return std::string();
    std::string s = base32_encode(raw, sizeof raw);
    OPENSSL_cleanse(raw, sizeof raw);
    return s;
}

} // namespace cv
