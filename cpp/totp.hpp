// CipherVault — C++ port. totp.hpp
// RFC 6238 TOTP (HMAC-SHA1, 30 s step, 6 digits) and RFC 4648 base32 (no padding in, lenient in).
// Hand-rolled on top of OpenSSL HMAC() — no extra dependencies, so the binary stays static and
// carries nothing but OpenSSL.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace cv {

constexpr uint32_t TOTP_STEP   = 30;
constexpr int      TOTP_DIGITS = 6;

// RFC 6238 HOTP at a given counter (RFC 4226 §5.3 dynamic truncation), modulo 10^digits.
uint32_t hotp(const unsigned char* key, size_t key_len, uint64_t counter, int digits);
// TOTP for unix time t (seconds).
uint32_t totp_at(const unsigned char* key, size_t key_len, int64_t t, int digits = TOTP_DIGITS);
// Zero-padded decimal string.
std::string totp_format(uint32_t code, int digits);

// RFC 4648 base32 alphabet A-Z2-7. Accepts lowercase, ignores '=' padding and spaces.
bool base32_decode(const std::string& in, std::vector<unsigned char>& out);
std::string base32_encode(const unsigned char* data, size_t len);

// Constant-time verification of a user-supplied code against time t, accepting the previous,
// current and next step (±1 step skew per RFC 6238 §5.2). On success, the matching step is
// returned in out_step so the caller can burn it (one-time use within the window).
bool totp_verify(const std::vector<unsigned char>& key, const std::string& code,
                 int64_t t, int64_t& out_step);

// A random base32 secret (160 bits = 32 chars), for enrol time.
std::string totp_new_secret();

} // namespace cv
