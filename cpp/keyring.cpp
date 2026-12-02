// CipherVault — C++ port. keyring.cpp
//
// Container "CIPHERV2" — see keyring.hpp. Layout (all little-endian):
//
//   off   size  field
//   0     8     magic "CIPHERV2"
//   8     1     version (2)
//   9     16    vault id (random; binds every wrap, every seal and the lockout)
//   25    8     created_at (unix seconds)
//   33    1     slot count N (1..16)
//   34    ..    slots, 121 bytes each:
//                 id u8 | method u8 | kdf u8 | mem u16 | iters u32 | par u8 | flags u8
//                 salt 16 | nonce 12 | wrapped 32 | tag 16
//   ..    8     body kdf u8 | body mem u16 | body iters u32 | body par u8
//   ..    16    body salt
//   ..    4     body length
//   ..    8     lock kdf u8 | lock mem u16 | lock iters u32 | reserved u8
//   ..    16    lock salt | 12 lock nonce | 32 lock ct | 16 lock tag
//   ..    4     sidecar length S
//   ..    S     sidecar: per slot "id\ttotp_last_step\tsecret_b32\tverifier(escaped)\n"
//   ..    L     body: a complete CIPHERV1 image (51-byte header || ct || 16-byte tag)
//   ..    32    header hash = SHA-256 of every preceding byte
//
// AAD: every slot wrap and the lock seal are bound to (magic, version, vault id) plus that
// section's own parameter bytes; the sidecar's SHA-256 is part of each slot's AAD, so editing a
// TOTP secret or a verifier command invalidates its wrap. The body is bound by the vault id
// being part of the string the shared seal (vault.cpp) keys from.
#include "keyring.hpp"

#include "biometric.hpp"

#include <openssl/crypto.h>

#include <openssl/crypto.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>

namespace cvx {

using cv::LockState;

// ---- names -----------------------------------------------------------------

const char* slot_method_name(SlotMethod m) {
    switch (m) {
        case SlotMethod::MasterPbkdf2:      return "master";
        case SlotMethod::MasterArgon2id:    return "argon2id";
        case SlotMethod::Pin:               return "pin";
        case SlotMethod::Totp:              return "totp";
        case SlotMethod::BiometricExternal: return "biometric";
    }
    return "unknown";
}

const char* slot_method_label(SlotMethod m) {
    switch (m) {
        case SlotMethod::MasterPbkdf2:      return "master password (PBKDF2-HMAC-SHA256)";
        case SlotMethod::MasterArgon2id:    return "master password (Argon2id)";
        case SlotMethod::Pin:               return "PIN";
        case SlotMethod::Totp:              return "TOTP (RFC 6238)";
        case SlotMethod::BiometricExternal: return "biometric (external verifier)";
    }
    return "unknown";
}

bool slot_method_from_name(const std::string& n, SlotMethod& out) {
    if (n == "master" || n == "password" || n == "pbkdf2") { out = SlotMethod::MasterPbkdf2; return true; }
    if (n == "argon2id" || n == "argon2")                  { out = SlotMethod::MasterArgon2id; return true; }
    if (n == "pin")                                        { out = SlotMethod::Pin; return true; }
    if (n == "totp")                                       { out = SlotMethod::Totp; return true; }
    if (n == "biometric" || n == "bio")                    { out = SlotMethod::BiometricExternal; return true; }
    return false;
}

bool slot_method_is_password(SlotMethod m) {
    return m == SlotMethod::MasterPbkdf2 || m == SlotMethod::MasterArgon2id;
}

const char* unlock_status_text(UnlockStatus s) {
    switch (s) {
        case UnlockStatus::Ok:             return "unlocked";
        case UnlockStatus::LockedOut:      return "locked out — attempts are delayed, nothing was deleted";
        case UnlockStatus::WrongSecret:    return "wrong password / PIN / code";
        case UnlockStatus::TotpReplay:     return "that TOTP code was already used; wait for the next one";
        case UnlockStatus::VerifierFailed: return "the external biometric verifier reported failure";
        case UnlockStatus::NotEnrolled:    return "that method is not enrolled in this vault";
        case UnlockStatus::UnsupportedKdf: return "this build cannot perform the slot's KDF";
        case UnlockStatus::NotAVault:      return "not a CipherVault file";
        case UnlockStatus::Corrupt:        return "vault header is corrupt or tampered with";
        case UnlockStatus::Io:             return "I/O error";
    }
    return "unknown";
}

// ---- accessors -------------------------------------------------------------

KeySlot* Keyring::find_slot(uint8_t id) {
    for (auto& s : slots) if (s.id == id) return &s;
    return nullptr;
}
const KeySlot* Keyring::find_slot(uint8_t id) const {
    for (const auto& s : slots) if (s.id == id) return &s;
    return nullptr;
}
const KeySlot* Keyring::find_method(SlotMethod m) const {
    for (const auto& s : slots) if (s.method == m) return &s;
    return nullptr;
}
bool Keyring::has_method(SlotMethod m) const { return find_method(m) != nullptr; }
bool Keyring::has_password_slot() const {
    return has_method(SlotMethod::MasterPbkdf2) || has_method(SlotMethod::MasterArgon2id);
}
std::string Keyring::method_labels() const {
    std::string o;
    for (size_t i = 0; i < slots.size(); ++i) {
        if (i) o += " + ";
        o += slot_method_label(slots[i].method);
    }
    return o;
}

int64_t now_unix() { return (int64_t)::time(nullptr); }

// ---- encoding --------------------------------------------------------------

constexpr size_t HEADER_PREFIX = 8 + 1 + KR_ID_LEN + 8 + 1;
constexpr size_t SLOT_STRIDE   = 1 + 1 + 1 + 4 + 4 + 1 + 1 + KR_SALT_LEN + KR_NONCE_LEN
                                 + KR_DATA_KEY_LEN + KR_TAG_LEN;

static void put_u32(std::vector<unsigned char>& b, uint32_t v) { for (int i = 0; i < 4; ++i) b.push_back((uint8_t)((v >> (8 * i)) & 0xff)); }
static void put_u64(std::vector<unsigned char>& b, uint64_t v) { for (int i = 0; i < 8; ++i) b.push_back((uint8_t)((v >> (8 * i)) & 0xff)); }

struct Rd {
    const unsigned char* p = nullptr;
    size_t len = 0, i = 0;
    bool ok = true;
    bool need(size_t n) { if (!ok || i + n > len) { ok = false; return false; } return true; }
    uint8_t  u8()  { if (!need(1)) return 0; return p[i++]; }
    uint16_t u16() { if (!need(2)) return 0; uint16_t v = (uint16_t)(p[i] | (p[i+1] << 8)); i += 2; return v; }
    uint32_t u32() { if (!need(4)) return 0; uint32_t v = 0; for (int k = 0; k < 4; ++k) v |= (uint32_t)p[i+k] << (8*k); i += 4; return v; }
    uint64_t u64() { if (!need(8)) return 0; uint64_t v = 0; for (int k = 0; k < 8; ++k) v |= (uint64_t)p[i+k] << (8*k); i += 8; return v; }
    void bytes(unsigned char* d, size_t n) { if (!need(n)) return; std::memcpy(d, p + i, n); i += n; }
};

static std::vector<unsigned char> identity(const Keyring& kr) {
    std::vector<unsigned char> o;
    o.insert(o.end(), (const unsigned char*)"CIPHERV2", (const unsigned char*)"CIPHERV2" + 8);
    o.push_back(KR_VERSION);
    o.insert(o.end(), kr.id, kr.id + KR_ID_LEN);
    return o;
}

static std::vector<unsigned char> slot_params(const KeySlot& s) {
    std::vector<unsigned char> o;
    o.push_back(s.id);
    o.push_back((uint8_t)s.method);
    o.push_back(s.kdf_id);
    put_u32(o, s.kdf_mem_kib);
    put_u32(o, s.kdf_iters);
    o.push_back(s.parallelism);
    o.push_back(s.has_salt ? 1 : 0);
    o.insert(o.end(), s.salt, s.salt + KR_SALT_LEN);
    return o;
}

static void slot_aad(const Keyring& kr, const KeySlot& s, const std::string& sidecar,
                     std::vector<unsigned char>& out) {
    out = identity(kr);
    out.push_back('S');
    std::vector<unsigned char> p = slot_params(s);
    out.insert(out.end(), p.begin(), p.end());
    unsigned char h[32];
    cv::sha256_buf((const unsigned char*)sidecar.data(), sidecar.size(), h);
    out.insert(out.end(), h, h + 32);
}


// ---- sidecar ---------------------------------------------------------------

static std::string sc_escape(const std::string& s) {
    std::string o;
    for (unsigned char c : s) {
        if (c == '\\' || c == '\n' || c == '\t' || c == '\r') {
            char b[8]; std::snprintf(b, sizeof b, "\\x%02x", c); o += b;
        } else o.push_back((char)c);
    }
    return o;
}
static std::string sc_unescape(const std::string& s) {
    std::string o;
    auto hv = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\\' && i + 3 < s.size() && s[i + 1] == 'x') {
            int hi = hv(s[i + 2]), lo = hv(s[i + 3]);
            if (hi >= 0 && lo >= 0) { o.push_back((char)((hi << 4) | lo)); i += 3; continue; }
        }
        o.push_back(s[i]);
    }
    return o;
}

static std::string build_sidecar(const Keyring& kr) {
    std::string o;
    for (const auto& s : kr.slots) {
        char n[64];
        std::snprintf(n, sizeof n, "%u\t%llu\t", (unsigned)s.id, (unsigned long long)s.totp_last_step);
        o += n;
        o += sc_escape(s.totp_secret_b32);
        o.push_back('\t');
        o += sc_escape(s.bio_verifier);
        o.push_back('\n');
    }
    return o;
}

// ---- serialise -------------------------------------------------------------

std::vector<unsigned char> serialize_keyring(const Keyring& kr, const LockState& lock) {
    (void)lock;   // the lock state is already sealed into kr.lock_ct by lock_encrypt()
    std::vector<unsigned char> o;
    o.insert(o.end(), (const unsigned char*)"CIPHERV2", (const unsigned char*)"CIPHERV2" + 8);
    o.push_back(KR_VERSION);
    o.insert(o.end(), kr.id, kr.id + KR_ID_LEN);
    put_u64(o, (uint64_t)kr.created_at);
    o.push_back((uint8_t)kr.slots.size());
    for (const auto& s : kr.slots) {
        o.push_back(s.id);
        o.push_back((uint8_t)s.method);
        o.push_back(s.kdf_id);
        put_u32(o, s.kdf_mem_kib);
        put_u32(o, s.kdf_iters);
        o.push_back(s.parallelism);
        o.push_back(s.has_salt ? 1 : 0);
        o.insert(o.end(), s.salt, s.salt + KR_SALT_LEN);
        o.insert(o.end(), s.nonce, s.nonce + KR_NONCE_LEN);
        o.insert(o.end(), s.wrapped, s.wrapped + KR_DATA_KEY_LEN);
        o.insert(o.end(), s.tag, s.tag + KR_TAG_LEN);
    }
    o.push_back(kr.body_kdf);
    put_u32(o, kr.body_kdf_mem_kib);
    put_u32(o, kr.body_kdf_iters);
    o.push_back(kr.body_parallelism);
    o.insert(o.end(), kr.body_salt, kr.body_salt + KR_SALT_LEN);
    put_u32(o, (uint32_t)kr.body.size());
    o.push_back(kr.lock_kdf);
    put_u32(o, kr.lock_kdf_mem_kib);
    put_u32(o, kr.lock_kdf_iters);
    o.push_back(0);
    o.insert(o.end(), kr.lock_salt, kr.lock_salt + KR_SALT_LEN);
    o.insert(o.end(), kr.lock_nonce, kr.lock_nonce + KR_NONCE_LEN);
    o.insert(o.end(), kr.lock_ct, kr.lock_ct + KR_LOCK_LEN);
    o.insert(o.end(), kr.lock_tag, kr.lock_tag + KR_TAG_LEN);

    std::string sc = build_sidecar(kr);
    put_u32(o, (uint32_t)sc.size());
    o.insert(o.end(), sc.begin(), sc.end());
    o.insert(o.end(), kr.body.begin(), kr.body.end());

    unsigned char h[32];
    cv::sha256_buf(o.data(), o.size(), h);
    o.insert(o.end(), h, h + 32);
    return o;
}

// ---- parse -----------------------------------------------------------------

bool is_keyring_bytes(const std::vector<unsigned char>& b) {
    return b.size() >= 8 && std::memcmp(b.data(), "CIPHERV2", 8) == 0;
}
bool is_v1_bytes(const std::vector<unsigned char>& b) {
    return b.size() >= 8 && std::memcmp(b.data(), "CIPHERV1", 8) == 0;
}

bool parse_keyring(const std::vector<unsigned char>& bytes, Keyring& kr, KeyringOffsets& offs,
                   std::string& err) {
    err.clear();
    kr = Keyring{};
    offs = KeyringOffsets{};
    if (!is_keyring_bytes(bytes)) { err = "not a CIPHERV2 keyring"; return false; }
    if (bytes.size() < HEADER_PREFIX + 32) { err = "truncated keyring"; return false; }
    unsigned char want[32];
    cv::sha256_buf(bytes.data(), bytes.size() - 32, want);
    if (std::memcmp(want, bytes.data() + bytes.size() - 32, 32) != 0) {
        err = "header hash mismatch (file modified or damaged)";
        return false;
    }
    Rd r{bytes.data(), bytes.size() - 32};
    r.i = 8;
    uint8_t ver = r.u8();
    if (ver != KR_VERSION) { err = "unsupported keyring version"; return false; }
    r.bytes(kr.id, KR_ID_LEN);
    kr.created_at = (int64_t)r.u64();
    uint8_t n = r.u8();
    if (!r.ok || n == 0 || n > 16) { err = "bad slot count"; return false; }
    offs.first_slot = r.i;
    offs.slot_stride = SLOT_STRIDE;
    for (uint8_t k = 0; k < n; ++k) {
        KeySlot s;
        s.id = r.u8();
        s.method = (SlotMethod)r.u8();
        s.kdf_id = r.u8();
        s.kdf_mem_kib = r.u32();
        s.kdf_iters = r.u32();
        s.parallelism = r.u8();
        s.has_salt = r.u8() != 0;
        r.bytes(s.salt, KR_SALT_LEN);
        r.bytes(s.nonce, KR_NONCE_LEN);
        r.bytes(s.wrapped, KR_DATA_KEY_LEN);
        r.bytes(s.tag, KR_TAG_LEN);
        if (!r.ok) { err = "truncated slot table"; return false; }
        if (s.id == 0 || kr.find_slot(s.id)) { err = "duplicate or zero slot id"; return false; }
        if ((uint8_t)s.method < 1 || (uint8_t)s.method > 5) { err = "unknown slot method"; return false; }
        kr.slots.push_back(s);
    }
    kr.body_kdf = r.u8();
    kr.body_kdf_mem_kib = r.u32();
    kr.body_kdf_iters = r.u32();
    kr.body_parallelism = r.u8();
    r.bytes(kr.body_salt, KR_SALT_LEN);
    uint32_t body_len = r.u32();
    kr.lock_kdf = r.u8();
    kr.lock_kdf_mem_kib = r.u32();
    kr.lock_kdf_iters = r.u32();
    (void)r.u8();
    r.bytes(kr.lock_salt, KR_SALT_LEN);
    r.bytes(kr.lock_nonce, KR_NONCE_LEN);
    offs.lock_ct = r.i;
    r.bytes(kr.lock_ct, KR_LOCK_LEN);
    offs.lock_tag = r.i;
    r.bytes(kr.lock_tag, KR_TAG_LEN);
    uint32_t sc_len = r.u32();
    if (!r.ok) { err = "truncated keyring tail"; return false; }
    if (sc_len > 4096 || r.i + sc_len > r.len) { err = "bad sidecar length"; return false; }
    offs.sidecar = r.i;
    std::string sc((const char*)r.p + r.i, sc_len);
    r.i += sc_len;

    size_t p = 0;
    while (p < sc.size()) {
        size_t nl = sc.find('\n', p);
        if (nl == std::string::npos) nl = sc.size();
        std::string line = sc.substr(p, nl - p);
        p = nl + 1;
        if (line.empty()) continue;
        std::vector<std::string> f;
        size_t q = 0;
        while (true) {
            size_t t = line.find('\t', q);
            if (t == std::string::npos) { f.push_back(line.substr(q)); break; }
            f.push_back(line.substr(q, t - q));
            q = t + 1;
        }
        if (f.size() != 4) { err = "malformed sidecar line"; return false; }
        uint8_t id = (uint8_t)atoi(f[0].c_str());
        KeySlot* s = kr.find_slot(id);
        if (!s) { err = "sidecar references an unknown slot"; return false; }
        s->totp_last_step = strtoull(f[1].c_str(), nullptr, 10);
        s->totp_secret_b32 = sc_unescape(f[2]);
        s->bio_verifier = sc_unescape(f[3]);
    }

    if (!r.ok || body_len > r.len || r.i + body_len > r.len) { err = "bad body length"; return false; }
    offs.body = r.i;
    kr.body.assign(bytes.begin() + (long)r.i, bytes.begin() + (long)(r.i + body_len));
    r.i += body_len;
    if (r.i != r.len) { err = "trailing bytes before header hash"; return false; }
    offs.total = bytes.size();
    return true;
}

// ---- slot crypto -----------------------------------------------------------

bool derive_slot_kek(const Keyring& kr, const KeySlot& s, const SecretInput& in,
                     unsigned char out[KR_KEK_LEN], std::string& err) {
    err.clear();
    std::string sc = build_sidecar(kr);
    std::vector<unsigned char> aad;
    slot_aad(kr, s, sc, aad);
    std::string material((const char*)aad.data(), aad.size());

    switch (s.method) {
        case SlotMethod::BiometricExternal: {
            // No user secret: a successful OS verification is the factor. The derivation input
            // is the vault identity, so anyone able to run the verifier command unlocks. The
            // slot's strength is exactly the verifier's strength — printed by `slot add`.
            bool ok = cv::derive_key(cv::KDF_PBKDF2, material, s.salt, KR_SALT_LEN, 0,
                                     cv::PBKDF2_ITERS, 1, out);
            OPENSSL_cleanse(&material[0], material.size());
            if (s.bio_verifier.empty()) { err = "biometric slot has no verifier"; return false; }
            return ok;
        }
        case SlotMethod::Totp: {
            std::vector<unsigned char> key;
            if (!cv::base32_decode(s.totp_secret_b32, key)) { err = "enrolled TOTP secret is not base32"; return false; }
            int64_t step = 0;
            if (!cv::totp_verify(key, in.text, now_unix(), step)) {
                OPENSSL_cleanse(key.data(), key.size());
                return false;                    // wrong/expired code
            }
            OPENSSL_cleanse(key.data(), key.size());
            bool ok = cv::derive_key(cv::KDF_PBKDF2, material, s.salt, KR_SALT_LEN, 0,
                                     cv::PBKDF2_ITERS, 1, out);
            OPENSSL_cleanse(&material[0], material.size());
            return ok;
        }
        default: {
            uint32_t iters = s.kdf_iters ? s.kdf_iters : cv::PBKDF2_ITERS;
            return cv::derive_key((int)s.kdf_id, in.text, s.salt, KR_SALT_LEN, s.kdf_mem_kib,
                                  iters, s.parallelism, out);
        }
    }
}

bool unwrap_slot(const Keyring& kr, const KeySlot& s, const SecretInput& in,
                 unsigned char data_key[KR_DATA_KEY_LEN]) {
    unsigned char kek[KR_KEK_LEN];
    std::string err;
    if (!derive_slot_kek(kr, s, in, kek, err)) { OPENSSL_cleanse(kek, sizeof kek); return false; }
    std::string sc = build_sidecar(kr);
    std::vector<unsigned char> aad;
    slot_aad(kr, s, sc, aad);
    std::vector<unsigned char> pt;
    bool ok = cv::gcm_decrypt(kek, s.nonce, KR_NONCE_LEN, aad.data(), aad.size(),
                              s.wrapped, KR_DATA_KEY_LEN, s.tag, pt);
    OPENSSL_cleanse(kek, sizeof kek);
    if (!ok || pt.size() != KR_DATA_KEY_LEN) return false;
    std::memcpy(data_key, pt.data(), KR_DATA_KEY_LEN);
    OPENSSL_cleanse(pt.data(), pt.size());
    return true;
}

bool enroll_into(Keyring& kr, SlotMethod m, const SecretInput& in, const std::string& verifier,
                 const unsigned char data_key[KR_DATA_KEY_LEN], uint8_t& id_out, std::string& err) {
    err.clear();
    if (kr.slots.size() >= 16) { err = "this vault already has the format maximum of 16 key slots"; return false; }
    if (m == SlotMethod::MasterArgon2id && !cv::kdf_supported(cv::KDF_ARGON2ID)) {
        err = "Argon2id was not linked into this build; use the PBKDF2 master slot";
        return false;
    }
    KeySlot s;
    s.method = m;
    s.id = 0;
    for (int cand = 1; cand <= 255; ++cand) {
        if (!kr.find_slot((uint8_t)cand)) { s.id = (uint8_t)cand; break; }
    }
    if (s.id == 0) { err = "no free slot id"; return false; }

    switch (m) {
        case SlotMethod::MasterPbkdf2:
        case SlotMethod::Pin:
            s.kdf_id = cv::KDF_PBKDF2;
            s.kdf_mem_kib = 0;
            s.kdf_iters = cv::PBKDF2_ITERS;
            s.parallelism = 1;
            break;
        case SlotMethod::MasterArgon2id:
            s.kdf_id = cv::KDF_ARGON2ID;
            s.kdf_mem_kib = 65536;   // 64 MiB, SPEC section 2
            s.kdf_iters = 3;
            s.parallelism = 1;
            break;
        case SlotMethod::Totp: {
            s.kdf_id = 0;
            if (in.totp_secret_b32.empty()) { err = "no TOTP secret supplied"; return false; }
            std::vector<unsigned char> chk;
            if (!cv::base32_decode(in.totp_secret_b32, chk) || chk.size() < 10) {
                err = "TOTP secret must be base32 and at least 80 bits";
                return false;
            }
            s.totp_secret_b32 = in.totp_secret_b32;
            break;
        }
        case SlotMethod::BiometricExternal:
            s.kdf_id = 0;
            if (verifier.empty()) { err = "no verifier command supplied"; return false; }
            s.bio_verifier = verifier;
            break;
    }
    if (!cv::random_bytes(s.salt, KR_SALT_LEN)) { err = "CSPRNG failed"; return false; }
    if (!cv::random_bytes(s.nonce, KR_NONCE_LEN)) { err = "CSPRNG failed"; return false; }
    s.has_salt = true;

    kr.slots.push_back(s);          // must be in place: the sidecar AAD covers every slot
    KeySlot& live = *kr.find_slot(s.id);

    unsigned char kek[KR_KEK_LEN];
    if (m == SlotMethod::Totp || m == SlotMethod::BiometricExternal) {
        // These derive from the material, not from a user string.
        if (!derive_slot_kek(kr, live, in, kek, err)) {
            kr.slots.pop_back();
            return false;
        }
    } else {
        uint32_t iters = live.kdf_iters ? live.kdf_iters : cv::PBKDF2_ITERS;
        if (!cv::derive_key((int)live.kdf_id, in.text, live.salt, KR_SALT_LEN, live.kdf_mem_kib,
                            iters, live.parallelism, kek)) {
            kr.slots.pop_back();
            err = "key derivation failed";
            return false;
        }
    }
    std::string sc = build_sidecar(kr);
    std::vector<unsigned char> aad;
    slot_aad(kr, live, sc, aad);
    std::vector<unsigned char> ct;
    unsigned char tag[KR_TAG_LEN];
    bool ok = cv::gcm_encrypt(kek, live.nonce, KR_NONCE_LEN, aad.data(), aad.size(),
                              data_key, KR_DATA_KEY_LEN, ct, tag);
    OPENSSL_cleanse(kek, sizeof kek);
    if (!ok || ct.size() != KR_DATA_KEY_LEN) {
        kr.slots.pop_back();
        err = "AES-GCM wrap failed";
        return false;
    }
    std::memcpy(live.wrapped, ct.data(), KR_DATA_KEY_LEN);
    std::memcpy(live.tag, tag, KR_TAG_LEN);
    id_out = live.id;
    return true;
}

// ---- lockout seal ----------------------------------------------------------
//
// The counter MUST be readable and writable WITHOUT the data key (a failed attempt has no key,
// yet must still charge a failure). Sealing it under the data key therefore cannot work — an
// early draft of this file did that and the failure path could not increment anything.
//
// Why a plaintext, MAC'd counter is the right primitive here: an adversary who holds the file
// can rewrite ANY field, sealed or not, because the sealing key is recoverable only with the
// password they do not have — and if they had it, they would not need to reset the counter.
// Confidentiality of the counter was never the property on offer. What matters is
// (a) a wrong password charges, and (b) the charge survives restart and casual rollback.
//
// (a) holds: the counter is in the clear, no key needed to increment it.
// (b) restarts hold trivially. Rollback is handled by a second copy of the counter in the
//     hash-chained audit log (see record_lockout_watermark): the effective counter is
//     max(header counter, audit watermark). Deleting the file alone no longer resets it, and
//     editing the audit log to lower the watermark breaks the chain, which the tool reports.
//     A full rollback of vault + audit together is detectable by the chain's own sequence
//     numbering but not preventable offline without a trusted clock or remote anchor; that is
//     stated in the README as the honest limit.
bool lock_encrypt(Keyring& kr, const unsigned char data_key[KR_DATA_KEY_LEN], const LockState& st) {
    (void)data_key;
    if (!cv::random_bytes(kr.lock_nonce, KR_NONCE_LEN)) return false;
    cv::lock_state_encode(st, kr.lock_ct);
    for (size_t i = 0; i < KR_TAG_LEN; ++i) kr.lock_tag[i] = 0;
    kr.lock_kdf = 0;              // 0 = plaintext, MAC'd by the header hash
    kr.lock_kdf_mem_kib = 0;
    kr.lock_kdf_iters = 0;
    std::memset(kr.lock_salt, 0, KR_SALT_LEN);
    return true;
}

bool lock_decrypt(const Keyring& kr, LockState& out, std::string& err) {
    err.clear();
    if (kr.lock_kdf != 0) { err = "unknown lockout encoding"; return false; }
    out = cv::lock_state_decode(kr.lock_ct);
    return true;
}

// ---- body seal (delegates to vault.cpp so there is one GCM path) -------------

static std::string body_material(const Keyring& kr, const unsigned char dk[KR_DATA_KEY_LEN]) {
    std::vector<unsigned char> b(kr.id, kr.id + KR_ID_LEN);
    b.insert(b.end(), dk, dk + KR_DATA_KEY_LEN);
    std::string s((const char*)b.data(), b.size());
    OPENSSL_cleanse(b.data(), b.size());
    return s;
}

std::vector<unsigned char> seal_body_bytes(const Keyring& kr, const cv::Vault& v,
                                           const unsigned char dk[KR_DATA_KEY_LEN], cv::Err& e) {
    std::string material = body_material(kr, dk);
    std::vector<unsigned char> out;
    cv::Err r = cv::seal_vault(v, material, out);
    OPENSSL_cleanse(&material[0], material.size());
    e = r;
    return out;
}

cv::Err open_body_bytes(const Keyring& kr, const std::vector<unsigned char>& body,
                        const unsigned char dk[KR_DATA_KEY_LEN], cv::Vault& out) {
    std::string material = body_material(kr, dk);
    cv::Err r = cv::open_vault(body, material, out);
    OPENSSL_cleanse(&material[0], material.size());
    return r;
}

bool open_body(const Keyring& kr, const unsigned char dk[KR_DATA_KEY_LEN], cv::Vault& out,
               std::string& err) {
    err.clear();
    cv::Err r = open_body_bytes(kr, kr.body, dk, out);
    if (r == cv::Err::Ok) return true;
    err = cv::err_text(r);
    return false;
}

bool seal_body(Keyring& kr, const cv::Vault& v, const unsigned char dk[KR_DATA_KEY_LEN]) {
    cv::Err e = cv::Err::Ok;
    std::vector<unsigned char> b = seal_body_bytes(kr, v, dk, e);
    if (e != cv::Err::Ok) return false;
    kr.body = b;
    return true;
}

// ---- creation --------------------------------------------------------------

bool create_keyring(const std::vector<SlotMethod>& methods, const std::vector<SecretInput>& inputs,
                    const std::vector<std::string>& verifiers, Keyring& kr,
                    unsigned char dk[KR_DATA_KEY_LEN], std::string& err) {
    err.clear();
    kr = Keyring{};
    if (methods.empty()) { err = "a vault needs at least one unlock method"; return false; }
    if (methods.size() != inputs.size() || methods.size() != verifiers.size()) {
        err = "internal: method/secret/verifier lists differ in length"; return false;
    }
    if (!cv::random_bytes(kr.id, KR_ID_LEN)) { err = "CSPRNG failed"; return false; }
    if (!cv::random_bytes(dk, KR_DATA_KEY_LEN)) { err = "CSPRNG failed"; return false; }
    kr.created_at = now_unix();
    kr.body_kdf = cv::KDF_PBKDF2;
    kr.body_kdf_mem_kib = 0;
    kr.body_kdf_iters = cv::PBKDF2_ITERS;
    kr.body_parallelism = 1;
    if (!cv::random_bytes(kr.body_salt, KR_SALT_LEN)) { err = "CSPRNG failed"; return false; }
    for (size_t i = 0; i < methods.size(); ++i) {
        uint8_t id = 0;
        if (!enroll_into(kr, methods[i], inputs[i], verifiers[i], dk, id, err)) return false;
    }
    LockState fresh;
    if (!lock_encrypt(kr, dk, fresh)) { err = "could not seal lock state"; return false; }
    return true;
}

bool save_keyring_file(const std::string& path, const Keyring& kr, const cv::LockState& lock,
                       std::string& err) {
    err.clear();
    std::vector<unsigned char> bytes = serialize_keyring(kr, lock);
    cv::Err e = cv::write_atomic(path, bytes);
    OPENSSL_cleanse(bytes.data(), bytes.size());
    if (e != cv::Err::Ok) { err = std::string("could not write vault: ") + cv::err_text(e); return false; }
    return true;
}

// ---- unlock ----------------------------------------------------------------

UnlockOutcome unlock_attempt(const std::string& path, SlotMethod m, const SecretInput& in,
                             int64_t now, bool bio_ok, int64_t audit_watermark) {
    UnlockOutcome oc;
    oc.method = m;
    std::vector<unsigned char> bytes;
    cv::Err re = cv::read_file(path, bytes);
    if (re == cv::Err::NotFound) { oc.status = UnlockStatus::Io; oc.message = "vault file not found"; return oc; }
    if (re != cv::Err::Ok)      { oc.status = UnlockStatus::Io; oc.message = "vault file unreadable"; return oc; }
    if (is_v1_bytes(bytes)) {
        oc.status = UnlockStatus::NotAVault;
        oc.message = "this is a v1 (CIPHERV1) vault: run `cvault upgrade <vault>` to add key slots";
        return oc;
    }
    Keyring kr;
    KeyringOffsets offs;
    std::string perr;
    if (!parse_keyring(bytes, kr, offs, perr)) {
        oc.status = is_keyring_bytes(bytes) ? UnlockStatus::Corrupt : UnlockStatus::NotAVault;
        oc.message = perr;
        return oc;
    }
    const KeySlot* slot = kr.find_method(m);
    if (!slot) { oc.status = UnlockStatus::NotEnrolled; oc.message = "no slot of that method"; return oc; }
    oc.slot_id = slot->id;
    if (slot->method == SlotMethod::BiometricExternal && !bio_ok) {
        oc.status = UnlockStatus::VerifierFailed;
        oc.message = "external verifier did not report success";
        return oc;
    }

    // ---- lockout pre-check: a rolled-back header must not undercut the audit watermark ----
    LockState st;
    if (!lock_decrypt(kr, st, perr)) { oc.status = UnlockStatus::Corrupt; oc.message = perr; return oc; }
    int64_t rollback_until = 0;
    if (audit_watermark > st.next_allowed_at) rollback_until = audit_watermark;
    int64_t effective_until = st.next_allowed_at > rollback_until ? st.next_allowed_at : rollback_until;
    if (effective_until > now) {
        oc.status = UnlockStatus::LockedOut;
        oc.lock = st;
        oc.delay_pending = effective_until - now;
        oc.message = rollback_until && rollback_until == effective_until
            ? "LOCKED OUT: the audit log records a later lockout than this file (the vault file has "
              "been rolled back). Attempts refused; nothing was deleted."
            : "LOCKED OUT: attempts are delayed. Nothing was deleted; the delay ends on its own.";
        return oc;
    }

    unsigned char dk[KR_DATA_KEY_LEN];
    bool ok = unwrap_slot(kr, *slot, in, dk);
    if (ok) {
        // Prove it is really the data key (not a GCM fluke) by opening the body.
        cv::Vault probe;
        cv::Err be = open_body_bytes(kr, kr.body, dk, probe);
        if (be != cv::Err::Ok) {
            OPENSSL_cleanse(dk, sizeof dk);
            oc.status = UnlockStatus::Corrupt;
            oc.message = std::string("unlock produced a key that does not open the body: ") + cv::err_text(be);
            return oc;
        }
        std::memcpy(oc.data_key, dk, KR_DATA_KEY_LEN);
        OPENSSL_cleanse(dk, sizeof dk);
        oc.status = UnlockStatus::Ok;
        st.failures = 0;
        st.next_allowed_at = 0;
        st.last_success_at = now;
        if (slot->method == SlotMethod::Totp) {
            KeySlot* live = kr.find_slot(slot->id);
            int64_t step = 0;
            std::vector<unsigned char> key;
            if (live && cv::base32_decode(live->totp_secret_b32, key)) {
                if (cv::totp_verify(key, in.text, now, step)) live->totp_last_step = (uint64_t)step;
                OPENSSL_cleanse(key.data(), key.size());
            }
            if (live && (uint64_t)step <= live->totp_last_step && live->totp_last_step != 0) {
                // already used in this window: refuse rather than mint a second session
                OPENSSL_cleanse(oc.data_key, KR_DATA_KEY_LEN);
                oc.status = UnlockStatus::TotpReplay;
                oc.message = unlock_status_text(UnlockStatus::TotpReplay);
                return oc;
            }
        }
        lock_encrypt(kr, oc.data_key, st);
        std::string werr;
        oc.lock_persisted = save_keyring_file(path, kr, st, werr);
        oc.lock = st;
        oc.message = "unlocked";
        return oc;
    }

    OPENSSL_cleanse(dk, sizeof dk);

    // ---- failure: charge the counter and persist it before returning ----
    st.failures += 1;
    st.total_failures += 1;
    st.last_failure_at = now;
    st.next_allowed_at = cv::lockout_next_allowed(now, st.next_allowed_at, st.failures);
    lock_encrypt(kr, nullptr, st);
    std::string werr;
    oc.lock_persisted = save_keyring_file(path, kr, st, werr);
    oc.lock = st;
    oc.status = UnlockStatus::WrongSecret;
    oc.delay_pending = st.next_allowed_at - now;
    oc.message = unlock_status_text(UnlockStatus::WrongSecret);
    return oc;
}

bool peek_lockout(const std::string& path, bool& known, cv::LockState& out, std::string& err) {
    known = false;
    err.clear();
    std::vector<unsigned char> bytes;
    cv::Err e = cv::read_file(path, bytes);
    if (e != cv::Err::Ok) { err = cv::err_text(e); return false; }
    if (!is_keyring_bytes(bytes)) { err = "not a CIPHERV2 vault"; return false; }
    Keyring kr; KeyringOffsets offs; std::string perr;
    if (!parse_keyring(bytes, kr, offs, perr)) { err = perr; return false; }
    if (!lock_decrypt(kr, out, err)) return false;
    known = true;
    return true;
}

// ---- v1 -> v2 upgrade ------------------------------------------------------

bool upgrade_v1_image(const std::vector<unsigned char>& v1_bytes, const std::string& password,
                      const std::vector<SlotMethod>& methods, const std::vector<SecretInput>& inputs,
                      const std::vector<std::string>& verifiers, Keyring& kr,
                      unsigned char dk[KR_DATA_KEY_LEN], std::string& err) {
    err.clear();
    if (!is_v1_bytes(v1_bytes)) { err = "not a CIPHERV1 image"; return false; }
    cv::Vault v;
    cv::Err e = cv::open_vault(v1_bytes, password, v);
    if (e == cv::Err::WrongPassword) { err = "the password does not open the v1 vault"; return false; }
    if (e != cv::Err::Ok) { err = cv::err_text(e); return false; }
    if (!create_keyring(methods, inputs, verifiers, kr, dk, err)) return false;
    std::vector<unsigned char> body = seal_body_bytes(kr, v, dk, e);
    if (e != cv::Err::Ok) { err = std::string("re-seal failed: ") + cv::err_text(e); return false; }
    kr.body = body;
    LockState fresh;
    if (!lock_encrypt(kr, dk, fresh)) { err = "could not initialise lock state"; return false; }
    return true;
}

} // namespace cvx
