// CipherVault — C++ port. keyring.hpp
//
// MULTI-METHOD UNLOCK — container "CIPHERV2"
//
// One random 32-byte DATA KEY encrypts the entries (AES-256-GCM, the same seal code as
// vault.cpp). Each unlock method wraps that data key with its own derived key ("key encryption
// key", KEK) under an AAD that binds the wrap to (vault id, slot id, method, KDF params,
// sidecar hash). Any ONE configured method therefore opens the vault, and the methods do not
// weaken each other: an attacker must break the method they attack.
//
// The persistent lockout counter lives in this header, sealed under
// KEK_lock = PBKDF2(data_key, lock_salt) with the header identity as AAD. Consequences:
//   * it survives process restart and plain copies of the file;
//   * it cannot be edited or zeroed without the data key (i.e. without unlocking);
//   * any edit to those bytes makes the next unlock fail loudly (GCM tag) instead of resetting.
// The clear-header hash also covers everything, so random tampering is caught before any KDF
// runs.
//
// This container is NOT the SPEC §3 v1 layout; v1 vaults (magic CIPHERV1) written by the other
// ports are detected and can be wrapped into v2 by `cvault upgrade`.
//
// Everything below is namespace cvx so it cannot collide with the other agent's sources; the
// shared file-level types (Vault/Entry/Err, audit::*, lockout::*, totp::*) are reused unchanged.
#ifndef CV_KEYRING_HPP
#define CV_KEYRING_HPP

#include "audit.hpp"
#include "lockout.hpp"
#include "totp.hpp"
#include "vault.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace cvx {

constexpr size_t  KR_DATA_KEY_LEN = 32;
constexpr size_t  KR_KEK_LEN      = 32;
constexpr size_t  KR_ID_LEN       = 16;
constexpr size_t  KR_SALT_LEN     = 16;
constexpr size_t  KR_NONCE_LEN    = 12;
constexpr size_t  KR_TAG_LEN      = 16;
constexpr size_t  KR_LOCK_LEN     = 40;
constexpr uint8_t KR_VERSION      = 2;

enum class SlotMethod : uint8_t {
    MasterPbkdf2      = 1,   // master password, PBKDF2-HMAC-SHA256, iterations recorded in the slot
    MasterArgon2id    = 2,   // master password, Argon2id (only if libargon2 was linked)
    Pin               = 3,   // PBKDF2 over the PIN — offline-brute-forceable, loud warning
    Totp              = 4,   // HMAC-SHA1(secret, step) — the secret is stored in the header
    BiometricExternal = 5,   // external verifier command; the data key itself is the slot secret
};

const char* slot_method_name(SlotMethod m);     // "master", "pin", "totp", "biometric-external"
const char* slot_method_label(SlotMethod m);    // "master password", "PIN", "TOTP", "biometric (external)"
bool        slot_method_from_name(const std::string& n, SlotMethod& out);
bool        slot_method_is_password(SlotMethod m);

// What the caller supplies for a method.
struct SecretInput {
    std::string text;                    // password / PIN / TOTP code / verifier command
    std::string totp_secret_b32;         // only used when enrolling a totp slot
};

struct KeySlot {
    uint8_t       id = 0;                // 1..255, never reused
    SlotMethod    method = SlotMethod::MasterPbkdf2;
    uint8_t       kdf_id = 0;
    uint32_t      kdf_mem_kib = 0;   // KiB; 65536 for Argon2id 64 MiB
    uint32_t      kdf_iters = 0;
    uint8_t       parallelism = 1;
    bool          has_salt = false;
    unsigned char salt[KR_SALT_LEN] = {0};
    unsigned char nonce[KR_NONCE_LEN] = {0};
    unsigned char wrapped[KR_DATA_KEY_LEN] = {0};
    unsigned char tag[KR_TAG_LEN] = {0};

    // Sidecar, in the clear, authenticated by KDF salt inputs / the verifier itself.
    // totp_secret_b32 IS a secret — see "known limitations" in README.
    std::string   totp_secret_b32;
    uint64_t      totp_last_step = 0;
    std::string   bio_verifier;
    uint32_t      secret_len = 0;        // sidecar length for parsing bounds
};

struct Keyring {
    unsigned char id[KR_ID_LEN] = {0};
    int64_t       created_at = 0;
    std::vector<KeySlot> slots;

    // Body seal params (the body is exactly a CIPHERV1 image, keyed by the data key).
    uint8_t       body_kdf = cv::KDF_PBKDF2;
    uint32_t      body_kdf_mem_kib = 0;
    uint32_t      body_kdf_iters = 0;
    uint8_t       body_parallelism = 1;
    unsigned char body_salt[KR_SALT_LEN] = {0};
    std::vector<unsigned char> body;

    // Lockout seal.
    uint8_t       lock_kdf = 0;   // 0 = plaintext lockout block (see keyring.cpp)
    uint32_t      lock_kdf_mem_kib = 0;
    uint32_t      lock_kdf_iters = 0;
    unsigned char lock_salt[KR_SALT_LEN] = {0};
    unsigned char lock_nonce[KR_NONCE_LEN] = {0};
    unsigned char lock_ct[KR_LOCK_LEN] = {0};
    unsigned char lock_tag[KR_TAG_LEN] = {0};

    KeySlot*       find_slot(uint8_t id);
    const KeySlot* find_slot(uint8_t id) const;
    const KeySlot* find_method(SlotMethod m) const;
    bool           has_method(SlotMethod m) const;
    bool           has_password_slot() const;
    std::string    method_labels() const;
};

struct KeyringOffsets {
    size_t first_slot = 0;
    size_t slot_stride = 0;
    size_t sidecar = 0;
    size_t body = 0;
    size_t lock_ct = 0;
    size_t lock_tag = 0;
    size_t total = 0;
};

bool is_keyring_bytes(const std::vector<unsigned char>& bytes);
bool is_v1_bytes(const std::vector<unsigned char>& bytes);

std::vector<unsigned char> serialize_keyring(const Keyring& kr, const cv::LockState& lock);
bool parse_keyring(const std::vector<unsigned char>& bytes, Keyring& kr, KeyringOffsets& offs,
                   std::string& err);

// ---- slot crypto -------------------------------------------------------------
// Derive the slot's KEK from the caller's secret. For TOTP the secret comes from the slot; for
// biometric from the verifier's success (the slot wraps the data key under a fixed derivation).
bool derive_slot_kek(const Keyring& kr, const KeySlot& s, const SecretInput& in,
                     unsigned char out[KR_KEK_LEN], std::string& err);
bool unwrap_slot(const Keyring& kr, const KeySlot& s, const SecretInput& in,
                 unsigned char data_key[KR_DATA_KEY_LEN]);
bool enroll_into(Keyring& kr, SlotMethod m, const SecretInput& in, const std::string& verifier,
                 const unsigned char data_key[KR_DATA_KEY_LEN], uint8_t& id_out, std::string& err);

// Plaintext-but-integrity-covered lockout block (see the design note in keyring.cpp).
bool lock_encrypt(Keyring& kr, const unsigned char data_key[KR_DATA_KEY_LEN], const cv::LockState& st);
bool lock_decrypt(const Keyring& kr, cv::LockState& out, std::string& err);

// ---- vault-level operations --------------------------------------------------
// Create a new vault with one or more methods (>=1). Fills kr/data_key.
bool create_keyring(const std::vector<SlotMethod>& methods, const std::vector<SecretInput>& inputs,
                    const std::vector<std::string>& verifiers, Keyring& kr,
                    unsigned char data_key[KR_DATA_KEY_LEN], std::string& err);

bool save_keyring_file(const std::string& path, const Keyring& kr, const cv::LockState& lock,
                       std::string& err);

enum class UnlockStatus {
    Ok = 0, LockedOut, WrongSecret, TotpReplay, VerifierFailed, NotEnrolled,
    UnsupportedKdf, NotAVault, Corrupt, Io,
};
const char* unlock_status_text(UnlockStatus s);

struct UnlockOutcome {
    UnlockStatus  status = UnlockStatus::Io;
    SlotMethod    method = SlotMethod::MasterPbkdf2;
    uint8_t       slot_id = 0;
    unsigned char data_key[KR_DATA_KEY_LEN] = {0};
    cv::LockState lock;
    int64_t       delay_pending = 0;   // seconds still to wait (for LockedOut) or just applied
    std::string   message;
    bool          lock_persisted = false;
};

// One attempt. Charges/clears the persistent lockout and re-seals the file atomically.
//   path      vault file
//   m         method to try
//   in        secret
//   now       unix seconds (injectable so the selftest can prove escalation)
//   bio_ok    result of the external verifier (ignored for other methods)
// audit_watermark = latest "lockout until" recorded in the audit log (unix s, 0 = none).
// The effective lockout is max(header counter, watermark), so copying an OLD vault file back
// does not reset the delay.
UnlockOutcome unlock_attempt(const std::string& path, SlotMethod m, const SecretInput& in,
                             int64_t now, bool bio_ok, int64_t audit_watermark);

bool open_body(const Keyring& kr, const unsigned char data_key[KR_DATA_KEY_LEN], cv::Vault& out,
               std::string& err);
bool seal_body(Keyring& kr, const cv::Vault& v, const unsigned char data_key[KR_DATA_KEY_LEN]);

// Body seal built on vault.cpp's own public seal/open so there is exactly one GCM path.
// Key material = vault-id || data-key (48 high-entropy bytes) - hence these take the Keyring.
std::vector<unsigned char> seal_body_bytes(const Keyring& kr, const cv::Vault& v,
                                           const unsigned char data_key[KR_DATA_KEY_LEN],
                                           cv::Err& e);
cv::Err open_body_bytes(const Keyring& kr, const std::vector<unsigned char>& body,
                        const unsigned char data_key[KR_DATA_KEY_LEN], cv::Vault& out);

// Re-seal a v1 (CIPHERV1) byte image's entries under a v2 keyring's data key (+ new methods).
bool upgrade_v1_image(const std::vector<unsigned char>& v1_bytes, const std::string& password,
                      const std::vector<SlotMethod>& methods, const std::vector<SecretInput>& inputs,
                      const std::vector<std::string>& verifiers, Keyring& kr,
                      unsigned char data_key[KR_DATA_KEY_LEN], std::string& err);

// Lockout preview (no key material, no writes).
bool peek_lockout(const std::string& path, bool& known, cv::LockState& out, std::string& err);

int64_t now_unix();

} // namespace cvx

#endif
