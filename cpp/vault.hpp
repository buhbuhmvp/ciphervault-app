// CipherVault — C++ port. vault.hpp
// Vault format v1 per SPEC.md §3. No self-deletion, no log scrubbing, no telemetry.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace cv {

// ---- crypto.cpp -------------------------------------------------------------

constexpr int    KDF_ARGON2ID = 1;
constexpr int    KDF_PBKDF2   = 2;
constexpr int    CIPHER_AES256GCM = 1;

// PBKDF2 fallback parameters (SPEC §2).
constexpr uint32_t PBKDF2_ITERS  = 600000;
constexpr uint16_t PBKDF2_ITERS_K = (uint16_t)(PBKDF2_ITERS / 1000); // stored as iterations/1000

constexpr size_t SALT_BYTES  = 16;
constexpr size_t NONCE_BYTES = 12;
constexpr size_t TAG_BYTES   = 16;

// True if this binary can derive keys with the given kdf id.
bool kdf_supported(int kdf_id);

// Fill buf from the OS CSPRNG. Returns false on failure.
bool random_bytes(unsigned char* buf, size_t len);

// Derive a 32-byte key. argon2id: mem KiB, iters, parallelism honoured (if linked).
// pbkdf2: iters = iteration count.
bool derive_key(int kdf_id, const std::string& password,
                const unsigned char* salt, size_t salt_len,
                uint16_t mem_kib, uint32_t iters, uint8_t parallelism,
                unsigned char out[32]);

// AES-256-GCM encrypt. aad may be null/0. Writes nonce_len ciphertext + tag to out.
bool gcm_encrypt(const unsigned char key[32], const unsigned char* nonce, size_t nonce_len,
                 const unsigned char* aad, size_t aad_len,
                 const unsigned char* pt, size_t pt_len,
                 std::vector<unsigned char>& out, unsigned char tag[TAG_BYTES]);

// AES-256-GCM decrypt. Returns false on tag failure (auth error), not on malformed input.
bool gcm_decrypt(const unsigned char key[32], const unsigned char* nonce, size_t nonce_len,
                 const unsigned char* aad, size_t aad_len,
                 const unsigned char* ct, size_t ct_len, const unsigned char tag[TAG_BYTES],
                 std::vector<unsigned char>& out);

// Console helpers (implemented in crypto.cpp to keep platform bits together).
// Reads a line with no echo. Prompt to stderr. Returns false on EOF/read error.
bool prompt_noecho(const std::string& prompt, std::string& out);
// Wipes a std::string's buffer.
void secure_wipe(std::string& s);

// ---- vault.hpp --------------------------------------------------------------

struct Entry {
    std::string name;
    std::string username;
    std::string password;
    std::string url;
    std::string notes;
};

struct Vault {
    std::vector<Entry> entries;

    Entry*       find(const std::string& name);
    const Entry* find(const std::string& name) const;
    void         other(const std::string& name, const Entry& e); // add or replace by name
    bool         remove(const std::string& name);
};

// Header fields as stored on disk (SPEC §3).
struct Header {
    uint8_t  kdf_id     = KDF_PBKDF2;
    uint8_t  cipher_id  = CIPHER_AES256GCM;
    uint16_t kdf_mem_kib = PBKDF2_ITERS_K;
    uint32_t kdf_iters  = 0;
    unsigned char salt[SALT_BYTES] = {0};
    uint8_t  parallelism = 1;
    unsigned char nonce[NONCE_BYTES] = {0};
    uint32_t pt_len     = 0;
};

constexpr size_t HEADER_BYTES = 51;  // offset of ciphertext
constexpr size_t MAGIC_LEN    = 8;

enum class Err {
    Ok = 0,
    NotFound,
    NotAVault,
    WrongVersion,
    WrongPassword,   // tag failure
    Corrupt,         // truncated / unparseable structure
    UnsupportedKdf,
    Io,
};

const char* err_text(Err e);

// Encrypt an in-memory Vault to file bytes (fresh salt+nonce). Returns Err.
Err seal_vault(const Vault& v, const std::string& password,
               std::vector<unsigned char>& out);

// Decrypt file bytes to a Vault. Wrong password => WrongPassword.
Err open_vault(const std::vector<unsigned char>& bytes, const std::string& password,
               Vault& out);

// Read/write helpers. write_atomic does tmp + fsync + rename and removes the tmp on failure.
Err read_file(const std::string& path, std::vector<unsigned char>& out);
Err write_atomic(const std::string& path, const std::vector<unsigned char>& data);

// ---- JSON (minimal, purpose-built, no external deps) -----------------------
std::string vault_to_json(const Vault& v);
bool        vault_from_json(const std::string& json, Vault& v);

// Parse stored header out of raw bytes; Err::NotAVault / WrongVersion / Corrupt as needed.
Err parse_header(const std::vector<unsigned char>& bytes, Header& h);

// ---- CLI (cli.cpp) ---------------------------------------------------------
int run_cli(int argc, char** argv);
int selftest(); // cli_selftest.cpp

} // namespace cv
