// CipherVault — C++ port. audit.hpp
// Hash-chained audit log: entry_hash_n = SHA-256(prev_hash || entry_bytes).
// Append-only in design. The tool NEVER scrubs or deletes log lines.
#pragma once

#include "vault.hpp"

#include <string>
#include <vector>

namespace cv {

// ---- hashing (shared with lockout.cpp) --------------------------------------

// SHA-256 over an arbitrary number of buffers, output 32 bytes. Requires OpenSSL EVP.
bool sha256_multi(const std::vector<std::pair<const unsigned char*, size_t>>& parts,
                  unsigned char out[32]);
bool sha256_buf(const unsigned char* data, size_t len, unsigned char out[32]);
// HMAC-SHA1 (RFC 2104). dk/out_len may exceed 20 for HKDF-style use; out_len <= 20 here.
bool hmac_sha1(const unsigned char* key, size_t key_len,
               const unsigned char* msg, size_t msg_len,
               unsigned char out[20]);
// HMAC-SHA256, 32-byte output.
bool hmac_sha256(const unsigned char* key, size_t key_len,
                 const unsigned char* msg, size_t msg_len,
                 unsigned char out[32]);

std::string to_hex(const unsigned char* data, size_t len);
bool        from_hex(const std::string& hex, std::vector<unsigned char>& out);

// Constant-time compare of two 32-byte digests.
bool ct_equal_32(const unsigned char a[32], const unsigned char b[32]);

// ---- audit log -------------------------------------------------------------

struct AuditEntry {
    uint64_t    seq = 0;
    int64_t     ts  = 0;        // unix seconds
    std::string event;          // e.g. "unlock_fail"
    std::string method;         // "master" | "pin" | "totp" | "biometric" | "-"
    std::string detail;         // short, never contains a secret
    std::string prev_hash;      // hex, 64 chars; genesis = 64 zeros
    std::string hash;           // hex, 64 chars: SHA-256(prev_hash bytes || canonical)
};

// The bytes that are hashed, given prev_hash (raw 32 bytes) and entry fields.
std::vector<unsigned char> audit_canonical(const unsigned char prev[32], const AuditEntry& e);

// Chain state: where the chain stands after the last appended entry.
struct AuditChain {
    uint64_t    next_seq = 1;
    unsigned char head[32] = {0};   // 32 zero bytes = genesis
};

// Serialize / parse the whole log. Format (one line per entry, last line is the tail):
//  A|<seq>|<ts>|<event>|<method>|<detail>|<prev_hex>|<hash_hex>
//  T|<count>|<head_hex>
// The tail line is what a truncated log loses; verify() reports that as a distinct failure.
std::string audit_serialize(const std::vector<AuditEntry>& entries);

enum class AuditStatus {
    Ok = 0,
    ParseError,       // malformed line
    BadGenesis,       // first entry's prev_hash is not 32 zero bytes
    SeqGap,           // sequence numbers not 1..N
    ChainBreak,       // prev_hash != previous entry's hash
    BadHash,          // recomputed hash != stored hash
    TailMissing,      // tail line absent (truncation)
    TailMismatch,     // tail count/head does not match the entries actually present
};

const char* audit_status_text(AuditStatus s);

struct AuditVerifyResult {
    AuditStatus status = AuditStatus::Ok;
    size_t      bad_index = 0;   // 0-based entry index of the first failing entry
    size_t      count = 0;       // entries successfully verified
    AuditChain  chain;           // chain state at the end (valid only when status == Ok)
};

// Verify the full chain plus the tail. Any modification to any field of any entry is caught.
AuditVerifyResult audit_verify(const std::vector<AuditEntry>& entries, bool have_tail,
                               uint64_t tail_count, const std::string& tail_head);

bool audit_parse(const std::string& text, std::vector<AuditEntry>& entries,
                 bool& have_tail, uint64_t& tail_count, std::string& tail_head);

// Read the log beside the vault: <vault>.audit. Missing file = empty chain (not an error).
// Corrupt file = error, reported, never silently rewritten.
bool audit_read(const std::string& vault_path, std::vector<AuditEntry>& entries,
                bool& have_tail, uint64_t& tail_count, std::string& tail_head,
                AuditStatus& st);

// Append one entry, persist atomically. Refuses to append to a log that does not verify.
// Returns false and fills err on failure — including "log broken, refusing to mask it".
bool audit_append(const std::string& vault_path, const std::string& event,
                  const std::string& method, const std::string& detail, std::string& err);

std::string audit_path_for(const std::string& vault_path);

} // namespace cv
