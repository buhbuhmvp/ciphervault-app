// CipherVault — C++ port. destroy.hpp
//
// EXPLICIT DESTROY — the only path in this port that deletes a file.
//
// Rules, enforced in code and tested:
//   * The target must be a REGULAR FILE. Directories are refused (no recursive delete, ever).
//   * The target must carry the CipherVault magic (CIPHERV1 or CIPHERV2). Anything else is
//     refused, so a typo or a glob cannot aim this at an unrelated file. Glob characters are
//     rejected outright rather than expanded.
//   * Both gates are required: the master password must open the vault, and the user must type
//     the literal word DESTROY. Neither alone does anything.
//   * Before unlinking, the file is overwritten in place with random bytes and flushed, so the
//     plaintext ciphertext does not sit in a freed cluster for the next allocation.
//     (This is best effort: it defeats trivial recovery, not SSD wear-levelling or journaling.)
//   * Exactly one file is removed: the vault. The audit log, the .tmp file and everything else
//     are left alone. There is no folder deletion and no log scrubbing anywhere in this port.
#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace cv {

enum class DestroyStatus {
    Ok = 0,
    RefusedPath,        // directory, glob, empty, (near-)root, or not a regular file
    RefusedNotVault,    // magic check failed
    WrongPassword,      // master password did not open it
    NotConfirmed,       // the user did not type DESTROY
    Io,
};

const char* destroy_status_text(DestroyStatus s);

struct DestroyResult {
    DestroyStatus status = DestroyStatus::Io;
    std::string  message;
    bool         overwritten = false;   // random bytes were written over the file
    bool         removed = false;       // the file is gone
    std::vector<unsigned char> trail;   // audit lines that should be appended by the caller
};

// Path safety only (no password, no deletion): true if `path` is a plausible single vault file.
bool destroy_path_is_safe(const std::string& path, std::string& why);

// The real thing. `password_check` is called with the file's current bytes; it must return true
// only if the master password opened the vault. `confirmation` is the raw typed text.
// password_check is called with the file's bytes and the supplied password; it must return true
// only if that password opens the vault.
DestroyResult destroy_vault(const std::string& path,
                            const std::function<bool(const std::vector<unsigned char>&, const std::string&)>& password_check,
                            const std::string& password,
                            const std::string& confirmation);

} // namespace cv
