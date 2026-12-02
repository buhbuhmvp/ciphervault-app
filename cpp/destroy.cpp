// CipherVault — C++ port. destroy.cpp
#include "destroy.hpp"

#include "vault.hpp"

#include <openssl/crypto.h>

#include <cstdio>
#include <cstring>

#include <sys/stat.h>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace cv {

const char* destroy_status_text(DestroyStatus s) {
    switch (s) {
        case DestroyStatus::Ok:              return "destroyed";
        case DestroyStatus::RefusedPath:     return "refused: the path is not a single regular file (directories, globs and device paths are never deleted)";
        case DestroyStatus::RefusedNotVault: return "refused: that file does not carry the CipherVault magic, so it is not a vault";
        case DestroyStatus::WrongPassword:   return "refused: the master password did not open this vault";
        case DestroyStatus::NotConfirmed:    return "refused: you did not type DESTROY";
        case DestroyStatus::Io:              return "I/O error";
    }
    return "unknown";
}

static bool has_glob_chars(const std::string& p) {
    for (char c : p) if (c == '*' || c == '?' || c == '[' || c == ']') return true;
    return false;
}

bool destroy_path_is_safe(const std::string& path, std::string& why) {
    why.clear();
    if (path.empty()) { why = "empty path"; return false; }
    if (has_glob_chars(path)) { why = "the path contains glob characters (* ? [ ]); pass one exact file"; return false; }
    if (path.back() == '/' || path.back() == '\\') { why = "the path ends with a separator, so it names a directory"; return false; }
    struct stat st;
    if (::stat(path.c_str(), &st) != 0) { why = "the path does not exist"; return false; }
#ifdef _WIN32
    if (!(st.st_mode & _S_IFREG)) { why = "not a regular file (directory or device)"; return false; }
#else
    if (!S_ISREG(st.st_mode)) { why = "not a regular file (directory, symlink or device)"; return false; }
#endif
    // Refuse very short paths like "x", "C:" and anything that is just a root.
    if (path.size() < 2) { why = "path is too short to be a vault file name"; return false; }
    if (path.size() == 2 && path[1] == ':') { why = "that is a drive root"; return false; }
    if (path == "/" || path == "\\" || path == "." || path == "..") { why = "that is a directory"; return false; }
    return true;
}

static bool overwrite_and_flush(const std::string& path, std::string& why) {
    std::vector<unsigned char> bytes;
    Err e = read_file(path, bytes);
    if (e != Err::Ok) { why = "could not read the file before overwriting it"; return false; }
    size_t n = bytes.size();
    if (n == 0) { why = "file is empty"; return false; }
    if (!random_bytes(bytes.data(), n)) { why = "CSPRNG failed"; return false; }
    // In-place, truncating write: the same clusters, no rename (a rename would leave the old
    // data in place under the old name until the FS reuses it).
    std::FILE* f = std::fopen(path.c_str(), "wb");
    if (!f) { why = "could not open the file for overwriting"; return false; }
    size_t w = std::fwrite(bytes.data(), 1, n, f);
    std::fflush(f);
#ifdef _WIN32
    _commit(_fileno(f));
#else
    fsync(fileno(f));
#endif
    std::fclose(f);
    OPENSSL_cleanse(bytes.data(), n);
    if (w != n) { why = "short write while overwriting"; return false; }
    return true;
}

DestroyResult destroy_vault(const std::string& path,
                            const std::function<bool(const std::vector<unsigned char>&, const std::string&)>& password_check,
                            const std::string& password,
                            const std::string& confirmation) {
    DestroyResult r;
    std::string why;

    // Gate 1: confirmation. Checked first so a mis-typed command never even reads the file.
    if (confirmation != "DESTROY") {
        r.status = DestroyStatus::NotConfirmed;
        r.message = destroy_status_text(r.status);
        return r;
    }
    // Gate 2: path safety.
    if (!destroy_path_is_safe(path, why)) {
        r.status = DestroyStatus::RefusedPath;
        r.message = std::string(destroy_status_text(r.status)) + " (" + why + ")";
        return r;
    }
    std::vector<unsigned char> bytes;
    Err e = read_file(path, bytes);
    if (e != Err::Ok) { r.status = DestroyStatus::Io; r.message = err_text(e); return r; }
    if (bytes.size() < 8 ||
        (std::memcmp(bytes.data(), "CIPHERV1", 8) != 0 && std::memcmp(bytes.data(), "CIPHERV2", 8) != 0)) {
        r.status = DestroyStatus::RefusedNotVault;
        r.message = destroy_status_text(r.status);
        return r;
    }
    // Gate 3: the master password must actually open it.
    if (!password_check || !password_check(bytes, password)) {
        r.status = DestroyStatus::WrongPassword;
        r.message = destroy_status_text(r.status);
        return r;
    }
    // Now — and only now — overwrite and unlink this one file.
    if (!overwrite_and_flush(path, why)) {
        r.status = DestroyStatus::Io;
        r.message = why;
        return r;
    }
    r.overwritten = true;
    if (std::remove(path.c_str()) != 0) {
        r.status = DestroyStatus::Io;
        r.message = "overwrote the file but could not remove it";
        return r;
    }
    r.removed = true;
    r.status = DestroyStatus::Ok;
    r.message = "vault overwritten with random bytes and removed";
    return r;
}

} // namespace cv
