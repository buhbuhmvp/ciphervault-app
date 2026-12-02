// CipherVault — C++ port. crypto.cpp
// AES-256-GCM and PBKDF2-HMAC-SHA256 via OpenSSL EVP. Argon2id is compiled in only
// if the build defines CV_HAVE_ARGON2 (libargon2 present). See build.sh.
#include "vault.hpp"

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/err.h>

#include <cstdio>
#include <cstring>
#include <cstdlib>

#ifdef CV_HAVE_ARGON2
#include <argon2.h>
#endif

#ifdef _WIN32
#include <conio.h>
#include <io.h>
#include <fcntl.h>
#else
#include <termios.h>
#include <unistd.h>
#endif

namespace cv {

bool kdf_supported(int kdf_id) {
    if (kdf_id == KDF_PBKDF2) return true;
#ifdef CV_HAVE_ARGON2
    if (kdf_id == KDF_ARGON2ID) return true;
#endif
    return false;
}

bool random_bytes(unsigned char* buf, size_t len) {
    if (len == 0) return true;
    return RAND_bytes(buf, (int)len) == 1;
}

bool derive_key(int kdf_id, const std::string& password,
                const unsigned char* salt, size_t salt_len,
                uint16_t mem_kib, uint32_t iters, uint8_t parallelism,
                unsigned char out[32]) {
    if (kdf_id == KDF_PBKDF2) {
        uint32_t n = iters ? iters : PBKDF2_ITERS;
        return PKCS5_PBKDF2_HMAC(password.data(), (int)password.size(),
                                 salt, (int)salt_len, (int)n, EVP_sha256(),
                                 32, out) == 1;
    }
#ifdef CV_HAVE_ARGON2
    if (kdf_id == KDF_ARGON2ID) {
        uint32_t t = iters ? iters : 3;
        uint32_t m = mem_kib ? mem_kib : 65536;
        uint32_t p = parallelism ? parallelism : 1;
        int rc = argon2id_hash_raw(t, m, p, password.data(), password.size(),
                                   salt, salt_len, out, 32);
        return rc == ARGON2_OK;
    }
#endif
    (void)mem_kib; (void)parallelism;
    return false;
}

bool gcm_encrypt(const unsigned char key[32], const unsigned char* nonce, size_t nonce_len,
                 const unsigned char* aad, size_t aad_len,
                 const unsigned char* pt, size_t pt_len,
                 std::vector<unsigned char>& out, unsigned char tag[TAG_BYTES]) {
    out.assign(pt_len, 0);
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    bool ok = false;
    int len = 0, total = 0;
    do {
        if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) break;
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, (int)nonce_len, nullptr) != 1) break;
        if (EVP_EncryptInit_ex(ctx, nullptr, nullptr, key, nonce) != 1) break;
        if (aad_len) {
            if (EVP_EncryptUpdate(ctx, nullptr, &len, aad, (int)aad_len) != 1) break;
        }
        size_t off = 0;
        // Feed in chunks so int casts never overflow for large plaintexts.
        const size_t CH = 1 << 20;
        while (off < pt_len) {
            size_t n = pt_len - off; if (n > CH) n = CH;
            if (EVP_EncryptUpdate(ctx, out.data() + off, &len, pt + off, (int)n) != 1) break;
            if (len < 0) break;
            off += (size_t)len;
            total += len;
        }
        if (EVP_EncryptFinal_ex(ctx, out.data() + total, &len) != 1) break;
        total += len;
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_BYTES, tag) != 1) break;
        ok = ((size_t)total == pt_len);
    } while (0);
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

bool gcm_decrypt(const unsigned char key[32], const unsigned char* nonce, size_t nonce_len,
                 const unsigned char* aad, size_t aad_len,
                 const unsigned char* ct, size_t ct_len, const unsigned char tag[TAG_BYTES],
                 std::vector<unsigned char>& out) {
    out.assign(ct_len, 0);
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    bool ok = false;
    int len = 0, total = 0;
    do {
        if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) break;
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, (int)nonce_len, nullptr) != 1) break;
        if (EVP_DecryptInit_ex(ctx, nullptr, nullptr, key, nonce) != 1) break;
        if (aad_len) {
            if (EVP_DecryptUpdate(ctx, nullptr, &len, aad, (int)aad_len) != 1) break;
        }
        size_t off = 0;
        const size_t CH = 1 << 20;
        bool failed = false;
        while (off < ct_len) {
            size_t n = ct_len - off; if (n > CH) n = CH;
            if (EVP_DecryptUpdate(ctx, out.data() + off, &len, ct + off, (int)n) != 1) { failed = true; break; }
            if (len < 0) { failed = true; break; }
            off += (size_t)len;
            total += len;
        }
        if (failed) break;
        // set expected tag, then Final verifies it — this is the auth check
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAG_BYTES, (void*)tag) != 1) break;
        if (EVP_DecryptFinal_ex(ctx, out.data() + total, &len) != 1) break; // tag mismatch -> 0
        total += len;
        ok = ((size_t)total == ct_len);
    } while (0);
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) { out.clear(); }
    return ok;
}

bool prompt_noecho(const std::string& prompt, std::string& out) {
    std::fprintf(stderr, "%s", prompt.c_str());
    std::fflush(stderr);
    out.clear();
#ifdef _WIN32
    // Piped stdin (automation, tests): _getch() hangs on a non-console handle, so read a
    // plain line instead. There is no echo to disable when the input isn't a console.
    if (!_isatty(_fileno(stdin))) {
        std::string line;
        int c;
        bool got = false;
        while ((c = std::getchar()) != EOF && c != '\n') { line.push_back((char)c); got = true; }
        if (c == '\n') got = true;
        std::fprintf(stderr, "\n");
        out = line;
        return got;
    }
    // Console: read char-by-char with echo suppressed via _getch.
    int ch;
    bool got_any = false;
    while (true) {
        ch = _getch();
        if (ch == 0 || ch == 0xE0) { _getch(); continue; } // special key
        if (ch == '\r' || ch == '\n') { std::fprintf(stderr, "\n"); break; }
        if (ch == 3) { std::fprintf(stderr, "\n"); return false; } // Ctrl-C
        if (ch == 8 || ch == 127) { if (!out.empty()) out.pop_back(); continue; }
        // Keep it simple: console input is treated as bytes; non-ASCII needs CIPHERV_PASSWORD.
        if (ch >= 0 && ch < 0x80) { out.push_back((char)ch); got_any = true; }
        else { out.push_back((char)ch); got_any = true; }
    }
    (void)got_any;
    return true;
#else
    struct termios oldt;
    if (tcgetattr(STDIN_FILENO, &oldt) != 0) return false;
    struct termios newt = oldt;
    newt.c_lflag &= ~ECHO;
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &newt);
    std::string line;
    int c;
    while ((c = getchar()) != EOF && c != '\n') line.push_back((char)c);
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &oldt);
    std::fprintf(stderr, "\n");
    bool ok = (c == '\n' || !line.empty());
    out = line;
    return ok;
#endif
}

void secure_wipe(std::string& s) {
    if (!s.empty()) {
        OPENSSL_cleanse(&s[0], s.size());
    }
    s.assign(s.size(), '\0');
    s.clear();
}

} // namespace cv
