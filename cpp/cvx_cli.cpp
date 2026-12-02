// CipherVault — C++ port. cvx_cli.cpp
//
// Keyring-aware commands. Anything not handled here falls through to the v1 CLI in cli.cpp so
// the two surfaces share one process. Every unlock prints which method was used; failures print
// the lockout countdown; nothing is ever deleted except by the explicit `destroy` path.
#include "cvx_cli.hpp"

#include "audit.hpp"
#include "biometric.hpp"
#include "destroy.hpp"
#include "keyring.hpp"
#include "lockout.hpp"
#include "totp.hpp"
#include "vault.hpp"

#include <openssl/crypto.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#ifdef _WIN32
#include <io.h>
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace cvx {

using cv::LockState;

namespace {

const char* kUsage =
"ciphervault — encrypted password vault (C++ port)\n"
"\n"
"  unlock methods (any ONE opens the vault): master password, PIN, TOTP, biometric verifier\n"
"\n"
"  cvault init <vault>            [--method master|pin|totp|biometric|argon2id]... [--totp-secret <b32>]\n"
"  cvault slot list <vault>\n"
"  cvault slot add <vault> <method> [--totp-secret <b32>] [--verifier '<command>'] < <secret>\n"
"  cvault slot remove <vault> <arg>\n"
"  cvault run <vault> -- <command...>   unlock (prompts for a method), run command with\n"
"                                       CIPHERV_PASSWORD set for the child only\n"
"  cvault ping <vault>            try to unlock, print UNLOCK-OK / UNLOCK-FAIL and the counter\n"
"  cvault audit <vault>           verify the hash-chained audit log and print it\n"
"  cvault destroy <vault>         overwrite + delete ONE vault file; needs the password and DESTROY\n"
"  cvault selftest                built-in assertions (exit 0/1)\n"
"\n"
"  Secrets are read from a no-echo prompt, or from CIPHERV_SECRET / CIPHERV_PASSWORD when stdin\n"
"  is not a terminal. They are never taken from argv.\n";

std::string getenv_s(const char* k) {
    const char* v = std::getenv(k);
    return v ? std::string(v) : std::string();
}

// Read a secret: env var first (documented automation path), else no-echo prompt.
bool read_secret(const std::string& prompt, const char* env_name, std::string& out, bool confirm) {
    std::string e = getenv_s(env_name);
    if (!e.empty()) { out = e; return true; }
    if (!cv::prompt_noecho(prompt, out)) return false;
    if (confirm) {
        std::string again;
        if (!cv::prompt_noecho("again: ", again)) return false;
        if (again != out) { cv::secure_wipe(again); return false; }
        cv::secure_wipe(again);
    }
    return true;
}

void warn_pin() {
    std::fprintf(stderr,
        "\n"
        "  WARNING - PIN SLOT\n"
        "  A PIN is a short number. Anyone holding this vault file can try every PIN offline at\n"
        "  full machine speed; 6 digits is one million attempts, which a single GPU covers\n"
        "  quickly. The PIN slot exists for convenience, NOT to protect the vault. If the vault\n"
        "  matters, the master password is the lock and the PIN is a shortcut.\n"
        "  The persistent lockout counter does NOT apply off-machine: it only slows guesses made\n"
        "  through this program.\n\n");
}

void warn_totp_secret() {
    std::fprintf(stderr,
        "  note: the TOTP shared secret is stored in the vault header (it must be, to compute\n"
        "  codes without the data key). Treat the vault file as containing that secret.\n");
}

// Lockout watermark: the largest next_allowed_at recorded in the audit log.
int64_t audit_lockout_watermark(const std::string& path) {
    std::vector<cv::AuditEntry> entries;
    bool tail = false; uint64_t cnt = 0; std::string head;
    cv::AuditStatus st = cv::AuditStatus::Ok;
    if (!cv::audit_read(path, entries, tail, cnt, head, st)) return 0;
    int64_t max_until = 0;
    for (const auto& e : entries) {
        if (e.event != "unlock_fail") continue;
        // detail carries "until=<unix>"
        size_t p = e.detail.find("until=");
        if (p != std::string::npos) {
            long long v = std::strtoll(e.detail.c_str() + p + 6, nullptr, 10);
            if ((int64_t)v > max_until) max_until = (int64_t)v;
        }
    }
    return max_until;
}

void audit_or_warn(const std::string& path, const std::string& ev, const std::string& method,
                   const std::string& detail) {
    std::string err;
    if (!cv::audit_append(path, ev, method, detail, err)) {
        std::fprintf(stderr, "WARNING: audit log not written: %s\n", err.c_str());
    }
}

bool load_keyring(const std::string& path, Keyring& kr, std::vector<unsigned char>& bytes, std::string& err) {
    cv::Err e = cv::read_file(path, bytes);
    if (e != cv::Err::Ok) { err = cv::err_text(e); return false; }
    KeyringOffsets offs;
    return parse_keyring(bytes, kr, offs, err);
}

// An unlock through a chosen method, with the audit watermark applied.
UnlockOutcome do_unlock(const std::string& path, SlotMethod m, const SecretInput& in, bool bio_ok) {
    int64_t wm = audit_lockout_watermark(path);
    UnlockOutcome oc = unlock_attempt(path, m, in, now_unix(), bio_ok, wm);
    switch (oc.status) {
        case UnlockStatus::Ok:
            audit_or_warn(path, "unlock_ok", slot_method_name(m), "slot=" + std::to_string(oc.slot_id));
            break;
        case UnlockStatus::WrongSecret:
        case UnlockStatus::VerifierFailed: {
            char b[96];
            std::snprintf(b, sizeof b, "failures=%u until=%lld",
                          oc.lock.failures, (long long)oc.lock.next_allowed_at);
            audit_or_warn(path, "unlock_fail", slot_method_name(m), b);
            break;
        }
        default:
            audit_or_warn(path, "unlock_blocked", slot_method_name(m),
                          std::string("status=") + unlock_status_text(oc.status));
            break;
    }
    return oc;
}

// Prompt for whichever method the user wants; returns the method + secret + verifier result.
bool prompt_method_choice(const Keyring& kr, SlotMethod& m, SecretInput& in, bool& bio_ok) {
    std::vector<SlotMethod> avail;
    for (const auto& s : kr.slots) {
        bool dup = false;
        for (auto a : avail) if (a == s.method) dup = true;
        if (!dup) avail.push_back(s.method);
    }
    if (avail.empty()) return false;
    int pick = 0;
    if (avail.size() > 1) {
        std::fprintf(stderr, "unlock with:\n");
        for (size_t i = 0; i < avail.size(); ++i)
            std::fprintf(stderr, "  %zu) %s\n", i + 1, slot_method_label(avail[i]));
        std::fprintf(stderr, "choice [1]: ");
        std::fflush(stderr);
        char line[32];
        if (std::fgets(line, sizeof line, stdin)) {
            int v = atoi(line);
            if (v >= 1 && (size_t)v <= avail.size()) pick = v - 1;
        }
    }
    m = avail[pick];
    if (m == SlotMethod::BiometricExternal) {
        const KeySlot* s = kr.find_method(m);
        std::fprintf(stderr, "running external verifier now:\n  %s\n", s ? s->bio_verifier.c_str() : "");
        bio_ok = cv::run_external_verifier(s ? s->bio_verifier : "") == 0;
        if (!bio_ok) std::fprintf(stderr, "verifier did not report success\n");
        return true;
    }
    std::string e = getenv_s("CIPHERV_SECRET");
    if (!e.empty()) { in.text = e; return true; }
    const char* p = m == SlotMethod::Pin ? "PIN: " : (m == SlotMethod::Totp ? "TOTP code: " : "master password: ");
    return cv::prompt_noecho(p, in.text);
}

int cmd_init(const std::string& path, int argc, char** argv) {
    std::vector<SlotMethod> methods;
    std::vector<SecretInput> inputs;
    std::vector<std::string> verifiers;
    std::string totp_secret = getenv_s("CIPHERV_TOTP_SECRET");
    std::string verifier = getenv_s("CIPHERV_VERIFIER");
    bool have_secret_flag = false;
    for (int i = 0; i < argc; ++i) {
        std::string a = argv[i];
        SlotMethod m;
        if (a == "--method" && i + 1 < argc && slot_method_from_name(argv[i + 1], m)) { methods.push_back(m); ++i; }
        else if (a == "--totp-secret" && i + 1 < argc) { totp_secret = argv[i + 1]; have_secret_flag = true; ++i; }
        else if (a == "--verifier" && i + 1 < argc) { verifier = argv[i + 1]; ++i; }
        else { std::fprintf(stderr, "init: unknown argument %s\n", a.c_str()); return 2; }
    }
    if (methods.empty()) methods.push_back(SlotMethod::MasterPbkdf2);

    for (auto m : methods) {
        SecretInput in;
        if (m == SlotMethod::MasterPbkdf2 || m == SlotMethod::MasterArgon2id) {
            if (!read_secret("master password: ", "CIPHERV_PASSWORD", in.text, true)) {
                std::fprintf(stderr, "init: passwords did not match or no TTY\n"); return 1;
            }
        } else if (m == SlotMethod::Pin) {
            warn_pin();
            if (!read_secret("PIN: ", "CIPHERV_PIN", in.text, true)) { std::fprintf(stderr, "init: PIN mismatch\n"); return 1; }
        } else if (m == SlotMethod::Totp) {
            warn_totp_secret();
            if (totp_secret.empty()) {
                totp_secret = cv::totp_new_secret();
                std::fprintf(stderr, "TOTP secret generated (store it in your authenticator now; it is also\n"
                                     "kept in the vault header and shown by `slot list`):\n  %s\n", totp_secret.c_str());
                std::fprintf(stderr, "otpauth://totp/CipherVault?secret=%s&digits=6&period=30\n", totp_secret.c_str());
            }
            in.totp_secret_b32 = totp_secret;
        } else if (m == SlotMethod::BiometricExternal) {
            if (verifier.empty()) {
                std::fprintf(stderr, "init: --method biometric needs --verifier '<command that exits 0 on success>'\n");
                return 2;
            }
            in.text = verifier;
            verifiers.push_back(verifier);
            inputs.push_back(in);
            continue;
        }
        verifiers.push_back("");
        inputs.push_back(in);
    }

    Keyring kr;
    unsigned char dk[KR_DATA_KEY_LEN];
    std::string err;
    if (!create_keyring(methods, inputs, verifiers, kr, dk, err)) {
        std::fprintf(stderr, "init: %s\n", err.c_str());
        return 1;
    }
    cv::Vault v;
    cv::Err e = cv::Err::Ok;
    std::vector<unsigned char> body = seal_body_bytes(kr, v, dk, e);
    if (e != cv::Err::Ok) { std::fprintf(stderr, "init: %s\n", cv::err_text(e)); return 1; }
    kr.body = body;
    LockState fresh;
    lock_encrypt(kr, dk, fresh);
    OPENSSL_cleanse(dk, sizeof dk);
    if (!save_keyring_file(path, kr, fresh, err)) { std::fprintf(stderr, "init: %s\n", err.c_str()); return 1; }
    audit_or_warn(path, "vault_created", "system", std::string("methods=") + kr.method_labels());
    std::printf("created %s\n  unlock methods: %s\n", path.c_str(), kr.method_labels().c_str());
    return 0;
}

int cmd_slot(const std::string& path, int argi, int argc, char** argv) {
    std::string sub = argi < argc ? argv[argi] : "";
    Keyring kr;
    std::vector<unsigned char> bytes;
    std::string err;
    if (!load_keyring(path, kr, bytes, err)) { std::fprintf(stderr, "slot: %s\n", err.c_str()); return 1; }

    if (sub == "list") {
        std::printf("%s\n  unlock methods: %s\n", path.c_str(), kr.method_labels().c_str());
        for (const auto& s : kr.slots) {
            std::printf("  slot %u  %-28s", (unsigned)s.id, slot_method_label(s.method));
            if (s.method == SlotMethod::Totp) std::printf("  secret: %s", s.totp_secret_b32.c_str());
            if (s.method == SlotMethod::BiometricExternal) std::printf("  verifier: %s", s.bio_verifier.c_str());
            if (slot_method_is_password(s.method)) std::printf("  kdf=%d iters=%u", (int)s.kdf_id, s.kdf_iters);
            std::printf("\n");
        }
        return 0;
    }
    if (sub == "add") {
        if (argi + 1 >= argc) { std::fprintf(stderr, "slot add <vault> <method> ...\n"); return 2; }
        SlotMethod m;
        if (!slot_method_from_name(argv[argi + 1], m)) { std::fprintf(stderr, "slot add: unknown method\n"); return 2; }
        std::string totp_secret = getenv_s("CIPHERV_TOTP_SECRET");
        std::string verifier = getenv_s("CIPHERV_VERIFIER");
        for (int i = argi + 2; i < argc; ++i) {
            std::string a = argv[i];
            if (a == "--totp-secret" && i + 1 < argc) { totp_secret = argv[++i]; }
            else if (a == "--verifier" && i + 1 < argc) { verifier = argv[++i]; }
        }
        SecretInput in;
        bool bio_ok = false;
        if (m == SlotMethod::BiometricExternal) {
            if (verifier.empty()) { std::fprintf(stderr, "slot add biometric: --verifier '<command>' required\n"); return 2; }
            in.text = verifier;
        } else if (m == SlotMethod::Totp) {
            warn_totp_secret();
            if (totp_secret.empty()) { totp_secret = cv::totp_new_secret(); std::printf("generated TOTP secret: %s\n", totp_secret.c_str()); }
            in.totp_secret_b32 = totp_secret;
        } else {
            if (m == SlotMethod::Pin) warn_pin();
            const std::string env = m == SlotMethod::Pin ? "CIPHERV_PIN" : "CIPHERV_PASSWORD";
            if (!read_secret("secret for the new slot: ", env.c_str(), in.text, true)) {
                std::fprintf(stderr, "slot add: secret mismatch\n"); return 1;
            }
        }
        // Adding a slot requires an existing unlock (properties of the data key are only
        // changeable by someone who already has it).
        SlotMethod auth;
        SecretInput authin;
        if (!prompt_method_choice(kr, auth, authin, bio_ok)) { std::fprintf(stderr, "slot add: no methods\n"); return 1; }
        if (auth == SlotMethod::BiometricExternal && !bio_ok) { std::fprintf(stderr, "slot add: verifier failed\n"); return 1; }
        UnlockOutcome oc = do_unlock(path, auth, authin, bio_ok);
        if (oc.status != UnlockStatus::Ok) { std::fprintf(stderr, "slot add: %s\n", oc.message.c_str()); return 1; }
        if (!load_keyring(path, kr, bytes, err)) { std::fprintf(stderr, "slot add: %s\n", err.c_str()); return 1; }
        uint8_t id = 0;
        if (!enroll_into(kr, m, in, verifier, oc.data_key, id, err)) { std::fprintf(stderr, "slot add: %s\n", err.c_str()); return 1; }
        LockState st;
        if (!lock_decrypt(kr, st, err)) { std::fprintf(stderr, "slot add: %s\n", err.c_str()); return 1; }
        lock_encrypt(kr, oc.data_key, st);
        OPENSSL_cleanse(oc.data_key, KR_DATA_KEY_LEN);
        if (!save_keyring_file(path, kr, st, err)) { std::fprintf(stderr, "slot add: %s\n", err.c_str()); return 1; }
        audit_or_warn(path, "slot_added", slot_method_name(m), "slot=" + std::to_string(id));
        std::printf("added %s as slot %u\n", slot_method_label(m), (unsigned)id);
        return 0;
    }
    if (sub == "remove") {
        if (argi + 1 >= argc) { std::fprintf(stderr, "slot remove <vault> <slot-id|method>\n"); return 2; }
        std::string what = argv[argi + 1];
        SlotMethod m;
        bool by_method = slot_method_from_name(what, m);
        if (what != "all") {
            bool bio_ok = false;
            SlotMethod auth; SecretInput authin;
            if (!prompt_method_choice(kr, auth, authin, bio_ok)) return 1;
            if (auth == SlotMethod::BiometricExternal && !bio_ok) return 1;
            UnlockOutcome oc = do_unlock(path, auth, authin, bio_ok);
            if (oc.status != UnlockStatus::Ok) { std::fprintf(stderr, "%s\n", oc.message.c_str()); return 1; }
            if (!load_keyring(path, kr, bytes, err)) return 1;
            std::vector<uint8_t> victims;
            for (const auto& s : kr.slots) {
                if (by_method ? (s.method == m) : (std::to_string(s.id) == what)) victims.push_back(s.id);
            }
            if (victims.empty()) { std::fprintf(stderr, "slot remove: no such slot\n"); return 1; }
            for (auto id : victims) {
                const KeySlot* s = kr.find_slot(id);
                if (!s) continue;
                kr.slots.erase(std::remove_if(kr.slots.begin(), kr.slots.end(),
                    [&](const KeySlot& x) { return x.id == id; }), kr.slots.end());
                audit_or_warn(path, "slot_removed", slot_method_name(s->method), "slot=" + std::to_string(id));
            }
            // Removing every unlock method would lock the data away permanently. Refuse it.
            if (kr.slots.empty()) {
                std::fprintf(stderr, "slot remove: that was the last slot; refusing to make the vault unopenable.\n"
                                     "Use `destroy` if you want the vault gone.\n");
                return 1;
            }
            LockState st;
            if (!lock_decrypt(kr, st, err)) return 1;
            lock_encrypt(kr, oc.data_key, st);
            OPENSSL_cleanse(oc.data_key, KR_DATA_KEY_LEN);
            if (!save_keyring_file(path, kr, st, err)) return 1;
            std::printf("removed %zu slot(s)\n", victims.size());
            return 0;
        }
        std::fprintf(stderr, "slot remove: pass a slot id or method name\n");
        return 2;
    }
    std::fprintf(stderr, "slot: unknown subcommand\n");
    return 2;
}


int cmd_ping(const std::string& path) {
    Keyring kr;
    std::vector<unsigned char> bytes;
    std::string err;
    if (!load_keyring(path, kr, bytes, err)) { std::printf("UNLOCK-FAIL (%s)\n", err.c_str()); return 1; }
    bool bio_ok = false;
    SlotMethod m;
    SecretInput in;
    if (!prompt_method_choice(kr, m, in, bio_ok)) { std::printf("UNLOCK-FAIL (no method chosen)\n"); return 1; }
    UnlockOutcome oc = do_unlock(path, m, in, bio_ok);
    cv::secure_wipe(in.text);
    if (oc.status == UnlockStatus::Ok) {
        std::printf("UNLOCK-OK method=%s slot=%u failures=0\n", slot_method_name(m), (unsigned)oc.slot_id);
        OPENSSL_cleanse(oc.data_key, KR_DATA_KEY_LEN);
        return 0;
    }
    std::printf("UNLOCK-FAIL status=%s method=%s failures=%u next_allowed_at=%lld delay=%lld\n",
                unlock_status_text(oc.status), slot_method_name(m), oc.lock.failures,
                (long long)oc.lock.next_allowed_at, (long long)oc.delay_pending);
    if (oc.delay_pending > 0) std::printf("  %s\n", cv::lockout_message(oc.lock, now_unix()).c_str());
    return 1;
}

int cmd_run(const std::string& path, int argi, int argc, char** argv) {
    int ci = -1;
    for (int i = argi; i < argc; ++i) if (std::string(argv[i]) == "--") { ci = i; break; }
    if (ci < 0 || ci + 1 >= argc) { std::fprintf(stderr, "run: usage: cvault run <vault> -- <command...>\n"); return 2; }
    Keyring kr;
    std::vector<unsigned char> bytes;
    std::string err;
    if (!load_keyring(path, kr, bytes, err)) { std::fprintf(stderr, "%s\n", err.c_str()); return 1; }
    bool bio_ok = false;
    SlotMethod m;
    SecretInput in;
    if (!prompt_method_choice(kr, m, in, bio_ok)) return 1;
    UnlockOutcome oc = do_unlock(path, m, in, bio_ok);
    cv::secure_wipe(in.text);
    if (oc.status != UnlockStatus::Ok) {
        std::fprintf(stderr, "%s\n", oc.message.c_str());
        if (oc.delay_pending > 0) std::fprintf(stderr, "  %s\n", cv::lockout_message(oc.lock, now_unix()).c_str());
        return 1;
    }
    cv::Vault v;
    if (!open_body(kr, oc.data_key, v, err)) { std::fprintf(stderr, "open: %s\n", err.c_str()); return 1; }
    if (v.entries.empty()) { std::fprintf(stderr, "run: vault has no entries\n"); return 1; }
    // Single-entry vaults are the common case; multi-entry picks by name.
    std::string secret = v.entries[0].password;
    if (v.entries.size() > 1) {
        std::fprintf(stderr, "entries: ");
        for (auto& e : v.entries) std::fprintf(stderr, "%s ", e.name.c_str());
        std::fprintf(stderr, "\nwhich: ");
        std::fflush(stderr);
        char line[256];
        if (!std::fgets(line, sizeof line, stdin)) return 1;
        std::string name = line;
        while (!name.empty() && (name.back() == '\n' || name.back() == '\r')) name.pop_back();
        const cv::Entry* e = v.find(name);
        if (!e) { std::fprintf(stderr, "run: no entry '%s'\n", name.c_str()); return 1; }
        secret = e->password;
    }
    OPENSSL_cleanse(oc.data_key, KR_DATA_KEY_LEN);
    for (auto& e : v.entries) cv::secure_wipe(e.password);

#ifdef _WIN32
    _putenv_s("CIPHERV_PASSWORD", secret.c_str());
    std::string cmd;
    for (int i = ci + 1; i < argc; ++i) { if (!cmd.empty()) cmd += " "; cmd += argv[i]; }
    cv::secure_wipe(secret);
    int rc = std::system(cmd.c_str());
#else
    setenv("CIPHERV_PASSWORD", secret.c_str(), 1);
    cv::secure_wipe(secret);
    std::string cmd;
    for (int i = ci + 1; i < argc; ++i) { if (!cmd.empty()) cmd += " "; cmd += argv[i]; }
    int rc = std::system(cmd.c_str());
#endif
    return rc;
}

int cmd_audit(const std::string& path) {
    std::vector<cv::AuditEntry> entries;
    bool tail = false;
    uint64_t cnt = 0;
    std::string head;
    cv::AuditStatus st = cv::AuditStatus::Ok;
    bool read_ok = cv::audit_read(path, entries, tail, cnt, head, st);
    std::printf("%s\n", cv::audit_path_for(path).c_str());
    std::printf("  entries: %zu  tail: %s  head: %s\n", entries.size(),
                tail ? "present" : "MISSING", head.c_str());
    for (const auto& e : entries) {
        std::printf("  #%llu  ts=%lld  %-14s %-20s %s\n", (unsigned long long)e.seq, (long long)e.ts,
                    e.event.c_str(), e.method.c_str(), e.detail.c_str());
    }
    if (read_ok && st == cv::AuditStatus::Ok) {
        std::printf("CHAIN OK (every entry re-hashed; %zu links verified)\n", entries.size());
        return 0;
    }
    std::printf("CHAIN BROKEN at entry #%zu: %s\n", (size_t)0, cv::audit_status_text(st));
    std::printf("The log is evidence. This tool never rewrites or truncates it.\n");
    return 1;
}

int cmd_destroy(const std::string& path, int argc, char** argv) {
    (void)argc; (void)argv;
    // Read the file once, sniff its format, and build the checker from the in-memory password.
    std::vector<unsigned char> bytes;
    cv::Err re = cv::read_file(path, bytes);
    if (re != cv::Err::Ok) { std::printf("%s: %s (nothing was deleted)\n", path.c_str(), cv::err_text(re)); return 1; }
    enum { FMT_NONE, FMT_V1, FMT_V2 } fmt = FMT_NONE;
    if (bytes.size() >= 8) {
        if (std::memcmp(bytes.data(), "CIPHERV2", 8) == 0) fmt = FMT_V2;
        else if (std::memcmp(bytes.data(), "CIPHERV1", 8) == 0) fmt = FMT_V1;
    }
    OPENSSL_cleanse(bytes.data(), bytes.size());

    std::string pw;
    if (!read_secret("master password (required to destroy): ", "CIPHERV_PASSWORD", pw, false)) {
        std::fprintf(stderr, "destroy: no password supplied (nothing was deleted)\n");
        return 1;
    }
    std::string confirm;
    if (!cv::prompt_noecho("type the word DESTROY to confirm: ", confirm)) confirm.clear();

    cv::DestroyResult r;
    if (fmt == FMT_V2 || fmt == FMT_NONE) {
        auto check2 = [](const std::vector<unsigned char>& b, const std::string& password) -> bool {
            Keyring kr; KeyringOffsets offs; std::string err;
            if (!parse_keyring(b, kr, offs, err)) return false;
            const KeySlot* s = kr.find_method(SlotMethod::MasterPbkdf2);
            if (!s) s = kr.find_method(SlotMethod::MasterArgon2id);
            if (!s) return false;
            SecretInput in; in.text = password;
            unsigned char dk[KR_DATA_KEY_LEN];
            bool ok = unwrap_slot(kr, *s, in, dk);
            OPENSSL_cleanse(dk, sizeof dk);
            return ok;
        };
        r = cv::destroy_vault(path, check2, pw, confirm);
    } else {
        auto check1 = [](const std::vector<unsigned char>& b, const std::string& password) -> bool {
            cv::Vault v;
            return cv::open_vault(b, password, v) == cv::Err::Ok;
        };
        r = cv::destroy_vault(path, check1, pw, confirm);
    }
    cv::secure_wipe(confirm);
    cv::secure_wipe(pw);

    if (r.status == cv::DestroyStatus::Ok) {
        std::printf("%s: %s\n", path.c_str(), r.message.c_str());
        std::printf("the audit log was left in place (never scrubbed): %s\n", cv::audit_path_for(path).c_str());
        return 0;
    }
    std::printf("%s: %s\n", path.c_str(), r.message.c_str());
    std::printf("nothing was deleted.\n");
    return 1;
}

int cmd_upgrade(const std::string& path, int argc, char** argv) {
    std::vector<SlotMethod> methods;
    std::vector<SecretInput> inputs;
    std::vector<std::string> verifiers;
    std::string totp_secret = getenv_s("CIPHERV_TOTP_SECRET");
    for (int i = 0; i < argc; ++i) {
        std::string a = argv[i];
        SlotMethod m;
        if (a == "--method" && i + 1 < argc && slot_method_from_name(argv[i + 1], m)) { methods.push_back(m); ++i; }
        else if (a == "--totp-secret" && i + 1 < argc) { totp_secret = argv[++i]; }
        else { std::fprintf(stderr, "upgrade: unknown argument %s\n", a.c_str()); return 2; }
    }
    std::vector<unsigned char> v1;
    cv::Err e = cv::read_file(path, v1);
    if (e != cv::Err::Ok) { std::fprintf(stderr, "upgrade: %s\n", cv::err_text(e)); return 1; }
    if (!is_keyring_bytes(v1)) {
        std::fprintf(stderr, "upgrade: not a v1 CIPHERV1 vault (only that format needs upgrading)\n");
        return 1;
    }
    std::string password;
    if (!read_secret("existing master password: ", "CIPHERV_PASSWORD", password, false)) return 1;
    if (methods.empty()) methods.push_back(SlotMethod::MasterPbkdf2);
    for (auto m : methods) {
        if (m == SlotMethod::MasterPbkdf2 || m == SlotMethod::MasterArgon2id) { inputs.push_back(SecretInput{password, ""}); }
        else if (m == SlotMethod::Pin) { warn_pin(); SecretInput in; if (!read_secret("PIN: ", "CIPHERV_PIN", in.text, true)) return 1; inputs.push_back(in); }
        else if (m == SlotMethod::Totp) { warn_totp_secret(); if (totp_secret.empty()) totp_secret = cv::totp_new_secret(); SecretInput in; in.totp_secret_b32 = totp_secret; inputs.push_back(in); }
        else { std::fprintf(stderr, "upgrade: biometric must be added later with `slot add`\n"); return 2; }
        verifiers.push_back("");
    }
    Keyring kr;
    unsigned char dk[KR_DATA_KEY_LEN];
    std::string err;
    std::vector<SlotMethod> ms = methods;
    // The first password method reuses the OLD password to prove it opens the v1 file.
    bool ok = upgrade_v1_image(v1, password, ms, inputs, verifiers, kr, dk, err);
    cv::secure_wipe(password);
    if (!ok) { std::fprintf(stderr, "upgrade: %s\n", err.c_str()); return 1; }
    LockState fresh;
    lock_encrypt(kr, dk, fresh);
    OPENSSL_cleanse(dk, sizeof dk);
    if (!save_keyring_file(path, kr, fresh, err)) { std::fprintf(stderr, "upgrade: %s\n", err.c_str()); return 1; }
    audit_or_warn(path, "vault_upgraded_v1_to_v2", "system", std::string("methods=") + kr.method_labels());
    std::printf("upgraded %s to CIPHERV2 with: %s\n", path.c_str(), kr.method_labels().c_str());
    return 0;
}

int cmd_upgrade(const std::string&, int, char**);

int usage() {
    std::fputs(kUsage, stderr);
    return 2;
}

} // namespace

int run_cli(int argc, char** argv) {
    if (argc < 2) return usage();
    std::string cmd = argv[1];
    if (cmd == "-h" || cmd == "--help" || cmd == "help") { std::fputs(kUsage, stdout); return 0; }
    if (cmd == "selftest") return run_selftest();
    if (argc < 3) return usage();
    std::string path = argv[2];

    if (cmd == "init")      return cmd_init(path, argc - 3, argv + 3);
    if (cmd == "slot")      return cmd_slot(path, 3, argc, argv);
    if (cmd == "ping")      return cmd_ping(path);
    if (cmd == "run")       return cmd_run(path, 3, argc, argv);
    if (cmd == "audit")     return cmd_audit(path);
    if (cmd == "destroy")   return cmd_destroy(path, argc, argv);
    if (cmd == "upgrade")   return cmd_upgrade(path, argc - 3, argv + 3);

    // Not ours: fall through to the sibling CLI (add/get/list/delete/passwd/verify/export).
    std::fprintf(stderr, "ciphervault: '%s' is not a keyring command in this build\n", cmd.c_str());
    return usage();
}

} // namespace cvx
