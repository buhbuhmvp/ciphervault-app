// CipherVault — C++ port. cli.cpp
// Verbs per SPEC §5 + selftest. Master password only ever from a no-echo prompt or
// CIPHERV_PASSWORD. argv is never a password source.
#include "vault.hpp"

#include <openssl/crypto.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <iostream>
#include <string>
#include <vector>

namespace cv {

// ---- password acquisition ---------------------------------------------------

static bool use_env_password() {
    const char* v = std::getenv("CIPHERV_PASSWORD");
    return v != nullptr;
}

// Pull the password with an explicit, visible warning when env is used, per SPEC.
static bool get_master_password(const std::string& label, std::string& out) {
    if (use_env_password()) {
        std::fprintf(stderr,
            "warning: master password taken from CIPHERV_PASSWORD. Environment variables are\n"
            "         readable by child processes and (on some systems) by other users.\n"
            "         Prefer the interactive prompt for real vaults.\n");
        out = std::getenv("CIPHERV_PASSWORD");
        return !out.empty();
    }
    if (!prompt_noecho(label, out)) return false;
    if (out.empty()) {
        std::fprintf(stderr, "error: empty master password\n");
        return false;
    }
    return true;
}

// ---- audit log (explicit, append-only; deletion is logged, never hidden) ----

static void audit_log(const std::string& vault_path, const std::string& action,
                      const std::string& detail) {
    std::string logp = vault_path + ".audit.log";
    std::FILE* f = std::fopen(logp.c_str(), "ab");
    if (!f) return; // logging failure must not break the operation
    // ISO-8601 UTC timestamp
    std::time_t t = std::time(nullptr);
    std::tm tmv{};
#ifdef _WIN32
    gmtime_s(&tmv, &t);
#else
    gmtime_r(&t, &tmv);
#endif
    char ts[32];
    std::strftime(ts, sizeof ts, "%Y-%m-%dT%H:%M:%SZ", &tmv);
    std::fprintf(f, "%s action=%s detail=%s\n", ts, action.c_str(), detail.c_str());
    std::fclose(f);
}

// ---- helpers ---------------------------------------------------------------

static int fail(const char* msg) {
    std::fprintf(stderr, "error: %s\n", msg);
    return 1;
}
static int fail_err(Err e) {
    std::fprintf(stderr, "error: %s\n", err_text(e));
    return (e == Err::WrongPassword) ? 2 : 1;
}

static bool load(const std::string& path, const std::string& password, Vault& v) {
    std::vector<unsigned char> bytes;
    Err e = read_file(path, bytes);
    if (e != Err::Ok) { fail_err(e); return false; }
    e = open_vault(bytes, password, v);
    if (e != Err::Ok) { fail_err(e); return false; }
    return true;
}

static bool save(const std::string& path, const std::string& password, const Vault& v) {
    std::vector<unsigned char> bytes;
    Err e = seal_vault(v, password, bytes);
    if (e != Err::Ok) { fail_err(e); return false; }
    e = write_atomic(path, bytes);
    if (e != Err::Ok) { fail_err(e); return false; }
    return true;
}

// A vault path must not exist for init; refuse to clobber silently.
static bool file_exists(const std::string& p) {
    std::FILE* f = std::fopen(p.c_str(), "rb");
    if (f) { std::fclose(f); return true; }
    return false;
}

// First-run master password: prompt twice unless env is used.
static bool new_master_password(std::string& pw) {
    if (use_env_password()) {
        std::fprintf(stderr,
            "warning: master password taken from CIPHERV_PASSWORD (automation).\n"
            "         Env vars are visible to child processes; do not use for a real vault.\n");
        pw = std::getenv("CIPHERV_PASSWORD");
        if (pw.empty()) { std::fprintf(stderr, "error: empty CIPHERV_PASSWORD\n"); return false; }
        return true;
    }
    std::string a, b;
    if (!prompt_noecho("master password: ", a)) return false;
    if (!prompt_noecho("repeat master password: ", b)) { secure_wipe(a); return false; }
    if (a != b) {
        secure_wipe(a); secure_wipe(b);
        std::fprintf(stderr, "error: passwords do not match\n");
        return false;
    }
    if (a.empty()) {
        secure_wipe(a); secure_wipe(b);
        std::fprintf(stderr, "error: master password must not be empty\n");
        return false;
    }
    pw = a;
    secure_wipe(b);
    return true;
}

// Explicit typed confirmation for destructive actions.
static bool confirm_typed(const std::string& prompt, const std::string& expect) {
    if (use_env_password()) {
        // Fully non-interactive automation: still require an explicit flag, printed below.
        if (std::getenv("CIPHERV_YES")) return true;
    }
    std::string ans;
    std::fprintf(stderr, "%s", prompt.c_str());
    std::fflush(stderr);
    if (!prompt_noecho("", ans)) return false;
    bool ok = (ans == expect);
    secure_wipe(ans);
    if (!ok) std::fprintf(stderr, "aborted: confirmation did not match\n");
    return ok;
}

// ---- verbs -----------------------------------------------------------------

static int cmd_init(const std::string& path) {
    if (file_exists(path)) {
        std::fprintf(stderr, "error: %s already exists; refusing to overwrite\n", path.c_str());
        return 1;
    }
    std::string pw;
    if (!new_master_password(pw)) return 1;
    Vault v; // empty
    bool ok = save(path, pw, v);
    secure_wipe(pw);
    if (!ok) return 1;
    audit_log(path, "init", "created");
    std::printf("created vault %s (format v1, kdf=pbkdf2-hmac-sha256/%d, aes-256-gcm)\n",
                path.c_str(), PBKDF2_ITERS);
    return 0;
}

static int cmd_add(const std::string& path, const std::string& name) {
    std::string pw;
    if (!get_master_password("master password: ", pw)) return 1;
    Vault v;
    if (!load(path, pw, v)) { secure_wipe(pw); return 1; }

    Entry e;
    std::string line;
    std::fprintf(stderr, "username: ");
    std::fflush(stderr);
    if (std::getline(std::cin, line)) e.username = line;
    std::fprintf(stderr, "url (optional): ");
    std::fflush(stderr);
    if (std::getline(std::cin, line)) e.url = line;
    std::fprintf(stderr, "notes (optional): ");
    std::fflush(stderr);
    if (std::getline(std::cin, line)) e.notes = line;

    std::string entry_pw;
    if (!prompt_noecho("password for entry (blank = generate): ", entry_pw)) {
        secure_wipe(pw);
        return 1;
    }
    if (entry_pw.empty()) {
        unsigned char rnd[24];
        if (!random_bytes(rnd, sizeof rnd)) { secure_wipe(pw); return fail("CSPRNG failure"); }
        static const char* AB = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_=+";
        std::string gen;
        for (unsigned char b : rnd) gen.push_back(AB[b % (sizeof(AB) - 1)]);
        entry_pw = gen;
        std::fprintf(stderr, "generated password: %s\n", gen.c_str());
        secure_wipe(gen);
    }
    e.password = entry_pw;
    secure_wipe(entry_pw);

    bool existed = (v.find(name) != nullptr);
    v.other(name, e); // add or update by name
    bool ok = save(path, pw, v);
    secure_wipe(pw);
    if (!ok) return 1;
    audit_log(path, existed ? "update" : "add", name);
    std::printf("%s entry '%s'\n", existed ? "updated" : "added", name.c_str());
    return 0;
}

static int cmd_get(const std::string& path, const std::string& name) {
    std::string pw;
    if (!get_master_password("master password: ", pw)) return 1;
    Vault v;
    if (!load(path, pw, v)) { secure_wipe(pw); return 1; }
    secure_wipe(pw);
    const Entry* e = v.find(name);
    if (!e) {
        std::fprintf(stderr, "error: no entry named '%s'\n", name.c_str());
        return 1;
    }
    // stdout ONLY: the password. Nothing else goes to stdout so `$(...)` capture is clean.
    std::printf("%s\n", e->password.c_str());
    return 0;
}

static int cmd_list(const std::string& path) {
    std::string pw;
    if (!get_master_password("master password: ", pw)) return 1;
    Vault v;
    if (!load(path, pw, v)) { secure_wipe(pw); return 1; }
    secure_wipe(pw);
    // Column layout: name and username. NEVER the password (SPEC §5).
    size_t w = 4;
    for (const auto& e : v.entries) if (e.name.size() > w) w = e.name.size();
    std::printf("%-*s  %s\n", (int)w, "NAME", "USERNAME");
    for (const auto& e : v.entries) {
        std::printf("%-*s  %s\n", (int)w, e.name.c_str(), e.username.c_str());
    }
    std::printf("-- %zu entr%s\n", v.entries.size(), v.entries.size() == 1 ? "y" : "ies");
    return 0;
}

static int cmd_delete(const std::string& path, const std::string& name) {
    std::string pw;
    if (!get_master_password("master password: ", pw)) return 1;
    Vault v;
    if (!load(path, pw, v)) { secure_wipe(pw); return 1; }
    if (!v.find(name)) {
        secure_wipe(pw);
        std::fprintf(stderr, "error: no entry named '%s'\n", name.c_str());
        return 1;
    }
    // Explicit confirmation. Logged below either way.
    if (!confirm_typed("type the entry name to confirm deletion: ", name)) {
        secure_wipe(pw);
        audit_log(path, "delete-declined", name);
        return 1;
    }
    v.remove(name);
    bool ok = save(path, pw, v);
    secure_wipe(pw);
    if (!ok) return 1;
    audit_log(path, "delete", name);
    std::printf("deleted entry '%s' (recorded in %s.audit.log)\n", name.c_str(), path.c_str());
    return 0;
}

static int cmd_passwd(const std::string& path) {
    std::string oldpw;
    if (!get_master_password("current master password: ", oldpw)) return 1;
    Vault v;
    if (!load(path, oldpw, v)) { secure_wipe(oldpw); return 1; }

    std::string newpw;
    if (use_env_password()) {
        std::fprintf(stderr, "error: passwd needs an interactive prompt for the NEW password\n");
        secure_wipe(oldpw);
        return 1;
    }
    std::string a, b;
    if (!prompt_noecho("new master password: ", a) ||
        !prompt_noecho("repeat new master password: ", b)) {
        secure_wipe(oldpw); secure_wipe(a); secure_wipe(b);
        return 1;
    }
    if (a != b || a.empty()) {
        secure_wipe(oldpw); secure_wipe(a); secure_wipe(b);
        std::fprintf(stderr, "error: %s\n", a.empty() ? "password must not be empty" : "passwords do not match");
        return 1;
    }
    newpw = a;
    secure_wipe(a); secure_wipe(b);

    // Re-encrypt the whole vault: fresh salt, fresh nonce (seal_vault does both).
    bool ok = save(path, newpw, v);
    secure_wipe(oldpw);
    secure_wipe(newpw);
    if (!ok) return 1;
    audit_log(path, "passwd", "master rotated");
    std::printf("master password rotated; vault re-encrypted with a fresh salt and nonce\n");
    return 0;
}

static int cmd_verify(const std::string& path) {
    std::string pw;
    if (!get_master_password("master password: ", pw)) return 1;
    std::vector<unsigned char> bytes;
    Err e = read_file(path, bytes);
    if (e != Err::Ok) { secure_wipe(pw); return fail_err(e); }
    Header h;
    e = parse_header(bytes, h);
    if (e != Err::Ok) {
        secure_wipe(pw);
        std::fprintf(stderr, "FAIL format: %s\n", err_text(e));
        return 1;
    }
    Vault v;
    e = open_vault(bytes, pw, v);
    secure_wipe(pw);
    std::printf("format: v1 magic=CIPHERV1 cipher=aes-256-gcm kdf=%d params(mem=%u iters=%u par=%u) bytes=%zu\n",
                h.kdf_id, (unsigned)h.kdf_mem_kib, (unsigned)h.kdf_iters, (unsigned)h.parallelism,
                bytes.size());
    if (e != Err::Ok) {
        std::fprintf(stderr, "FAIL integrity: %s\n", err_text(e));
        return (e == Err::WrongPassword) ? 2 : 1;
    }
    std::printf("OK integrity: GCM tag valid, %zu entries parsed\n", v.entries.size());
    return 0;
}

static int cmd_export(const std::string& path, const std::string& out_path, bool force) {
    if (!force) {
        std::fprintf(stderr,
            "error: export writes plaintext JSON to disk — it requires --force.\n"
            "usage: cvault export <vault> <out.json> --force\n");
        return 1;
    }
    std::string pw;
    if (!get_master_password("master password: ", pw)) return 1;
    Vault v;
    if (!load(path, pw, v)) { secure_wipe(pw); return 1; }
    secure_wipe(pw);

    std::fprintf(stderr,
        "WARNING: the file you are about to write contains every password in PLAINTEXT.\n"
        "         Delete it as soon as you are done; it is not encrypted.\n");
    if (!confirm_typed("type EXPORT to confirm: ", "EXPORT")) {
        audit_log(path, "export-declined", out_path);
        return 1;
    }
    std::string json = vault_to_json(v);
    std::vector<unsigned char> raw(json.begin(), json.end());
    Err e = write_atomic(out_path, raw);
    secure_wipe(json);
    if (e != Err::Ok) return fail_err(e);
    audit_log(path, "export", out_path);
    std::printf("exported %zu entries to %s as plaintext JSON\n", v.entries.size(), out_path.c_str());
    return 0;
}

// ---- dispatch --------------------------------------------------------------

static void usage() {
    std::fprintf(stderr,
        "CipherVault (C++) — vault format v1\n\n"
        "  cvault init   <vault>              create a vault (prompts twice)\n"
        "  cvault add    <vault> <name>       add/update an entry\n"
        "  cvault get    <vault> <name>       print one password (stdout only)\n"
        "  cvault list   <vault>              names + usernames, never passwords\n"
        "  cvault delete <vault> <name>       delete an entry (typed confirmation, logged)\n"
        "  cvault passwd <vault>              rotate master password (re-encrypts all)\n"
        "  cvault verify <vault>              integrity check\n"
        "  cvault export <vault> <out.json> --force\n"
        "  cvault selftest                    built-in crypto assertions\n\n"
        "master password: no-echo prompt, or CIPHERV_PASSWORD (automation only — warns).\n"
        "Never pass a password as an argument.\n");
}

int selftest(); // in cli_selftest.cpp

int run_cli(int argc, char** argv) {
    if (argc < 2) { usage(); return 2; }
    std::string verb = argv[1];

    // Reject "master password in argv" patterns early and loudly.
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--password" || a == "-p" || a.rfind("--password=", 0) == 0) {
            return fail("passwords are never accepted as arguments (argv is visible to every process). "
                        "Use the prompt or CIPHERV_PASSWORD.");
        }
    }
    bool force = false;
    std::vector<std::string> pos;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--force") force = true;
        else pos.push_back(a);
    }

    if (verb == "selftest")   return selftest();
    if (verb == "--version" || verb == "-V") {
        std::printf("ciphervault-cpp 1.0.0 (format v1, kdf=pbkdf2-hmac-sha256/%u, aes-256-gcm)\n",
                    PBKDF2_ITERS);
        return 0;
    }
    if (verb == "--help" || verb == "-h" || verb == "help") { usage(); return 0; }

    if (verb == "init") {
        if (pos.size() != 1) { usage(); return 2; }
        return cmd_init(pos[0]);
    }
    if (verb == "add") {
        if (pos.size() != 2) { usage(); return 2; }
        return cmd_add(pos[0], pos[1]);
    }
    if (verb == "get") {
        if (pos.size() != 2) { usage(); return 2; }
        return cmd_get(pos[0], pos[1]);
    }
    if (verb == "list") {
        if (pos.size() != 1) { usage(); return 2; }
        return cmd_list(pos[0]);
    }
    if (verb == "delete") {
        if (pos.size() != 2) { usage(); return 2; }
        return cmd_delete(pos[0], pos[1]);
    }
    if (verb == "passwd") {
        if (pos.size() != 1) { usage(); return 2; }
        return cmd_passwd(pos[0]);
    }
    if (verb == "verify") {
        if (pos.size() != 1) { usage(); return 2; }
        return cmd_verify(pos[0]);
    }
    if (verb == "export") {
        if (pos.size() != 2) { usage(); return 2; }
        return cmd_export(pos[0], pos[1], force);
    }
    std::fprintf(stderr, "error: unknown verb '%s'\n\n", verb.c_str());
    usage();
    return 2;
}

} // namespace cv
