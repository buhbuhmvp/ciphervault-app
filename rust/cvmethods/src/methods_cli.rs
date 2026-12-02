//! CLI verbs: `add-method`, `unlock`, `destroy`, `audit-verify`, plus `lockout-status`.
//!
//! Integration into the main binary (rust/src/main.rs and cli.rs):
//! ```ignore
//! // main.rs
//! mod audit; mod keyring; mod lockout; mod methods_cli;
//! // cli.rs::run(), in the `match cmd.as_str()` block:
//! "add-method" | "unlock" | "destroy" | "audit-verify" | "lockout-status" =>
//!     crate::methods_cli::run(&cmd, &positional, &flags),
//! ```
//!
//! Empty branch bodies (adding methods to a vault, destroy); skip: see methods_cli::run.
//!
//! All file I/O goes through `crate::store`, all crypto through `crate::crypto` / `crate::format`,
//! so a vault stays format v1 (magic `CIPHERV1`, same header, AES-256-GCM).
//!
//! Secrets come from a no-echo prompt, or — for tests and automation only — environment
//! variables named on every use. Never from argv.

use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::audit;
use crate::cli::{CliError, Entry, VaultData};
use crate::crypto;
use crate::format::{self, SALT_LEN};
use crate::keyring::{self, Keyring, KeyringError, MethodParams};
use crate::lockout::{Lockout, Sidecar};
use crate::store;

// ---------------------------------------------------------------- small helpers

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn read_secret(prompt: &str, env_name: &str) -> Result<Zeroizing<String>, CliError> {
    if let Some(v) = env(env_name) {
        eprintln!("warning: reading a secret from {} (automation path — visible to same-user processes)", env_name);
        return Ok(Zeroizing::new(v));
    }
    let p = rpassword::prompt_password(prompt)
        .map_err(|e| CliError::Password(format!("prompt failed: {}", e)))?;
    if p.is_empty() {
        return Err(CliError::Password("empty input".into()));
    }
    Ok(Zeroizing::new(p))
}

fn read_master() -> Result<Zeroizing<String>, CliError> {
    read_secret("Master password: ", "CIPHERV_PASSWORD")
}

fn read_pin(prompt: &str) -> Result<Zeroizing<String>, CliError> {
    let p = read_secret(prompt, "CIPHERV_PIN")?;
    if p.len() < 4 || !p.bytes().all(|c| c.is_ascii_digit()) {
        return Err(CliError::Password("PIN must be at least 4 digits, numeric only".into()));
    }
    Ok(p)
}

fn log_path_for(vault: &Path) -> PathBuf {
    if let Some(p) = std::env::var_os("CIPHERV_AUDIT_LOG") {
        return PathBuf::from(p);
    }
    vault.with_extension("audit.log")
}

fn vault_path(s: &str) -> PathBuf {
    PathBuf::from(s)
}

fn log(vault: &Path, event: &str, detail: &str, result: &str) {
    let _ = audit::append(&log_path_for(vault), event, detail, result);
}

fn kerr(e: KeyringError) -> CliError {
    CliError::Data(e.to_string())
}

/// Parse the vault's magic + header (no key material needed) and return its salt.
fn vault_salt(path: &Path) -> Result<([u8; SALT_LEN], u8), CliError> {
    let raw = store::load(path).map_err(CliError::Store)?;
    let vb = format::VaultBytes::parse(&raw)
        .map_err(|e| CliError::Data(format!("{}: {}", path.display(), e)))?;
    Ok((vb.header.salt, vb.header.kdf_id))
}

/// Open the content with a DEK: decrypt the v1 file, parse JSON, drop the key material.
fn open_with_dek(path: &Path, dek: &[u8; keyring::DATA_KEY_LEN]) -> Result<(VaultData, format::Header), CliError> {
    let raw = store::load(path).map_err(CliError::Store)?;
    // aes-gcm wants ciphertext||tag as one buffer (VaultBytes keeps them separate).
    let vb = format::VaultBytes::parse(&raw)
        .map_err(|e| CliError::Data(format!("{}: {}", path.display(), e)))?;
    let mut ct_and_tag = vb.ciphertext.clone();
    ct_and_tag.extend_from_slice(&vb.tag);
    let pt = crypto::open(dek, &vb.header.nonce, &vb.aad, &ct_and_tag)
        .map_err(CliError::Crypto)?;
    let header = vb.header;
    let data = VaultData::from_json(&pt).map_err(CliError::Data)?;
    Ok((data, header))
}

/// Seal the content under the DEK with an explicit salt, so the key-file's binding matches the
/// file's header exactly.
fn write_with_dek_salted(
    path: &Path,
    dek: &[u8; keyring::DATA_KEY_LEN],
    data: &VaultData,
    salt: [u8; SALT_LEN],
) -> Result<(), CliError> {
    let json = Zeroizing::new(data.to_json().into_bytes());
    if json.len() > u32::MAX as usize {
        return Err(CliError::Data("vault plaintext exceeds the 4 GiB format limit".into()));
    }
    let nonce = crypto::fresh_nonce()?;
    let header = format::new_header(format::KDF_ARGON2ID, salt, nonce, json.len() as u32);
    let hb = header.encode();
    let aad = &hb[0..format::AAD_LEN];
    let ct = crypto::seal(dek, &header.nonce, aad, &json)?;
    let file = format::VaultBytes::build(&header, &ct);
    store::save_atomic(path, &file).map_err(CliError::Store)?;
    Ok(())
}


/// Load the keyring for a vault, or explain exactly what is missing.
fn load_keyring(path: &Path) -> Result<Keyring, CliError> {
    match Keyring::load(path) {
        Ok(Some(k)) => Ok(k),
        Ok(None) => Err(CliError::Data(format!(
            "{} has no key-file ({}). A legacy vault has only a password slot; \
             run `ciphervault add-method {} password` to create one.",
            path.display(),
            keyring::keyring_path(path).display(),
            path.display()
        ))),
        Err(e) => Err(kerr(e)),
    }
}

/// One credential attempt in the fixed try-order: password, pin, totp, biometric.
enum Attempt {
    Password(Zeroizing<String>),
    Pin(Zeroizing<String>),
    /// The code is kept only to zeroize it on drop; the slot is keyed by the secret.
    Totp(#[allow(dead_code)] Zeroizing<String>),
    Biometric(Zeroizing<[u8; 32]>),
}

impl Attempt {
    fn confirm(&self, method: &str) -> Result<(), CliError> {
        // Each variant is constructed only by `acquire`, which already ran its liveness check.
        // This keeps the secret alive only for the duration of the unwrap and makes the
        // "which method produced this attempt" relationship explicit at the call site.
        let a = match (self, method) {
            (Attempt::Password(_), "password") => "password",
            (Attempt::Pin(_), "pin") => "pin",
            (Attempt::Totp(_), "totp") => "totp",
            (Attempt::Biometric(_), "biometric") => "biometric",
            _ => return Err(CliError::Data("attempt/method mismatch".into())),
        };
        debug_assert_eq!(a, method);
        Ok(())
    }
}

/// Prompt for one specific method's credential and run its liveness check.
fn acquire(method: &str, kr: &Keyring) -> Result<Attempt, CliError> {
    match method {
        "password" => {
            let pw = read_master()?;
            Ok(Attempt::Password(pw))
        }
        "pin" => {
            let pin = read_pin("PIN: ")?;
            Ok(Attempt::Pin(pin))
        }
        "totp" => {
            let secret = kr
                .totp_secret()
                .ok_or_else(|| CliError::Data("key-file has no TOTP secret".into()))?;
            let code = read_secret("TOTP code (6 digits): ", "CIPHERV_TOTP_CODE")?;
            keyring::verify_totp(&secret, &code, keyring::unix_now(), 1).map_err(kerr)?;
            Ok(Attempt::Totp(code))
        }
        "biometric" => {
            let cmd = match &kr.find("biometric").ok_or_else(|| {
                CliError::Data("key-file has no biometric slot".into())
            })?.method {
                MethodParams::Biometric { verifier_cmd } => verifier_cmd.clone(),
                _ => return Err(CliError::Data("biometric slot is malformed".into())),
            };
            let k = keyring::run_verifier(&cmd).map_err(kerr)?;
            Ok(Attempt::Biometric(k))
        }
        other => Err(CliError::Usage(format!("unknown method `{}`", other))),
    }
}

/// The KDF input for an attempt. TOTP uses the secret, not the code (see keyring module docs).
fn attempt_secret(a: &Attempt, kr: &Keyring) -> Result<Zeroizing<Vec<u8>>, CliError> {
    Ok(match a {
        Attempt::Password(p) | Attempt::Pin(p) => Zeroizing::new(p.as_bytes().to_vec()),
        Attempt::Totp(_) => kr
            .totp_secret()
            .ok_or_else(|| CliError::Data("key-file has no TOTP secret".into()))?,
        Attempt::Biometric(k) => Zeroizing::new(k.to_vec()),
    })
}

// ---------------------------------------------------------------- lockout gate

fn lockout_now(path: &Path) -> Result<(Sidecar, Lockout), CliError> {
    let sc = Sidecar::for_vault(path);
    let l = match sc.load() {
        Ok(l) => l,
        Err(e) => {
            log(path, "LOCKOUT", &e, "tampered");
            return Err(CliError::Data(format!(
                "{} — refusing to unlock. (Reset deliberately by deleting {} and {})",
                e,
                sc.path.display(),
                sc.key_path.display()
            )));
        }
    };
    let rem = l.remaining(keyring::unix_now());
    if rem > 0 {
        log(path, "UNLOCK", &format!("attempts={}", l.failed_attempts), "locked_out");
        return Err(CliError::Data(format!(
            "locked out: {} consecutive failed attempts. Try again in {} s.",
            l.failed_attempts, rem
        )));
    }
    Ok((sc, l))
}

fn fail(path: &Path, sc: &Sidecar, l: &mut Lockout, method: &str, why: &str) -> CliError {
    let d = l.record_failure(keyring::unix_now());
    let _ = sc.store(l);
    log(
        path,
        "UNLOCK",
        &format!("method={} attempts={} next_allowed_at={}", method, l.failed_attempts, l.next_allowed_at),
        &format!("fail: {}", why),
    );
    CliError::Data(format!(
        "unlock failed ({}). Failed attempt {} recorded and persisted; next attempt allowed in {} s.",
        why, l.failed_attempts, d
    ))
}

// ---------------------------------------------------------------- add-method

fn cmd_add_method(pos: &[&String], _flags: &[&String]) -> Result<(), CliError> {
    let method = pos
        .get(1)
        .map(|s| s.as_str())
        .ok_or_else(|| CliError::Usage("add-method needs <vault> <password|pin|totp|biometric>".into()))?;
    let path = vault_path(pos[0]);
    let (salt, _kdf) = vault_salt(&path)?;

    // An existing keyring requires the master password (or any working method) before we add
    // another path — an unlocked-only operation.
    if Keyring::is_existing(&path) {
        let (sc, mut l) = lockout_now(&path)?;
        let pw = read_new_password_for_addmethod()?;
        let kr_existing = load_keyring(&path)?;
        let dek = match kr_existing.open_slot("password", pw.as_bytes(), &salt) {
            Ok(d) => d,
            Err(e) => return Err(fail(&path, &sc, &mut l, "password", &format!("adding method {}: {}", method, e))),
        };
        l.record_success();
        let _ = sc.store(&l);
        let mut kr = kr_existing;
        add_to(&mut kr, method, &dek, &salt, &path)?;
        kr.store(&path).map_err(kerr)?;
        log(&path, "ADD_METHOD", &format!("method={}", method), "ok");
        println!("added `{}` unlock method to {}", method, path.display());
        println!("methods now: {}", kr.methods().join(", "));
        return Ok(());
    }

    // No key-file: first add-method on a plain password vault. Everything is computed *before*
    // the file is touched, so a rejected or failing add leaves the vault exactly as it was.
    if method == "password" {
        return Err(CliError::Data(format!(
            "{} is a single-password vault: the password slot already exists. \
             Add pin, totp or biometric to switch it to multi-method unlock.",
            path.display()
        )));
    }
    let pw = read_master()?;
    let raw = store::load(&path).map_err(CliError::Store)?;
    let (pt, _h) = crypto::open_vault(pw.as_bytes(), &raw).map_err(|(e, _)| CliError::Crypto(e))?;
    let data = VaultData::from_json(&pt).map_err(CliError::Data)?;

    // Build the whole new keyring first (mints the DEK, password slot + the requested slot).
    // The re-seal below draws a FRESH salt, so slots must be bound to that salt, not the old
    // one — otherwise the key-file would never open the converted vault.
    let dek = keyring::new_data_key().map_err(kerr)?;
    let mut new_salt = [0u8; SALT_LEN];
    crypto::random_bytes(&mut new_salt)?;
    let mut kr = Keyring::empty(&new_salt);
    kr.add_slot(MethodParams::Password, pw.as_bytes(), &dek, &new_salt).map_err(kerr)?;
    add_to(&mut kr, method, &dek, &new_salt, &path)?;

    // Only now write: re-seal the content under the DEK (with the salt the slots are bound to),
    // then the key-file.
    write_with_dek_salted(&path, &dek, &data, new_salt)?;
    kr.store(&path).map_err(kerr)?;
    log(&path, "ADD_METHOD", &format!("method={} migrated=dek", method), "ok");
    println!("converted {} to a key-slot vault and added `{}`", path.display(), method);
    println!("key-file: {}", keyring::keyring_path(&path).display());
    println!("methods now: {}", kr.methods().join(", "));
    Ok(())
}

fn read_new_password_for_addmethod() -> Result<Zeroizing<String>, CliError> {
    read_master()
}

fn add_to(kr: &mut Keyring, method: &str, dek: &[u8; keyring::DATA_KEY_LEN], salt: &[u8; SALT_LEN], path: &Path) -> Result<(), CliError> {
    if kr.has(method) {
        return Err(CliError::Data(format!("{} already has a `{}` method", path.display(), method)));
    }
    match method {
        "password" => {
            let pw = read_master()?;
            kr.add_slot(MethodParams::Password, pw.as_bytes(), dek, salt).map_err(kerr)?;
        }
        "pin" => {
            eprintln!("{}", keyring::PIN_WARNING);
            let a = read_pin("New PIN: ")?;
            let b = read_pin("Repeat PIN: ")?;
            if *a != *b {
                return Err(CliError::Password("PINs do not match".into()));
            }
            kr.add_slot(MethodParams::Pin { digits: a.len() }, a.as_bytes(), dek, salt).map_err(kerr)?;
        }
        "totp" => {
            let secret = keyring::random_totp_secret().map_err(kerr)?;
            let b32 = keyring::base32_encode(&secret);
            kr.add_slot(MethodParams::Totp { secret_b32: b32.clone() }, &secret, dek, salt).map_err(kerr)?;
            let now = keyring::unix_now();
            println!("TOTP secret (base32; SHA-1, 6 digits, 30 s): {}", b32);
            println!("current code: {}", keyring::totp_at_unix(&secret, now));
            println!("Store a copy OUTSIDE this vault (phone/authenticator): the slot's key is derived from");
            println!("this secret, and the 6-digit code is only a liveness check.");
        }
        "biometric" => {
            let cmd = env("CIPHERV_BIOMETRIC_VERIFIER").ok_or_else(|| {
                CliError::Password("set CIPHERV_BIOMETRIC_VERIFIER to the verifier command".into())
            })?;
            println!("IMPORTANT: this build does not call Windows Hello directly. The slot's key comes from");
            println!("running `{}`, which must exit 0 and print 64 hex chars after a real presence check.", cmd);
            println!("If that command prints a constant, this is a key file, not a biometric.");
            let k = keyring::run_verifier(&cmd).map_err(kerr)?;
            kr.add_slot(MethodParams::Biometric { verifier_cmd: cmd }, &k[..], dek, salt).map_err(kerr)?;
        }
        other => return Err(CliError::Usage(format!("unknown method `{}`", other))),
    }
    Ok(())
}

// ---------------------------------------------------------------- unlock

fn cmd_unlock(pos: &[&String], flags: &[&String]) -> Result<(), CliError> {
    let p = pos.first().ok_or_else(|| CliError::Usage("unlock needs a vault path".into()))?;
    let path = vault_path(p);
    let (salt, _) = vault_salt(&path)?;
    let kr = load_keyring(&path)?;
    kr.validate().map_err(kerr)?;
    let (sc, mut lk) = lockout_now(&path)?;

    let want = flags.iter().find_map(|f| f.strip_prefix("--method=").map(str::to_string));
    let order: Vec<&'static str> = match want.as_deref() {
        Some(m) => {
            if !kr.has(m) {
                return Err(CliError::Data(format!("key-file has no `{}` method", m)));
            }
            vec![match m {
                "password" => "password",
                "pin" => "pin",
                "totp" => "totp",
                "biometric" => "biometric",
                other => return Err(CliError::Usage(format!("unknown method `{}`", other))),
            }]
        }
        None => kr.slots.iter().map(|s| s.method.name()).collect(),
    };

    let mut last: Option<String> = None;
    for m in &order {
        let attempt = acquire(m, &kr)?;
        attempt.confirm(m)?;
        let secret = attempt_secret(&attempt, &kr)?;
        match kr.open_slot(m, &secret, &salt) {
            Ok(dek) => {
                let (data, _h) = open_with_dek(&path, &dek)?;
                lk.record_success();
                let _ = sc.store(&lk);
                log(&path, "UNLOCK", &format!("method={} entries={}", m, data.entries.len()), "ok");
                println!("unlocked {} with `{}` ({} entries)", path.display(), m, data.entries.len());
                println!("data-key fingerprint: {}", keyring::dek_fingerprint(&dek));
                println!("methods: {}", kr.methods().join(", "));
                return Ok(());
            }
            Err(e) => last = Some(e.to_string()),
        }
        let _ = attempt;
    }
    let why = last.unwrap_or_else(|| "no method matched".into());
    Err(fail(&path, &sc, &mut lk, &order.join("|"), &why))
}

// ---------------------------------------------------------------- destroy

fn looks_like_vault(path: &Path) -> Result<(), String> {
    let s = path.to_string_lossy().to_string();
    if s.is_empty() {
        return Err("empty path".into());
    }
    if s.contains('*') || s.contains('?') || s.contains('[') {
        return Err(format!("refusing `{}`: that is a glob pattern; name one vault file exactly", s));
    }
    let md = std::fs::symlink_metadata(path).map_err(|e| format!("{}: {}", s, e))?;
    if md.is_dir() {
        return Err(format!("refusing `{}`: it is a directory, not a vault file", s));
    }
    if !md.is_file() {
        return Err(format!("refusing `{}`: not a regular file", s));
    }
    use std::io::Read;
    let mut f = std::fs::File::open(path).map_err(|e| format!("{}: {}", s, e))?;
    let mut magic = [0u8; 8];
    f.read_exact(&mut magic)
        .map_err(|_| format!("refusing `{}`: shorter than the 8-byte magic", s))?;
    if &magic != format::MAGIC {
        return Err(format!("refusing `{}`: no CIPHERV1 magic — not a CipherVault file", s));
    }
    Ok(())
}

fn cmd_destroy(pos: &[&String], _flags: &[&String]) -> Result<(), CliError> {
    let p = pos.first().ok_or_else(|| CliError::Usage("destroy needs a vault path".into()))?;
    let path = vault_path(p);
    looks_like_vault(&path).map_err(CliError::Data)?;

    // Gate 1: master password. Verified by opening a slot (never by comparing to a stored copy).
    let pw = read_master()?;
    let (salt, _) = vault_salt(&path)?;
    let dek_ok = match Keyring::load(&path).map_err(kerr)? {
        Some(kr) => kr.open_slot("password", pw.as_bytes(), &salt).is_ok(),
        None => {
            // Legacy password vault: the password opens the file directly.
            let raw = store::load(&path).map_err(CliError::Store)?;
            crypto::open_vault(pw.as_bytes(), &raw).is_ok()
        }
    };
    if !dek_ok {
        log(&path, "DESTROY", "gate=password", "fail: wrong master password");
        return Err(CliError::Data("destroy refused: wrong master password — nothing deleted".into()));
    }

    // Gate 2: the word DESTROY typed in capitals.
    let word = read_secret("Type DESTROY (capitals) to overwrite and delete this vault: ", "CIPHERV_DESTROY_WORD")?;
    if word.trim() != "DESTROY" {
        log(&path, "DESTROY", "gate=confirmation", "cancelled: word not typed");
        return Err(CliError::Data("destroy cancelled: the word DESTROY was not typed — nothing deleted".into()));
    }

    // Overwrite with random bytes (same length), fsync, then unlink the single named file.
    let len = std::fs::metadata(&path).map_err(|e| CliError::Io(e.to_string()))?.len();
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut f = std::fs::OpenOptions::new().write(true).open(&path)
            .map_err(|e| CliError::Io(format!("{}: {}", path.display(), e)))?;
        let mut buf = vec![0u8; 64 * 1024];
        let mut left = len;
        f.seek(SeekFrom::Start(0)).map_err(|e| CliError::Io(e.to_string()))?;
        while left > 0 {
            let n = (left as usize).min(buf.len());
            crypto::random_bytes(&mut buf[..n])?;
            f.write_all(&buf[..n]).map_err(|e| CliError::Io(e.to_string()))?;
            left -= n as u64;
        }
        f.flush().ok();
        f.sync_all().map_err(|e| CliError::Io(e.to_string()))?;
    }
    std::fs::remove_file(&path).map_err(|e| CliError::Io(format!("{}: {}", path.display(), e)))?;

    // The key-file is part of this vault; the lockout sidecar is state about it. Neither is a log.
    let _ = std::fs::remove_file(keyring::keyring_path(&path));
    let sc = Sidecar::for_vault(&path);
    let _ = std::fs::remove_file(&sc.path);
    let _ = std::fs::remove_file(&sc.key_path);

    // Final audit entry, written after the delete. The audit log is never deleted or scrubbed.
    let head = audit::append(
        &log_path_for(&path),
        "DESTROY",
        &format!("vault={} bytes_overwritten={}", path.display(), len),
        "ok",
    )
    .map_err(|e| CliError::Io(e.to_string()))?;

    println!("destroyed {}: {} bytes overwritten with random data, file removed.", path.display(), len);
    println!("audit log kept at {} (head {})", log_path_for(&path).display(), head);
    Ok(())
}

// ---------------------------------------------------------------- audit-verify

fn cmd_audit_verify(pos: &[&String], flags: &[&String]) -> Result<(), CliError> {
    let p = pos.first().ok_or_else(|| CliError::Usage("audit-verify needs a vault or log path".into()))?;
    let arg = vault_path(p);
    let is_log = arg.extension().map(|e| e == "log" || e == "jsonl").unwrap_or(false);
    let logfile = if is_log { arg } else { log_path_for(&arg) };
    let as_json = flags.iter().any(|f| f.as_str() == "--json");
    match audit::verify(&logfile) {
        Ok(entries) => {
            let head = entries.last().map(|e| e.hash.clone()).unwrap_or_else(|| audit::GENESIS.to_string());
            if as_json {
                println!("{}", serde_json::json!({"log": logfile.display().to_string(), "entries": entries.len(), "head": head, "ok": true}));
            } else {
                println!("log:     {}", logfile.display());
                println!("entries: {}", entries.len());
                for e in entries.iter().take(5) {
                    println!("  #{} t={} {} {} {}", e.seq, e.at, e.event, e.result, e.detail);
                }
                println!("head:    {}", head);
                println!("RESULT: PASS — chain intact");
            }
            Ok(())
        }
        Err(e) => {
            if as_json {
                println!("{}", serde_json::json!({"log": logfile.display().to_string(), "ok": false, "error": e.to_string()}));
            }
            println!("RESULT: FAIL — {}", e);
            Err(CliError::Data(format!("audit chain failed: {}", e)))
        }
    }
}

// ---------------------------------------------------------------- lockout-status

fn cmd_lockout_status(pos: &[&String], _flags: &[&String]) -> Result<(), CliError> {
    let p = pos.first().ok_or_else(|| CliError::Usage("lockout-status needs a vault path".into()))?;
    let path = vault_path(p);
    let sc = Sidecar::for_vault(&path);
    match sc.load() {
        Ok(l) => {
            let now = keyring::unix_now();
            println!("failed_attempts: {}", l.failed_attempts);
            println!("last_failure_at: {}", l.last_failure_at);
            println!("next_allowed_at: {} (in {} s)", l.next_allowed_at, l.remaining(now));
            println!("delay_if_fail_now: {} s", crate::lockout::delay_for(l.failed_attempts + 1));
            println!("delay_cap: {} s", crate::lockout::delay_cap());
            Ok(())
        }
        Err(e) => Err(CliError::Data(e)),
    }
}

// ---------------------------------------------------------------- entry

pub fn run(cmd: &str, pos: &[&String], flags: &[&String]) -> Result<(), CliError> {
    match cmd {
        "add-method" => cmd_add_method(pos, flags),
        "unlock" => cmd_unlock(pos, flags),
        "destroy" => cmd_destroy(pos, flags),
        "audit-verify" => cmd_audit_verify(pos, flags),
        "lockout-status" => cmd_lockout_status(pos, flags),
        other => Err(CliError::Usage(format!("unknown command `{}`", other))),
    }
}

#[allow(dead_code)]
fn _unused(e: &Entry) {
    let _ = &e.name;
}
