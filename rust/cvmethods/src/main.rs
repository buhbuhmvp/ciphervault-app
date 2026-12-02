//! `cvmethods` test binary: the same verbs the main `ciphervault` binary will dispatch to.
//!
//! `cvmethods init <vault>` is a local stand-in for the parent agent's `init` so the tests can
//! build a password vault without depending on a tree that is mid-rewrite. Every other verb is
//! `methods_cli::run`, exactly what gets wired into `ciphervault`.

use std::process::ExitCode;

use cvmethods::cli::{self, CliError, VaultData};
use cvmethods::{crypto, format, keyring, methods_cli, store};
use zeroize::Zeroizing;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("usage: cvmethods <init|add|add-method|unlock|destroy|audit-verify|lockout-status|totp|selftest> ...");
        return ExitCode::from(2);
    }
    let cmd = &args[0];
    let pos: Vec<&String> = args[1..].iter().filter(|a| !a.starts_with("--")).collect();
    let flags: Vec<&String> = args[1..].iter().filter(|a| a.starts_with("--")).collect();

    let r: Result<(), CliError> = match cmd.as_str() {
        "init" => cmd_init(&pos),
        "add" => cmd_add(&pos),
        "list" => cmd_list(&pos),
        "get" => cmd_get(&pos),
        "totp" => cmd_totp(&pos),
        "selftest" => selftest(),
        other => methods_cli::run(other, &pos, &flags),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(CliError::Usage(m)) => {
            eprintln!("error: {}", m);
            ExitCode::from(2)
        }
        Err(e) => {
            eprintln!("error: {}", e);
            ExitCode::FAILURE
        }
    }
}

fn kerr(e: keyring::KeyringError) -> CliError {
    CliError::Data(e.to_string())
}

fn salt_of(path: &std::path::Path) -> Result<[u8; format::SALT_LEN], CliError> {
    let raw = store::load(path).map_err(CliError::Store)?;
    let vb = format::VaultBytes::parse(&raw).map_err(|e| CliError::Data(e.to_string()))?;
    Ok(vb.header.salt)
}

fn cmd_init(pos: &[&String]) -> Result<(), CliError> {
    let p = pos.first().ok_or_else(|| CliError::Usage("init needs a vault path".into()))?;
    let path = std::path::PathBuf::from(p.as_str());
    if path.exists() {
        return Err(CliError::Data(format!("{} already exists", path.display())));
    }
    let pw = cli::read_master_password("Master password: ")?;
    if pw.len() < 8 {
        return Err(CliError::Password("master password must be at least 8 characters".into()));
    }
    let data = VaultData::default();
    let json = Zeroizing::new(data.to_json().into_bytes());
    let file = crypto::seal_vault(pw.as_bytes(), &json, format::KDF_ARGON2ID)?;
    store::create_exclusive(&path, &file).map_err(CliError::Store)?;
    println!("created {} (format v1, legacy single-password vault)", path.display());
    Ok(())
}

/// Open with the DEK carried in the key-file, password slot.
fn open_password(path: &std::path::Path) -> Result<(VaultData, keyring::DataKey, [u8; format::SALT_LEN]), CliError> {
    let pw = cli::read_master_password("Master password: ")?;
    let salt = salt_of(path)?;
    let kr = match keyring::Keyring::load(path).map_err(kerr)? {
        Some(k) => k,
        None => {
            return Err(CliError::Data(
                "no key-file: run `add-method <vault> password` once to convert".into(),
            ))
        }
    };
    let dek = kr.open_slot("password", pw.as_bytes(), &salt).map_err(kerr)?;
    let raw = store::load(path).map_err(CliError::Store)?;
    let (pt, _) = crypto::open_vault(&dek[..], &raw).map_err(|(e, _)| CliError::Crypto(e))?;
    Ok((VaultData::from_json(&pt).map_err(CliError::Data)?, dek, salt))
}

fn cmd_add(pos: &[&String]) -> Result<(), CliError> {
    if pos.len() < 2 {
        return Err(CliError::Usage("add needs <vault> <name>".into()));
    }
    let path = std::path::PathBuf::from(pos[0].as_str());
    let name = pos[1].as_str();
    let (mut data, dek, _) = open_password(&path)?;
    let pw = std::env::var("CIPHERV_ENTRY_PASSWORD")
        .map_err(|_| CliError::Password("set CIPHERV_ENTRY_PASSWORD".into()))?;
    let user = std::env::var("CIPHERV_USERNAME").unwrap_or_default();
    let e = cli::Entry { name: name.into(), username: user, password: pw, notes: String::new() };
    match data.find(name) {
        Some(i) => data.entries[i] = e,
        None => data.entries.push(e),
    }
    let json = Zeroizing::new(data.to_json().into_bytes());
    let file = crypto::seal_vault(&dek[..], &json, format::KDF_ARGON2ID)?;
    store::save_atomic(&path, &file).map_err(CliError::Store)?;
    println!("entry `{}` written ({} entries)", name, data.entries.len());
    Ok(())
}

fn cmd_list(pos: &[&String]) -> Result<(), CliError> {
    let path = std::path::PathBuf::from(pos.first().ok_or_else(|| CliError::Usage("list needs a vault".into()))?.as_str());
    let (data, _, _) = open_password(&path)?;
    for e in &data.entries {
        println!("{}  {}", e.name, e.username);
    }
    println!("{} entries (passwords never printed here)", data.entries.len());
    Ok(())
}

fn cmd_get(pos: &[&String]) -> Result<(), CliError> {
    if pos.len() < 2 {
        return Err(CliError::Usage("get needs <vault> <name>".into()));
    }
    let path = std::path::PathBuf::from(pos[0].as_str());
    let (data, _, _) = open_password(&path)?;
    let i = data.find(pos[1]).ok_or_else(|| CliError::Data("no such entry".into()))?;
    println!("{}", data.entries[i].password);
    Ok(())
}

/// Test helper: print the current TOTP code for a vault's totp slot (reads the secret from the
/// key-file, exactly as `unlock` does). Used by the cross-process test.
fn cmd_totp(pos: &[&String]) -> Result<(), CliError> {
    let path = std::path::PathBuf::from(pos.first().ok_or_else(|| CliError::Usage("totp needs a vault".into()))?.as_str());
    let kr = keyring::Keyring::load(&path).map_err(kerr)?.ok_or_else(|| CliError::Data("no key-file".into()))?;
    let s = kr.totp_secret().ok_or_else(|| CliError::Data("no totp slot".into()))?;
    println!("{}", keyring::totp_at_unix(&s, keyring::unix_now()));
    Ok(())
}

fn selftest() -> Result<(), CliError> {
    let mut fails = 0;
    let mut c = |name: &str, ok: bool, d: &str| {
        if ok {
            println!("PASS  {}", name);
        } else {
            println!("FAIL  {} — {}", name, d);
            fails += 1;
        }
    };
    // TOTP RFC 6238 vectors, printed explicitly.
    let secret = b"12345678901234567890";
    for (t, want) in [(59u64, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"),
                      (1234567890, "89005924"), (2000000000, "69279037"), (20000000000, "65353130")] {
        let got = format!("{:08}", keyring::hotp(secret, t / 30, 8));
        c(&format!("RFC 6238 SHA1 T={} -> {} (6-digit {})", t, want, &want[2..]), got == want, &got);
    }
    c("base32 round-trip of the RFC secret", keyring::base32_encode(secret) == "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "mismatch");
    if fails == 0 {
        println!("RESULT: PASS");
        Ok(())
    } else {
        println!("RESULT: FAIL ({} failed)", fails);
        Err(CliError::Data("selftest failed".into()))
    }
}
