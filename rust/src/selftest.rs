//! Built-in crypto assertions (SPEC section 8). PASS/FAIL lines, exit 0 on all-pass.

use std::fs;
use std::path::PathBuf;

use crate::cli::{self, VaultData};
use crate::crypto;
use crate::format::{self, KDF_ARGON2ID, KDF_PBKDF2, HEADER_LEN};
use crate::store;

struct Checker {
    fails: usize,
    dir: PathBuf,
}

impl Checker {
    fn check(&mut self, name: &str, ok: bool, detail: &str) {
        if ok {
            println!("PASS  {}", name);
        } else {
            println!("FAIL  {} — {}", name, detail);
            self.fails += 1;
        }
    }
}

pub fn run() -> Result<(), cli::CliError> {
    println!("ciphervault selftest (rust) — vault format v1");
    println!("platform: {}", std::env::consts::OS);
    let dir = scratch_dir();
    let _ = fs::create_dir_all(&dir);
    let mut c = Checker { fails: 0, dir };
    let pw: &[u8] = b"correct horse battery staple";

    // 1. AES-256-GCM + Argon2id round trip
    let data = VaultData {
        version: 1,
        entries: vec![cli::Entry {
            name: "github".into(),
            username: "octocat".into(),
            password: "fixture-not-secret-\u{1f512}-unicode".into(),
            notes: "self test".into(),
        }],
    };
    let json = data.to_json();
    let sealed = crypto::seal_vault(pw, json.as_bytes(), KDF_ARGON2ID).expect("seal");
    let (pt, hdr) = crypto::open_vault(pw, &sealed).expect("open");
    c.check(
        "argon2id + aes-256-gcm round-trip",
        &*pt == json.as_bytes(),
        "plaintext mismatch",
    );
    c.check(
        "header magic is CIPHERV1",
        &sealed[0..8] == format::MAGIC && sealed.len() >= HEADER_LEN,
        "bad magic",
    );
    c.check("kdf id 1 recorded in header", hdr.kdf_id == KDF_ARGON2ID, "wrong kdf id");
    c.check(
        "cipher id 1 (aes-256-gcm)",
        hdr.cipher_id == format::CIPHER_AES256GCM,
        "wrong cipher id",
    );
    c.check(
        "argon2 memory field fits the 16-bit header field",
        hdr.kdf_param as u32 == format::ARGON2_MEM_KIB && (hdr.kdf_param as u32) < 65_536,
        "argon2 memory does not round-trip through the u16 header field",
    );
    println!(
        "      argon2id memory: {} KiB ({} MiB); SPEC asks {} KiB ({} MiB)",
        format::ARGON2_MEM_KIB,
        format::ARGON2_MEM_KIB / 1024,
        format::ARGON2_MEM_KIB_SPEC,
        format::ARGON2_MEM_KIB_SPEC / 1024
    );
    c.check(
        "tag is 16 bytes at end of file",
        sealed.len() == HEADER_LEN + json.len() + format::TAG_LEN,
        "length wrong",
    );

    // 2. Wrong password fails cleanly (no panic, no plaintext)
    match crypto::open_vault(b"wrong password !", &sealed) {
        Err((crypto::CryptoError::AuthFailed, _)) => c.check("wrong password fails cleanly", true, ""),
        Ok(_) => c.check("wrong password fails cleanly", false, "DECRYPTED with the wrong password!"),
        Err(_) => c.check("wrong password fails cleanly", false, "failed with the wrong error type"),
    }

    // 3. Tampered ciphertext fails the tag
    let mut tampered = sealed.clone();
    let ct_off = HEADER_LEN + 3;
    tampered[ct_off] ^= 0x01;
    match crypto::open_vault(pw, &tampered) {
        Err((crypto::CryptoError::AuthFailed, _)) => c.check("tampered ciphertext fails tag", true, ""),
        _ => c.check("tampered ciphertext fails tag", false, "tampering went undetected"),
    }

    // 3b. Tampered tag fails
    let mut bad_tag = sealed.clone();
    let last = bad_tag.len() - 1;
    bad_tag[last] ^= 0xff;
    match crypto::open_vault(pw, &bad_tag) {
        Err((crypto::CryptoError::AuthFailed, _)) => c.check("tampered tag fails", true, ""),
        _ => c.check("tampered tag fails", false, "tag tampering went undetected"),
    }

    // 4. Tampered header: flip the kdf id byte (KDF downgrade attempt) -> must not decrypt.
    let mut hdr_tampered = sealed.clone();
    hdr_tampered[8] = KDF_PBKDF2;
    // The downgraded header must be refused — either the structural check (pbkdf2 headers carry
    // 0 iterations) or the GCM tag rejects it. What must never happen is decryption.
    let downgrade_res = crypto::open_vault(pw, &hdr_tampered);
    c.check(
        "kdf id flip (1->2) is refused, never decrypted",
        match &downgrade_res {
            Ok(_) => false,
            Err(_) => true,
        },
        "DOWNGRADE ACCEPTED — plaintext recovered after a KDF downgrade",
    );
    if let Err((e, _)) = &downgrade_res {
        println!("      downgrade rejected with: {}", e);
    }
    // A coherent downgrade (kdf id AND iterations field rewritten to look like pbkdf2) must fail the tag.
    let mut coherent = sealed.clone();
    coherent[8] = KDF_PBKDF2;
    coherent[10..12].copy_from_slice(&600u16.to_le_bytes());
    coherent[12..16].copy_from_slice(&0u32.to_le_bytes());
    coherent[32] = 0;
    match crypto::open_vault(pw, &coherent) {
        Err((crypto::CryptoError::AuthFailed, _)) => {
            c.check("coherent KDF downgrade (header fully rewritten) fails the tag", true, "")
        }
        Ok(_) => c.check(
            "coherent KDF downgrade (header fully rewritten) fails the tag",
            false,
            "DOWNGRADE ACCEPTED",
        ),
        Err(_) => c.check("coherent KDF downgrade (header fully rewritten) fails the tag", false, "unexpected error type"),
    }
    // salt and nonce flips are covered by the AAD / key derivation
    let mut salt_t = sealed.clone();
    salt_t[16] ^= 0x01;
    let salt_ok = matches!(
        crypto::open_vault(pw, &salt_t),
        Err((crypto::CryptoError::AuthFailed, _)) | Err((crypto::CryptoError::Kdf(_), _))
    );
    c.check("salt tamper detected", salt_ok, "salt tampering went undetected");
    let mut nonce_t = sealed.clone();
    nonce_t[35] ^= 0x01;
    c.check(
        "nonce tamper fails tag",
        matches!(
            crypto::open_vault(pw, &nonce_t),
            Err((crypto::CryptoError::AuthFailed, _)) | Err((crypto::CryptoError::Encrypt(_), _))
        ),
        "nonce tampering went undetected",
    );
    let mut len_t = sealed.clone();
    len_t[47] ^= 0x01;
    c.check(
        "plaintext-length tamper detected",
        crypto::open_vault(pw, &len_t).is_err(),
        "length tampering went undetected",
    );

    // 5. Fresh nonce and salt on every save
    let s2 = crypto::seal_vault(pw, json.as_bytes(), KDF_ARGON2ID).expect("seal2");
    let s3 = crypto::seal_vault(pw, json.as_bytes(), KDF_ARGON2ID).expect("seal3");
    c.check("nonce fresh per save (2 seals differ)", &s2[35..47] != &s3[35..47], "NONCE REUSED");
    c.check("salt fresh per save", s2[16..32] != s3[16..32], "SALT REUSED");
    c.check(
        "ciphertext differs under same plaintext+password",
        s2[HEADER_LEN..] != s3[HEADER_LEN..],
        "deterministic output!",
    );
    let p = c.dir.join("nonce.vault");
    let _ = fs::remove_file(&p);
    store::save_atomic(&p, &s2).expect("save s2");
    let r1 = fs::read(&p).unwrap();
    store::save_atomic(&p, &s3).expect("save s3");
    let r2 = fs::read(&p).unwrap();
    c.check(
        "nonce fresh across successive vault saves",
        r1[35..47] != r2[35..47],
        "nonce reused across saves",
    );

    // 6. Atomic save leaves no .tmp and replaces content completely
    let np = c.dir.join("atomic.vault");
    let _ = fs::remove_file(&np);
    store::save_atomic(&np, b"first").expect("save1");
    store::save_atomic(&np, b"second").expect("save2");
    c.check(
        "atomic save leaves no .tmp",
        !store::temp_path(&np).exists(),
        ".tmp file left behind",
    );
    c.check(
        "atomic save replaced content completely",
        fs::read(&np).unwrap() == b"second",
        "content not replaced",
    );
    // Simulated crash: a stale .tmp survives, target stays readable and intact.
    fs::write(store::temp_path(&np), b"half-written garbage").unwrap();
    let before = fs::read(&np).unwrap();
    c.check(
        "simulated crash: original vault still intact with stale .tmp present",
        before == b"second",
        "original damaged by stale temp",
    );
    store::save_atomic(&np, b"third").expect("save3");
    c.check(
        "recovery save clears stale .tmp",
        !store::temp_path(&np).exists() && fs::read(&np).unwrap() == b"third",
        "stale temp not cleared",
    );

    // 7. list never prints a password
    let secret = "FIXTURE-NOT-SECRET-9f3a7c";
    let listdata = VaultData {
        version: 1,
        entries: vec![cli::Entry {
            name: "site".into(),
            username: "user1".into(),
            password: secret.into(),
            notes: String::new(),
        }],
    };
    let listing = cli::render_list_for_test(&listdata);
    c.check(
        "list output contains no password",
        !listing.contains(secret) && !listing.contains(&cli::hex(secret.as_bytes())),
        "listing leaked a password",
    );
    c.check(
        "list output does contain names and usernames",
        listing.contains("site") && listing.contains("user1"),
        "listing missing fields",
    );

    // 8. export requires --force
    match cli::export_gate_for_test(false) {
        Err(_) => c.check("export without --force is refused", true, ""),
        Ok(()) => c.check("export without --force is refused", false, "export ran without --force"),
    }
    c.check(
        "export with --force passes the force gate",
        cli::export_gate_for_test(true).is_ok(),
        "forced export was refused",
    );

    // 9. PBKDF2 fallback opens, and is labelled in the header
    let psealed = crypto::seal_vault(pw, json.as_bytes(), KDF_PBKDF2).expect("pseal");
    match crypto::open_vault(pw, &psealed) {
        Ok((ppt, phdr)) => {
            c.check(
                "pbkdf2-hmac-sha256 (600k) round-trip",
                &*ppt == json.as_bytes() && phdr.kdf_id == KDF_PBKDF2,
                "pbkdf2 round-trip or header mismatch",
            );
            c.check(
                "pbkdf2 header records iterations/1000 = 600",
                phdr.kdf_param == 600 && phdr.iterations == 0,
                "wrong pbkdf2 params",
            );
        }
        Err((e, _)) => c.check("pbkdf2-hmac-sha256 (600k) round-trip", false, &e.to_string()),
    }
    c.check(
        "argon2 and pbkdf2 vaults are distinct byte images",
        sealed != psealed,
        "same bytes for different kdfs",
    );
    let mut pbad = psealed.clone();
    pbad[8] = KDF_ARGON2ID;
    match crypto::open_vault(pw, &pbad) {
        Ok(_) => c.check("pbkdf2->argon2 header swap fails", false, "KDF swap accepted"),
        Err(_) => c.check("pbkdf2->argon2 header swap fails", true, ""),
    }

    // 10. malformed / truncated files fail cleanly rather than panicking
    c.check("empty file rejected", crypto::open_vault(pw, b"").is_err(), "empty file accepted");
    c.check(
        "truncated vault rejected",
        crypto::open_vault(pw, &sealed[0..20]).is_err(),
        "truncated vault accepted",
    );
    let mut badmagic = sealed.clone();
    badmagic[0] = b'X';
    c.check("bad magic rejected", crypto::open_vault(pw, &badmagic).is_err(), "bad magic accepted");

    // 11. key material zeroized on drop (drop path exercised)
    c.check(
        "derived key zeroized on drop (zeroize)",
        cli::derive_and_drop(pw, &hdr),
        "derive_and_drop failed",
    );

    let _ = fs::remove_dir_all(&c.dir);
    println!();
    if c.fails == 0 {
        println!("RESULT: PASS (all assertions held)");
        Ok(())
    } else {
        println!("RESULT: FAIL ({} assertion(s) failed)", c.fails);
        Err(cli::CliError::Data(format!("{} selftest failure(s)", c.fails)))
    }
}

fn scratch_dir() -> PathBuf {
    let base = std::env::temp_dir();
    let mut b = [0u8; 4];
    let _ = getrandom::getrandom(&mut b);
    base.join(format!("ciphervault-selftest-{}-{:08x}", std::process::id(), u32::from_le_bytes(b)))
}
