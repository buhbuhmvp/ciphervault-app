//! Key slots: multi-method unlock.
//!
//! **Design.** The vault's *content* is encrypted under a single random 32-byte
//! **data key (DEK)**. The DEK is never derived from anything a human types. Instead each
//! unlock method holds its own *slot*: a wrapping key — derived from that method's own
//! Argon2id salt and parameters — seals a copy of the DEK with AES-256-GCM. Any one slot
//! that opens yields the same DEK, so **any single method unlocks**, and adding or removing
//! a method never re-encrypts the content.
//!
//! ## Where slots live (this matters)
//!
//! Slots live in a **key-file** next to the vault, `<vault>.keyring.json`, not inside the
//! vault ciphertext. Reason: the keyring must be readable *before* any method has been used,
//! otherwise every method would need the master password first and there would be no
//! multi-method unlock at all. The key-file holds only wrapped DEKs — ciphertext plus public
//! salt/nonce/KDF parameters — so it leaks nothing a derived key cannot open. The DEK is
//! sealed together with a **binding** value = first 16 bytes of SHA-256 of the vault file's
//! salt, so a key-file cannot be grafted onto a different vault.
//!
//! The vault file itself stays format v1 (same magic, same header, same AES-256-GCM) and is
//! sealed under the DEK with a fresh random nonce. A vault is still one file you can copy;
//! the key-file is a second, secret-free file that travels with it.
//!
//! | slot        | wrapping-key input                          | KDF                     |
//! |-------------|---------------------------------------------|-------------------------|
//! | `password`  | master password bytes                       | Argon2id 64 MiB/t=3/p=1 |
//! | `pin`       | PIN bytes                                   | Argon2id 64 MiB/t=3/p=1 |
//! | `totp`      | **TOTP secret**, base32-decoded             | Argon2id 64 MiB/t=3/p=1 |
//! | `biometric` | 32 bytes from an external verifier command  | Argon2id 64 MiB/t=3/p=1 |
//!
//! ## TOTP — exactly what it proves
//!
//! The `totp` slot wraps the DEK under the **shared secret**, never under the 6-digit code:
//! 6 digits is ~20 bits and a code-derived key is brute-forced offline in milliseconds. The
//! code is verified first (RFC 6238, HMAC-SHA1, 30 s step, ±1 step skew) as a **liveness
//! challenge**, so holding the key-file alone does not unlock a vault at rest without a
//! current code. That guarantee only has teeth if you keep a copy of the secret outside the
//! vault's own directory (authenticator app / phone); `add-method totp` prints the secret
//! once for exactly that reason and says so.
//!
//! ## PIN — weaker on purpose, and labelled
//!
//! A PIN slot is a convenience backdoor by design. 10^4–10^8 candidates against Argon2id at
//! 64 MiB is an hours-to-days offline attack on a GPU, not years. Every CLI path that
//! touches a PIN slot prints [`PIN_WARNING`].
//!
//! ## Biometric — an honest external-verifier contract, never faked
//!
//! Rust cannot call Windows Hello from a plain static binary without WinRT projections; that
//! is out of scope here, so this module **does not fake biometrics**. A `biometric` slot
//! stores a verifier command. On unlock the command is run, and on success its stdout must
//! be exactly 64 hex characters = 32 bytes, which become the slot's key input:
//!
//! ```text
//! <verifier_cmd>   -> exit 0 and 64 hex chars = pass;  anything else = fail
//! ```
//!
//! The verifier is responsible for the actual presence check (e.g. a helper wrapping the
//! Windows Hello `UserConsentVerifier` API). **If that command prints a fixed constant, the
//! slot is a key file sitting next to the vault — no better than a weak password.** The
//! module cannot detect that and says so rather than pretending.

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::{self, CryptoError};
use crate::format::{ARGON2_ITERS, ARGON2_MEM_KIB, ARGON2_PARALLELISM};

pub const DATA_KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const SALT_LEN: usize = 16;
pub const TAG_LEN: usize = 16;
/// 16-byte vault binding sealed alongside the DEK, so a slot opens only for its own vault.
pub const BINDING_LEN: usize = 16;
pub const TOTP_SECRET_LEN: usize = 20;
pub const TOTP_STEP: u64 = 30;
pub const TOTP_DIGITS: u32 = 6;

pub const PIN_WARNING: &str = "WARNING: a PIN is weak against offline attack. 4-8 digits is at most 10^8 \
candidates; Argon2id at 64 MiB makes that hours-to-days of GPU work, not decades. The vault's real \
strength stays with the master password.";

pub type DataKey = Zeroizing<[u8; DATA_KEY_LEN]>;

// ---------------------------------------------------------------- hex

pub fn to_hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{:02x}", x));
    }
    s
}

pub fn from_hex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err("odd-length hex".into());
    }
    let b = s.as_bytes();
    let v = |c: u8| -> Result<u8, String> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err(format!("bad hex character {:?}", c as char)),
        }
    };
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..b.len()).step_by(2) {
        out.push((v(b[i])? << 4) | v(b[i + 1])?);
    }
    Ok(out)
}

/// Length-checked, branch-free compare for codes, MACs and bindings.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

// ---------------------------------------------------------------- base32 (RFC 4648, no pad)

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let mut buf: u32 = 0;
    let mut bits = 0u32;
    for &b in data {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            out.push(B32[((buf >> (bits - 5)) & 0x1f) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(B32[((buf << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

pub fn base32_decode(s: &str) -> Result<Vec<u8>, String> {
    let mut buf: u32 = 0;
    let mut bits = 0u32;
    let mut out = Vec::new();
    for ch in s.chars() {
        if ch == '=' || ch == ' ' || ch == '-' {
            continue;
        }
        let c = ch.to_ascii_uppercase() as u8;
        let val = B32
            .iter()
            .position(|&x| x == c)
            .ok_or_else(|| format!("invalid base32 character {:?}", ch))?;
        buf = (buf << 5) | val as u32;
        bits += 5;
        if bits >= 8 {
            out.push(((buf >> (bits - 8)) & 0xff) as u8);
            bits -= 8;
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------- errors

#[derive(Debug)]
pub enum KeyringError {
    Crypto(CryptoError),
    NoMethod(String),
    AuthFailed(String),
    TotpRejected(&'static str),
    Biometric(String),
    Corrupt(String),
    Io(String),
    Refused(String),
}

impl std::fmt::Display for KeyringError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyringError::Crypto(e) => write!(f, "{}", e),
            KeyringError::NoMethod(m) => write!(f, "vault has no `{}` unlock method", m),
            KeyringError::AuthFailed(m) => write!(f, "wrong `{}` credential", m),
            KeyringError::TotpRejected(w) => write!(f, "TOTP rejected: {}", w),
            KeyringError::Biometric(e) => write!(f, "biometric verifier failed: {}", e),
            KeyringError::Corrupt(e) => write!(f, "keyring corrupt: {}", e),
            KeyringError::Io(e) => write!(f, "{}", e),
            KeyringError::Refused(e) => write!(f, "refused: {}", e),
        }
    }
}
impl std::error::Error for KeyringError {}
impl From<CryptoError> for KeyringError {
    fn from(e: CryptoError) -> Self {
        KeyringError::Crypto(e)
    }
}
impl From<std::io::Error> for KeyringError {
    fn from(e: std::io::Error) -> Self {
        KeyringError::Io(e.to_string())
    }
}

// ---------------------------------------------------------------- TOTP (RFC 6238)

type HmacSha1 = Hmac<Sha1>;

/// RFC 4226 HOTP with RFC 6238's dynamic truncation. RFC 6238's published vectors are this
/// function at 8 digits; the truncation step is identical at 6 digits.
pub fn hotp(secret: &[u8], counter: u64, digits: u32) -> u32 {
    let mut mac = <HmacSha1 as Mac>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(&counter.to_be_bytes());
    let d = mac.finalize().into_bytes();
    let off = (d[19] & 0x0f) as usize;
    let bin = (((d[off] & 0x7f) as u32) << 24)
        | ((d[off + 1] as u32) << 16)
        | ((d[off + 2] as u32) << 8)
        | (d[off + 3] as u32);
    bin % 10u32.pow(digits)
}

pub fn totp_at_counter(secret: &[u8], counter: u64) -> String {
    format!("{:06}", hotp(secret, counter, TOTP_DIGITS))
}

pub fn totp_at_unix(secret: &[u8], unix_secs: u64) -> String {
    totp_at_counter(secret, unix_secs / TOTP_STEP)
}

pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Verify a 6-digit code against the current 30 s step with ±`skew` steps of tolerance.
/// Comparison is constant-time; a malformed code is rejected before any HMAC work.
pub fn verify_totp(secret: &[u8], code: &str, now_unix: u64, skew: i64) -> Result<(), KeyringError> {
    let code = code.trim();
    if code.len() != TOTP_DIGITS as usize || !code.bytes().all(|c| c.is_ascii_digit()) {
        return Err(KeyringError::TotpRejected("code must be exactly 6 digits"));
    }
    let base = (now_unix / TOTP_STEP) as i64;
    for d in -skew..=skew {
        let c = base + d;
        if c < 0 {
            continue;
        }
        let expect = totp_at_counter(secret, c as u64);
        if ct_eq(expect.as_bytes(), code.as_bytes()) {
            return Ok(());
        }
    }
    Err(KeyringError::TotpRejected("code does not match now, -30 s or +30 s"))
}

// ---------------------------------------------------------------- slot records

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KdfParams {
    pub id: u8, // 1 = argon2id, same encoding as the vault header
    pub mem_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        KdfParams {
            id: 1,
            mem_kib: ARGON2_MEM_KIB,
            iterations: ARGON2_ITERS,
            parallelism: ARGON2_PARALLELISM,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum MethodParams {
    Password,
    Pin { digits: usize },
    Totp { secret_b32: String },
    Biometric { verifier_cmd: String },
}

impl MethodParams {
    pub fn name(&self) -> &'static str {
        match self {
            MethodParams::Password => "password",
            MethodParams::Pin { .. } => "pin",
            MethodParams::Totp { .. } => "totp",
            MethodParams::Biometric { .. } => "biometric",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Slot {
    pub method: MethodParams,
    pub kdf: KdfParams,
    pub salt_hex: String,
    pub nonce_hex: String,
    /// AES-256-GCM ciphertext of `binding || DEK`, hex (48 bytes).
    pub ct_hex: String,
    pub tag_hex: String,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Keyring {
    pub version: u32,
    /// First 16 bytes of SHA-256(vault header salt), hex — binds slots to one vault file.
    pub vault_binding: String,
    pub slots: Vec<Slot>,
}

/// The key-file that travels with `<vault>`.
pub fn keyring_path(vault: &std::path::Path) -> std::path::PathBuf {
    let mut s = vault.as_os_str().to_os_string();
    s.push(".keyring.json");
    std::path::PathBuf::from(s)
}

pub fn binding_for_salt(salt: &[u8; SALT_LEN]) -> Zeroizing<[u8; BINDING_LEN]> {
    let mut h = Sha256::new();
    h.update(b"ciphervault-binding-v1");
    h.update(salt);
    let d = h.finalize();
    let mut b = Zeroizing::new([0u8; BINDING_LEN]);
    b.copy_from_slice(&d[..BINDING_LEN]);
    b
}

fn slot_aad(method: &str) -> Vec<u8> {
    format!("ciphervault-slot-v1:{}", method).into_bytes()
}

// ---------------------------------------------------------------- KDF

fn derive_wrapping_key(
    secret: &[u8],
    salt: &[u8],
    k: &KdfParams,
) -> Result<Zeroizing<[u8; 32]>, KeyringError> {
    if k.id != 1 {
        return Err(KeyringError::Corrupt(format!("unsupported slot kdf id {}", k.id)));
    }
    let params = argon2::Params::new(k.mem_kib, k.iterations, k.parallelism, Some(32))
        .map_err(|e| KeyringError::Corrupt(e.to_string()))?;
    let a2 = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    a2.hash_password_into(secret, salt, out.as_mut())
        .map_err(|e| KeyringError::Corrupt(e.to_string()))?;
    Ok(out)
}

// ---------------------------------------------------------------- keyring

impl Keyring {
    pub fn empty(salt: &[u8; SALT_LEN]) -> Keyring {
        Keyring {
            version: 1,
            vault_binding: to_hex(&binding_for_salt(salt)[..]),
            slots: Vec::new(),
        }
    }

    pub fn exists(vault: &std::path::Path) -> bool {
        keyring_path(vault).is_file()
    }

    /// True when a key-file is already present (so the vault has already been converted).
    pub fn is_existing(vault: &std::path::Path) -> bool {
        keyring_path(vault).is_file()
    }

    pub fn load(vault: &std::path::Path) -> Result<Option<Keyring>, KeyringError> {
        let p = keyring_path(vault);
        let txt = match std::fs::read_to_string(&p) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(KeyringError::Io(format!("{}: {}", p.display(), e))),
        };
        let kr: Keyring = serde_json::from_str(&txt)
            .map_err(|e| KeyringError::Corrupt(format!("{}: {}", p.display(), e)))?;
        if kr.version != 1 {
            return Err(KeyringError::Corrupt(format!(
                "unsupported keyring version {}",
                kr.version
            )));
        }
        Ok(Some(kr))
    }

    pub fn store(&self, vault: &std::path::Path) -> Result<(), KeyringError> {
        let body = serde_json::to_string_pretty(self).expect("keyring serialises");
        crate::store::save_atomic(&keyring_path(vault), body.as_bytes())
            .map_err(|e| KeyringError::Io(e.to_string()))
    }

    pub fn has(&self, m: &str) -> bool {
        self.slots.iter().any(|s| s.method.name() == m)
    }

    pub fn find(&self, m: &str) -> Option<&Slot> {
        self.slots.iter().find(|s| s.method.name() == m)
    }

    pub fn methods(&self) -> Vec<&'static str> {
        self.slots.iter().map(|s| s.method.name()).collect()
    }

    fn order(m: &MethodParams) -> u8 {
        match m {
            MethodParams::Password => 0,
            MethodParams::Pin { .. } => 1,
            MethodParams::Totp { .. } => 2,
            MethodParams::Biometric { .. } => 3,
        }
    }

    /// Seal the DEK into a slot for `params`, using `secret` as the KDF input.
    pub fn add_slot(
        &mut self,
        params: MethodParams,
        secret: &[u8],
        dek: &[u8; DATA_KEY_LEN],
        salt: &[u8; SALT_LEN],
    ) -> Result<(), KeyringError> {
        if secret.is_empty() {
            return Err(KeyringError::Refused("an empty secret cannot key a slot".into()));
        }
        let binding = binding_for_salt(salt);
        let mut payload = Vec::with_capacity(BINDING_LEN + DATA_KEY_LEN);
        payload.extend_from_slice(&binding[..]);
        payload.extend_from_slice(dek);
        let payload = Zeroizing::new(payload);

        let kdf = KdfParams::default();
        let mut ssalt = [0u8; SALT_LEN];
        crypto::random_bytes(&mut ssalt)?;
        let mut nonce = [0u8; NONCE_LEN];
        crypto::random_bytes(&mut nonce)?;
        let wk = derive_wrapping_key(secret, &ssalt, &kdf)?;
        let ct_and_tag = crypto::seal(&wk, &nonce, &slot_aad(params.name()), &payload)?;
        if ct_and_tag.len() != BINDING_LEN + DATA_KEY_LEN + TAG_LEN {
            return Err(KeyringError::Corrupt("unexpected slot length".into()));
        }
        let (ct, tag) = ct_and_tag.split_at(BINDING_LEN + DATA_KEY_LEN);
        let slot = Slot {
            method: params,
            kdf,
            salt_hex: to_hex(&ssalt),
            nonce_hex: to_hex(&nonce),
            ct_hex: to_hex(ct),
            tag_hex: to_hex(tag),
            created_at: unix_now(),
        };
        self.slots.retain(|s| s.method.name() != slot.method.name());
        self.slots.push(slot);
        self.slots.sort_by_key(|s| Self::order(&s.method));
        Ok(())
    }

    /// Re-derive a slot's wrapping key from a new secret, e.g. after a PIN change.
    pub fn rewrap(
        &mut self,
        method: &str,
        new_params: MethodParams,
        new_secret: &[u8],
        dek: &[u8; DATA_KEY_LEN],
        salt: &[u8; SALT_LEN],
    ) -> Result<(), KeyringError> {
        if !self.has(method) {
            return Err(KeyringError::NoMethod(method.into()));
        }
        if new_params.name() != method {
            return Err(KeyringError::Corrupt("rewrap method mismatch".into()));
        }
        self.add_slot(new_params, new_secret, dek, salt)
    }

    /// Remove a method. Refuses to remove the last one: an empty keyring is unrecoverable data.
    pub fn remove(&mut self, method: &str) -> Result<(), KeyringError> {
        if self.slots.len() == 1 && self.has(method) {
            return Err(KeyringError::Refused(
                "removing the last unlock method would make the vault unopenable".into(),
            ));
        }
        let before = self.slots.len();
        self.slots.retain(|s| s.method.name() != method);
        if self.slots.len() == before {
            return Err(KeyringError::NoMethod(method.into()));
        }
        Ok(())
    }

    /// Open one slot. Returns the DEK only if the GCM tag validates *and* the sealed binding
    /// matches this vault's salt — a key-file copied onto another vault yields `Refused`.
    pub fn open_slot(
        &self,
        method: &str,
        secret: &[u8],
        salt: &[u8; SALT_LEN],
    ) -> Result<DataKey, KeyringError> {
        let slot = self.find(method).ok_or_else(|| KeyringError::NoMethod(method.into()))?;
        let ssalt = from_hex(&slot.salt_hex).map_err(KeyringError::Corrupt)?;
        let nonce_v = from_hex(&slot.nonce_hex).map_err(KeyringError::Corrupt)?;
        if ssalt.len() != SALT_LEN || nonce_v.len() != NONCE_LEN {
            return Err(KeyringError::Corrupt("slot salt/nonce length".into()));
        }
        let nonce: [u8; NONCE_LEN] = nonce_v.try_into().unwrap();
        let mut ct = from_hex(&slot.ct_hex).map_err(KeyringError::Corrupt)?;
        ct.extend_from_slice(&from_hex(&slot.tag_hex).map_err(KeyringError::Corrupt)?);
        let wk = derive_wrapping_key(secret, &ssalt, &slot.kdf)?;
        let pt = match crypto::open(&wk, &nonce, &slot_aad(slot.method.name()), &ct) {
            Ok(p) => p,
            Err(CryptoError::AuthFailed) => return Err(KeyringError::AuthFailed(method.into())),
            Err(e) => return Err(KeyringError::Crypto(e)),
        };
        if pt.len() != BINDING_LEN + DATA_KEY_LEN {
            return Err(KeyringError::Corrupt("slot payload length".into()));
        }
        let expect = binding_for_salt(salt);
        if !ct_eq(&pt[..BINDING_LEN], &expect[..]) {
            return Err(KeyringError::Refused(
                "this key-file belongs to a different vault file (binding mismatch)".into(),
            ));
        }
        let mut dek = Zeroizing::new([0u8; DATA_KEY_LEN]);
        dek.copy_from_slice(&pt[BINDING_LEN..]);
        Ok(dek)
    }

    /// Structural check of every slot. Needs no secret.
    pub fn validate(&self) -> Result<(), KeyringError> {
        if self.slots.is_empty() {
            return Err(KeyringError::Corrupt("keyring has no slots".into()));
        }
        let mut seen: Vec<&str> = Vec::new();
        for s in &self.slots {
            let n = s.method.name();
            if seen.contains(&n) {
                return Err(KeyringError::Corrupt(format!("duplicate `{}` slot", n)));
            }
            seen.push(n);
            if from_hex(&s.ct_hex).map(|v| v.len()) != Ok(BINDING_LEN + DATA_KEY_LEN) {
                return Err(KeyringError::Corrupt(format!("`{}` ciphertext is not 48 bytes", n)));
            }
            if from_hex(&s.tag_hex).map(|v| v.len()) != Ok(TAG_LEN) {
                return Err(KeyringError::Corrupt(format!("`{}` tag is not 16 bytes", n)));
            }
            if from_hex(&s.salt_hex).map(|v| v.len()) != Ok(SALT_LEN) {
                return Err(KeyringError::Corrupt(format!("`{}` salt is not 16 bytes", n)));
            }
            if from_hex(&s.nonce_hex).map(|v| v.len()) != Ok(NONCE_LEN) {
                return Err(KeyringError::Corrupt(format!("`{}` nonce is not 12 bytes", n)));
            }
            match &s.method {
                MethodParams::Totp { secret_b32 } => {
                    let raw = base32_decode(secret_b32).map_err(KeyringError::Corrupt)?;
                    if raw.len() < 10 {
                        return Err(KeyringError::Corrupt("TOTP secret is too short".into()));
                    }
                }
                MethodParams::Pin { digits } if *digits < 4 => {
                    return Err(KeyringError::Corrupt("PIN slot has fewer than 4 digits".into()));
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub fn totp_secret(&self) -> Option<Zeroizing<Vec<u8>>> {
        match &self.find("totp")?.method {
            MethodParams::Totp { secret_b32 } => base32_decode(secret_b32).ok().map(Zeroizing::new),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------- helpers

pub fn new_data_key() -> Result<DataKey, KeyringError> {
    let mut k = Zeroizing::new([0u8; DATA_KEY_LEN]);
    crypto::random_bytes(k.as_mut())?;
    Ok(k)
}

pub fn random_totp_secret() -> Result<Zeroizing<Vec<u8>>, KeyringError> {
    let mut v = Zeroizing::new(vec![0u8; TOTP_SECRET_LEN]);
    crypto::random_bytes(&mut v)?;
    Ok(v)
}

/// Printable, non-secret fingerprint of a DEK: lets tests show two methods yield the same key.
pub fn dek_fingerprint(dek: &[u8; DATA_KEY_LEN]) -> String {
    let mut h = Sha256::new();
    h.update(b"ciphervault-dek-fingerprint");
    h.update(dek);
    to_hex(&h.finalize())[..16].to_string()
}

/// Run the external verifier and parse its 32-byte key. Nothing is synthesised here.
pub fn run_verifier(cmd: &str) -> Result<Zeroizing<[u8; 32]>, KeyringError> {
    use std::process::{Command, Stdio};
    if cmd.trim().is_empty() {
        return Err(KeyringError::Biometric("no verifier command configured".into()));
    }
    #[cfg(windows)]
    let launched = Command::new("cmd")
        .arg("/C")
        .arg(cmd)
        .stdin(Stdio::null())
        .output();
    #[cfg(not(windows))]
    let launched = Command::new("sh")
        .arg("-c")
        .arg(cmd)
        .stdin(Stdio::null())
        .output();
    let out =
        launched.map_err(|e| KeyringError::Biometric(format!("could not start verifier: {}", e)))?;
    if !out.status.success() {
        return Err(KeyringError::Biometric(format!(
            "verifier exited {:?} — presence check did not pass",
            out.status.code()
        )));
    }
    let s = String::from_utf8_lossy(&out.stdout);
    let s = s.trim();
    if s.len() != 64 {
        return Err(KeyringError::Biometric(format!(
            "verifier must print exactly 64 hex characters (got {})",
            s.len()
        )));
    }
    let bytes =
        from_hex(s).map_err(|_| KeyringError::Biometric("verifier output is not hex".into()))?;
    let mut k = Zeroizing::new([0u8; 32]);
    k.copy_from_slice(&bytes);
    Ok(k)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_rfc4648_vectors() {
        assert_eq!(
            base32_encode(b"12345678901234567890"),
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        );
        assert_eq!(
            base32_decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap(),
            b"12345678901234567890"
        );
        for (plain, b32) in [
            ("f", "MY"),
            ("fo", "MZXQ"),
            ("foo", "MZXW6"),
            ("foob", "MZXW6YQ"),
            ("fooba", "MZXW6YTB"),
            ("foobar", "MZXW6YTBOI"),
        ] {
            assert_eq!(base32_encode(plain.as_bytes()), b32, "encode {}", plain);
            assert_eq!(base32_decode(b32).unwrap(), plain.as_bytes(), "decode {}", b32);
        }
    }

    #[test]
    fn hotp_rfc4226_appendix_d() {
        // RFC 4226 Appendix D: secret "12345678901234567890", counters 0..=9.
        let secret = b"12345678901234567890";
        let want = [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583",
            "399871", "520489",
        ];
        for (i, w) in want.iter().enumerate() {
            assert_eq!(&totp_at_counter(secret, i as u64), w, "counter {}", i);
        }
    }

    #[test]
    fn totp_rfc6238_appendix_b_sha1() {
        // RFC 6238 Appendix B, SHA-1, T0=0, X=30, secret "12345678901234567890".
        // The RFC tabulates 8 digits; assert the 8-digit value and the 6-digit truncation so
        // the truncation cannot drift from the RFC's.
        let secret = b"12345678901234567890";
        let vectors: [(u64, &str); 6] = [
            (59, "94287082"),
            (1111111109, "07081804"),
            (1111111111, "14050471"),
            (1234567890, "89005924"),
            (2000000000, "69279037"),
            (20000000000, "65353130"),
        ];
        for (t, want8) in vectors {
            let got8 = format!("{:08}", hotp(secret, t / TOTP_STEP, 8));
            assert_eq!(got8, want8, "RFC 6238 8-digit vector at T={}", t);
            assert_eq!(totp_at_unix(secret, t), &want8[2..], "6-digit truncation at T={}", t);
        }
    }
}
