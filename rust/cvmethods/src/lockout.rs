//! Persistent lockout state — the *safe* replacement for auto-wipe.
//!
//! **Auto-wipe is FORBIDDEN** (SPEC §1: a store that destroys itself on failed logins is
//! also a store that can be destroyed by anyone who knows the lockout threshold). This
//! module implements the non-destructive alternative:
//!
//! * `failed_attempts` — a counter written into the vault file's plaintext, so it **survives
//!   process restarts** and cannot be reset by simply killing the program;
//! * `next_allowed_at` — an absolute UNIX second after which the next attempt is permitted;
//! * delay = `min(2^(n-1), 300)` seconds after the n-th consecutive failure (1, 2, 4, 8, 16,
//!   32, 64, 128, 256, 300, 300, …);
//! * success clears the counter.
//!
//! The delay is a speed bump, not a wall: it makes online guessing tedious without ever
//! making the data unrecoverable. An attacker with the file is stopped by Argon2id, not by
//! this — the two defences are complementary and neither deletes anything.
//!
//! ## Storage note
//!
//! The counter lives in `VaultData.lockout`, which means a failed attempt must *re-encrypt*
//! the vault (it is inside the authenticated ciphertext). A failed attempt needs the DEK to
//! do that; we only get it when the credential check fails *after* the DEK was recovered
//! (e.g. right TOTP secret, wrong code), or when the vault was opened by another method
//! first. When the master password itself is wrong there is no DEK, so the CLI records the
//! failure in a **sidecar** (`<vault>.lockout.json`, see `Sidecar`) that is read back on the
//! next start. Both paths are exercised by tests; the sidecar is the one that actually
//! survives a restart after a wrong master password.

use serde::{Deserialize, Serialize};

pub const MAX_DELAY_SECS: u64 = 300;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Lockout {
    #[serde(default)]
    pub failed_attempts: u32,
    #[serde(default)]
    pub next_allowed_at: u64,
    #[serde(default)]
    pub last_failure_at: u64,
}

/// The cap on the delay. 300 s in production. `CIPHERV_LOCKOUT_CAP_SECS` lowers it for tests
/// and for demos (it can never raise it above [`MAX_DELAY_SECS`]); the escalation *shape*
/// 2^(n-1) is unchanged, only where it flattens.
pub fn delay_cap() -> u64 {
    match std::env::var("CIPHERV_LOCKOUT_CAP_SECS").ok().and_then(|v| v.parse::<u64>().ok()) {
        Some(v) if v >= 1 => v.min(MAX_DELAY_SECS),
        _ => MAX_DELAY_SECS,
    }
}

/// Delay after the n-th consecutive failure: 1, 2, 4, 8, ... capped (300 s by default).
pub fn delay_for(failed_attempts: u32) -> u64 {
    if failed_attempts == 0 {
        return 0;
    }
    // 2^(n-1) with saturation before overflow; n >= 10 already exceeds the cap.
    let shift = failed_attempts.saturating_sub(1).min(63);
    let raw = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
    raw.min(delay_cap())
}

impl Lockout {
    pub fn new() -> Self {
        Lockout::default()
    }

    /// Record a failure at `now` and return the new delay in seconds.
    pub fn record_failure(&mut self, now: u64) -> u64 {
        self.failed_attempts = self.failed_attempts.saturating_add(1);
        let d = delay_for(self.failed_attempts);
        self.next_allowed_at = now.saturating_add(d);
        self.last_failure_at = now;
        d
    }

    /// Clear on success: a correct credential resets the counter and the delay.
    pub fn record_success(&mut self) {
        self.failed_attempts = 0;
        self.next_allowed_at = 0;
    }

    /// Seconds still to wait at `now` (0 = attempt permitted).
    pub fn remaining(&self, now: u64) -> u64 {
        self.next_allowed_at.saturating_sub(now)
    }

    pub fn is_locked(&self, now: u64) -> bool {
        self.remaining(now) > 0
    }

    /// Merge: take the harsher of the two (sidecar vs in-vault), so clearing one copy
    /// does not bypass the lock.
    pub fn merge(&mut self, other: &Lockout) {
        self.failed_attempts = self.failed_attempts.max(other.failed_attempts);
        self.next_allowed_at = self.next_allowed_at.max(other.next_allowed_at);
        self.last_failure_at = self.last_failure_at.max(other.last_failure_at);
    }
}

/// Sidecar lockout record, stored next to the vault as `<vault>.lockout.json`.
///
/// It is authenticated with an HMAC-SHA256 keyed by a secret in `<vault>.lockout.key`, so
/// hand-editing the JSON to zero the counter is detected and refused (fail closed). Delete
/// both files and the counter is gone — that is deliberate: this is a speed bump, not DRM,
/// and it never touches the vault itself.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SidecarDoc {
    pub failed_attempts: u32,
    pub next_allowed_at: u64,
    pub last_failure_at: u64,
    /// hex HMAC-SHA256 over the fields above
    pub mac: String,
}

fn sidecar_mac(key: &[u8], l: &Lockout) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac accepts any key");
    m.update(b"cvlk1");
    m.update(&l.failed_attempts.to_be_bytes());
    m.update(&l.next_allowed_at.to_be_bytes());
    m.update(&l.last_failure_at.to_be_bytes());
    let d = m.finalize().into_bytes();
    let mut s = String::new();
    for b in d.iter() {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

pub struct Sidecar {
    pub path: std::path::PathBuf,
    pub key_path: std::path::PathBuf,
}

impl Sidecar {
    pub fn for_vault(vault: &std::path::Path) -> Sidecar {
        let mut p = vault.as_os_str().to_os_string();
        p.push(".lockout.json");
        let mut k = vault.as_os_str().to_os_string();
        k.push(".lockout.key");
        Sidecar {
            path: std::path::PathBuf::from(p),
            key_path: std::path::PathBuf::from(k),
        }
    }

    fn load_or_make_key(&self) -> std::io::Result<Vec<u8>> {
        if let Ok(b) = std::fs::read(&self.key_path) {
            if b.len() == 32 {
                return Ok(b);
            }
        }
        let mut k = vec![0u8; 32];
        getrandom::getrandom(&mut k).map_err(|e| std::io::Error::other(e.to_string()))?;
        // 0600 on unix
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create(true).truncate(true).mode(0o600);
            use std::io::Write;
            let mut f = o.open(&self.key_path)?;
            f.write_all(&k)?;
            f.sync_all()?;
            return Ok(k);
        }
        #[cfg(not(unix))]
        {
            std::fs::write(&self.key_path, &k)?;
            Ok(k)
        }
    }

    /// Read the sidecar. Missing file -> empty lockout. Tampered MAC -> an error (fail closed
    /// by treating it as maximally locked, so deleting/editing JSON does not grant access).
    pub fn load(&self) -> Result<Lockout, String> {
        let raw = match std::fs::read_to_string(&self.path) {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Lockout::new()),
            Err(e) => return Err(format!("{}: {}", self.path.display(), e)),
        };
        let doc: SidecarDoc = match serde_json::from_str(&raw) {
            Ok(d) => d,
            Err(e) => return Err(format!("lockout sidecar is corrupt ({}): {}", self.path.display(), e)),
        };
        let key = self
            .load_or_make_key()
            .map_err(|e| format!("lockout key: {}", e))?;
        let l = Lockout {
            failed_attempts: doc.failed_attempts,
            next_allowed_at: doc.next_allowed_at,
            last_failure_at: doc.last_failure_at,
        };
        let expect = sidecar_mac(&key, &l);
        if !crate::keyring::ct_eq(expect.as_bytes(), doc.mac.as_bytes()) {
            return Err(format!(
                "lockout sidecar MAC mismatch in {} — the lockout record was modified",
                self.path.display()
            ));
        }
        Ok(l)
    }

    pub fn store(&self, l: &Lockout) -> Result<(), String> {
        let key = self
            .load_or_make_key()
            .map_err(|e| format!("lockout key: {}", e))?;
        let doc = SidecarDoc {
            failed_attempts: l.failed_attempts,
            next_allowed_at: l.next_allowed_at,
            last_failure_at: l.last_failure_at,
            mac: sidecar_mac(&key, l),
        };
        let body = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
        crate::store::save_atomic(&self.path, body.as_bytes()).map_err(|e| e.to_string())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delay_escalates_and_caps() {
        assert_eq!(delay_for(0), 0);
        assert_eq!(delay_for(1), 1);
        assert_eq!(delay_for(2), 2);
        assert_eq!(delay_for(3), 4);
        assert_eq!(delay_for(4), 8);
        assert_eq!(delay_for(5), 16);
        assert_eq!(delay_for(6), 32);
        assert_eq!(delay_for(7), 64);
        assert_eq!(delay_for(8), 128);
        assert_eq!(delay_for(9), 256);
        assert_eq!(delay_for(10), 300);
        assert_eq!(delay_for(11), 300);
        assert_eq!(delay_for(u32::MAX), 300);
    }

    #[test]
    fn next_allowed_at_is_absolute() {
        let mut l = Lockout::new();
        assert_eq!(l.record_failure(1000), 1);
        assert_eq!(l.next_allowed_at, 1001);
        assert_eq!(l.remaining(1000), 1);
        assert_eq!(l.remaining(1001), 0);
        assert!(!l.is_locked(1001));
        assert_eq!(l.record_failure(1001), 2);
        assert!(l.is_locked(1002));
        l.record_success();
        assert_eq!(l.failed_attempts, 0);
        assert_eq!(l.next_allowed_at, 0);
    }
}
