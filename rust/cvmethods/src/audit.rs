//! Hash-chained audit log.
//!
//! Every unlock attempt (success or failure), every method change, every destroy attempt and
//! the final destroy itself appends one line:
//!
//! ```text
//! {"seq":N,"at":<unix>,"event":"...","detail":"...","result":"...","prev":"<hex>","hash":"<hex>"}
//! ```
//!
//! where `hash = sha256(prev_bytes || canonical_entry_without_hash)` and `prev` is the
//! previous line's `hash` (the genesis line uses 32 zero bytes).
//!
//! **What this achieves:** editing, deleting, reordering or truncating entries after the
//! first is detectable by `verify()` — you cannot silently change history without also
//! recomputing every later line. The log is *append-only by policy*: this program never
//! rewrites or truncates it, and the destructive verbs do not touch it (log scrubbing is
//! explicitly out of scope for CipherVault — SPEC §1).
//!
//! **What it does NOT achieve:** anyone who can edit the file can recompute the whole chain
//! from scratch, because the chain is unkeyed. Detecting that requires an external anchor
//! (copy the head hash elsewhere, e.g. email it to yourself after each session). The tool
//! reports the head hash for exactly that purpose. No secret ever enters the log.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub seq: u64,
    pub at: u64,
    pub event: String,
    pub detail: String,
    pub result: String,
    pub prev: String,
    pub hash: String,
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{:02x}", x));
    }
    s
}

/// The bytes that are hashed: seq, at, event, detail, result, prev — with a length-prefixed
/// encoding so that field boundaries cannot be shifted to produce a different split of the
/// same bytes ("a","bc" vs "ab","c").
fn canonical(prev_hex: &str, seq: u64, at: u64, event: &str, detail: &str, result: &str) -> Vec<u8> {
    let mut v = Vec::new();
    let prev = hex_to_bytes(prev_hex);
    v.extend_from_slice(&prev);
    for f in [event.as_bytes(), detail.as_bytes(), result.as_bytes()] {
        v.extend_from_slice(&(f.len() as u32).to_be_bytes());
        v.extend_from_slice(f);
    }
    v.extend_from_slice(&seq.to_be_bytes());
    v.extend_from_slice(&at.to_be_bytes());
    v
}

fn hex_to_bytes(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    let mut i = 0;
    while i + 1 < b.len() {
        let hi = (b[i] as char).to_digit(16).unwrap_or(0) as u8;
        let lo = (b[i + 1] as char).to_digit(16).unwrap_or(0) as u8;
        out.push((hi << 4) | lo);
        i += 2;
    }
    out
}

fn entry_hash(prev_hex: &str, seq: u64, at: u64, event: &str, detail: &str, result: &str) -> String {
    let mut h = Sha256::new();
    h.update(canonical(prev_hex, seq, at, event, detail, result));
    hex(&h.finalize())
}

/// Append one entry to the log at `log_path`, chaining from the current tail. Creates the
/// file if absent. Returns the new head hash.
pub fn append(
    log_path: &std::path::Path,
    event: &str,
    detail: &str,
    result: &str,
) -> std::io::Result<String> {
    let existing = read_entries(log_path)?;
    let (seq, prev) = match existing.last() {
        Some(e) => (e.seq + 1, e.hash.clone()),
        None => (0, GENESIS.to_string()),
    };
    let at = crate::keyring::unix_now();
    // No newlines allowed inside fields (they would break the one-line-per-entry format).
    let clean = |s: &str| s.replace(['\n', '\r'], " ");
    let (event, detail, result) = (clean(event), clean(detail), clean(result));
    let hash = entry_hash(&prev, seq, at, &event, &detail, &result);
    let e = Entry {
        seq,
        at,
        event: event.clone(),
        detail: detail.clone(),
        result: result.clone(),
        prev,
        hash: hash.clone(),
    };
    let line = serde_json::to_string(&e).expect("entry serialises");
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(log_path)?;
    f.write_all(format!("{}\n", line).as_bytes())?;
    f.sync_all()?;
    Ok(hash)
}

pub fn read_entries(log_path: &std::path::Path) -> std::io::Result<Vec<Entry>> {
    let txt = match std::fs::read_to_string(log_path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut out = Vec::new();
    for (i, line) in txt.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<Entry>(line) {
            Ok(e) => out.push(e),
            Err(e) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("line {} is not a valid audit entry: {}", i + 1, e),
                ))
            }
        }
    }
    Ok(out)
}

#[derive(Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// seq numbers are not 0,1,2,... (an entry was removed from the middle).
    SeqGap { at_line: usize, expected: u64, found: u64 },
    /// the `prev` pointer does not match the previous line's hash (reorder/insert).
    PrevMismatch { at_line: usize },
    /// the recorded hash does not recompute (an entry was edited).
    HashMismatch { at_line: usize },
    /// first entry is not the genesis record.
    BadGenesis,
    Io(String),
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VerifyError::SeqGap { at_line, expected, found } => {
                write!(f, "line {}: sequence gap (expected seq {}, found {}) — an entry was removed", at_line, expected, found)
            }
            VerifyError::PrevMismatch { at_line } => {
                write!(f, "line {}: prev hash does not match the previous entry — entries were reordered or inserted", at_line)
            }
            VerifyError::HashMismatch { at_line } => {
                write!(f, "line {}: entry hash does not recompute — the entry was edited", at_line)
            }
            VerifyError::BadGenesis => write!(f, "first entry does not chain from the genesis hash"),
            VerifyError::Io(e) => write!(f, "{}", e),
        }
    }
}

/// Verify the whole chain. `Ok(entries)` when intact; the returned head hash is the last
/// entry's hash, which is the value to anchor externally.
pub fn verify(log_path: &std::path::Path) -> Result<Vec<Entry>, VerifyError> {
    let entries = read_entries(log_path).map_err(|e| VerifyError::Io(e.to_string()))?;
    let mut prev = GENESIS.to_string();
    for (i, e) in entries.iter().enumerate() {
        let line = i + 1;
        if e.seq != i as u64 {
            return Err(VerifyError::SeqGap { at_line: line, expected: i as u64, found: e.seq });
        }
        if i == 0 && e.prev != GENESIS {
            return Err(VerifyError::BadGenesis);
        }
        if e.prev != prev {
            return Err(VerifyError::PrevMismatch { at_line: line });
        }
        let want = entry_hash(&e.prev, e.seq, e.at, &e.event, &e.detail, &e.result);
        if want != e.hash {
            return Err(VerifyError::HashMismatch { at_line: line });
        }
        prev = e.hash.clone();
    }
    Ok(entries)
}

pub fn head(log_path: &std::path::Path) -> Result<String, VerifyError> {
    Ok(verify(log_path)?.last().map(|e| e.hash.clone()).unwrap_or_else(|| GENESIS.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("cvaudit-{}-{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.join("v.audit.jsonl")
    }

    #[test]
    fn chain_verifies_and_detects_edits() {
        let p = tmp("chain");
        append(&p, "INIT", "a", "ok").unwrap();
        append(&p, "UNLOCK", "method=password", "ok").unwrap();
        append(&p, "UNLOCK", "method=pin", "fail").unwrap();
        let es = verify(&p).expect("intact chain verifies");
        assert_eq!(es.len(), 3);
        assert_eq!(es[0].prev, GENESIS);
        assert_eq!(es[2].prev, es[1].hash);
        assert_eq!(head(&p).unwrap(), es[2].hash);

        // Edit one entry's detail and recompute nothing.
        let txt = std::fs::read_to_string(&p).unwrap();
        let tampered = txt.replacen("\"fail\"", "\"ok\"", 1);
        assert_ne!(txt, tampered);
        std::fs::write(&p, &tampered).unwrap();
        assert_eq!(verify(&p), Err(VerifyError::HashMismatch { at_line: 3 }));

        // Removing the middle entry is caught by the seq/prev check.
        let txt = std::fs::read_to_string(&p).unwrap();
        let lines: Vec<&str> = txt.lines().collect();
        std::fs::write(&p, format!("{}\n{}\n", lines[0], lines[2])).unwrap();
        assert!(matches!(verify(&p), Err(VerifyError::SeqGap { at_line: 2, .. })));
    }

    #[test]
    fn field_boundaries_are_unambiguous() {
        // Moving a character across the event/detail boundary must change the hash.
        let a = entry_hash(GENESIS, 0, 1, "AB", "C", "ok");
        let b = entry_hash(GENESIS, 0, 1, "A", "BC", "ok");
        assert_ne!(a, b);
    }
}
