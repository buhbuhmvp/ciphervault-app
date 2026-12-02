//! Stand-in for the main binary's `cli` module: the vault data model and the error type.
//!
//! In the merged tree this file is deleted and `methods_cli` uses `crate::cli::{CliError, Entry,
//! VaultData, read_master_password}` from the real cli.rs. The JSON shape here is byte-identical
//! to the main implementation's (`{"version":1,"entries":[...]}`) so vaults interoperate.

use std::io::{BufRead, IsTerminal, Write};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub name: String,
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultData {
    pub version: u32,
    pub entries: Vec<Entry>,
}

impl Default for VaultData {
    fn default() -> Self {
        VaultData { version: 1, entries: Vec::new() }
    }
}

impl VaultData {
    pub fn find(&self, name: &str) -> Option<usize> {
        self.entries.iter().position(|e| e.name == name)
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("vault data is always serialisable")
    }

    pub fn from_json(b: &[u8]) -> Result<VaultData, String> {
        let d: VaultData =
            serde_json::from_slice(b).map_err(|e| format!("vault plaintext is not valid JSON: {}", e))?;
        if d.version != 1 {
            return Err(format!("unsupported vault data version {}", d.version));
        }
        Ok(d)
    }
}

#[derive(Debug)]
pub enum CliError {
    Usage(String),
    Crypto(crate::crypto::CryptoError),
    Store(crate::store::StoreError),
    Password(String),
    Data(String),
    Io(String),
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CliError::Usage(m) => write!(f, "{}", m),
            CliError::Crypto(e) => write!(f, "{}", e),
            CliError::Store(e) => write!(f, "{}", e),
            CliError::Password(m) => write!(f, "{}", m),
            CliError::Data(m) => write!(f, "{}", m),
            CliError::Io(m) => write!(f, "{}", m),
        }
    }
}
impl std::error::Error for CliError {}
impl From<crate::crypto::CryptoError> for CliError {
    fn from(e: crate::crypto::CryptoError) -> Self {
        CliError::Crypto(e)
    }
}
impl From<crate::store::StoreError> for CliError {
    fn from(e: crate::store::StoreError) -> Self {
        CliError::Store(e)
    }
}

/// Mirror of the main CLI's reader: env var, else no-echo prompt, else a line from a pipe.
pub fn read_master_password(prompt: &str) -> Result<Zeroizing<String>, CliError> {
    if let Ok(p) = std::env::var("CIPHERV_PASSWORD") {
        if !p.is_empty() {
            return Ok(Zeroizing::new(p));
        }
    }
    if !std::io::stdin().is_terminal() {
        let mut line = Zeroizing::new(String::new());
        eprint!("{}", prompt);
        std::io::stderr().flush().ok();
        std::io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| CliError::Password(format!("read failed: {}", e)))?;
        while line.ends_with('\n') || line.ends_with('\r') {
            line.pop();
        }
        if line.is_empty() {
            return Err(CliError::Password("empty password".into()));
        }
        return Ok(line);
    }
    let p = rpassword::prompt_password(prompt).map_err(|e| CliError::Password(format!("prompt failed: {}", e)))?;
    Ok(Zeroizing::new(p))
}
