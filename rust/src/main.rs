//! CipherVault — a password vault in Rust.
//!
//! Format v1: AES-256-GCM, Argon2id (PBKDF2-HMAC-SHA256 fallback), header authenticated as AAD,
//! atomic saves. Master passwords from a no-echo prompt or CIPHERV_PASSWORD — never argv.
//!
//! Deliberately absent: self-deletion, log scrubbing, trace removal, anti-forensics.
//! Deletes are explicit, confirmed and logged.

mod cli;
mod crypto;
mod format;
mod selftest;
mod store;

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    cli::main(args)
}
