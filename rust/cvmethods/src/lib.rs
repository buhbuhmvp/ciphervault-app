//! `cvmethods` — CipherVault multi-method unlock, persistent lockout, hash-chained audit and
//! explicit destroy, built as a carrier crate so these modules compile against the *same*
//! format.rs / crypto.rs / store.rs as the main `ciphervault` binary.
//!
//! When the main tree is green, the three library modules (`keyring`, `lockout`, `audit`) and
//! `methods_cli` are copied into `rust/src/` and the shared modules below are replaced by the
//! real ones (`crate::cli`, `crate::crypto`, `crate::format`, `crate::store`). See INTEGRATION.md.

#[path = "../../src/crypto.rs"]
pub mod crypto;
#[path = "../../src/format.rs"]
pub mod format;
#[path = "../../src/store.rs"]
pub mod store;

/// Stand-in for the main binary's `cli` module (it is mid-rewrite in the parent tree while this
/// crate is developed). Provides exactly the data model and error type the new modules use.
pub mod cli;

pub mod audit;
pub mod keyring;
pub mod lockout;
pub mod methods_cli;
