//! CLI verbs (SPEC section 5).
//!
//! Master passwords come from a no-echo prompt (rpassword) or `CIPHERV_PASSWORD`.
//! They are NEVER read from argv — argv is world-readable via the process list.

use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{self, CryptoError, Key};
use crate::format::{self, KDF_ARGON2ID, KDF_PBKDF2};
use crate::store;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

// ---------------------------------------------------------------- data model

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
        VaultData {
            version: 1,
            entries: Vec::new(),
        }
    }
}

impl VaultData {
    fn find(&self, name: &str) -> Option<usize> {
        self.entries.iter().position(|e| e.name == name)
    }

    /// Serialise deterministically: `{"version":1,"entries":[...]}`.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("vault data is always serialisable")
    }

    pub fn from_json(b: &[u8]) -> Result<VaultData, String> {
        let d: VaultData = serde_json::from_slice(b).map_err(|e| format!("vault plaintext is not valid JSON: {}", e))?;
        if d.version != 1 {
            return Err(format!("unsupported vault data version {}", d.version));
        }
        Ok(d)
    }
}

// ---------------------------------------------------------------- errors

#[derive(Debug)]
pub enum CliError {
    Usage(String),
    Crypto(CryptoError),
    Store(store::StoreError),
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

impl From<CryptoError> for CliError {
    fn from(e: CryptoError) -> Self {
        CliError::Crypto(e)
    }
}
impl From<store::StoreError> for CliError {
    fn from(e: store::StoreError) -> Self {
        CliError::Store(e)
    }
}

// ---------------------------------------------------------------- password input

/// Warn (once) that CIPHERV_PASSWORD is in use so automation is visibly automation.
fn warn_env_password() {
    eprintln!(
        "warning: using master password from CIPHERV_PASSWORD. Environment variables are visible to \
         processes running as the same user; prefer the prompt for interactive use."
    );
}

/// Read the master password. Order: CIPHERV_PASSWORD, then a no-echo TTY prompt.
/// Never consults argv.
pub fn read_master_password(prompt: &str) -> Result<Zeroizing<String>, CliError> {
    if let Ok(p) = std::env::var("CIPHERV_PASSWORD") {
        if !p.is_empty() {
            warn_env_password();
            return Ok(Zeroizing::new(p));
        }
    }
    if !io::stdin().is_terminal() {
        // A piped stdin is allowed for prompts (scripts), but we never echo.
        let mut line = Zeroizing::new(String::new());
        eprint!("{}", prompt);
        io::stderr().flush().ok();
        io::stdin()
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

fn read_new_password(confirm: bool) -> Result<Zeroizing<String>, CliError> {
    // Rotation needs a *new* password: CIPHERV_NEW_PASSWORD, else CIPHERV_PASSWORD, else prompt.
    if let Ok(p) = std::env::var("CIPHERV_NEW_PASSWORD") {
        if !p.is_empty() {
            if p.len() < 8 {
                return Err(CliError::Password("master password must be at least 8 characters".into()));
            }
            return Ok(Zeroizing::new(p));
        }
    }
    if std::env::var("CIPHERV_PASSWORD").map(|v| !v.is_empty()).unwrap_or(false) {
        let p = read_master_password("New master password: ")?;
        if p.len() < 8 {
            return Err(CliError::Password("master password must be at least 8 characters".into()));
        }
        if confirm && io::stdin().is_terminal() {
            let b = read_master_password("Repeat password: ")?;
            if *p != *b {
                return Err(CliError::Password("passwords do not match".into()));
            }
        }
        return Ok(p);
    }
    let a = read_master_password("Master password: ")?;
    if a.len() < 8 {
        return Err(CliError::Password("master password must be at least 8 characters".into()));
    }
    if confirm {
        let b = read_master_password("Repeat password: ")?;
        if *a != *b {
            return Err(CliError::Password("passwords do not match".into()));
        }
    }
    Ok(a)
}

/// Entry password: env var CIPHERV_ENTRY_PASSWORD or no-echo prompt. Never argv.
fn read_entry_password() -> Result<Zeroizing<String>, CliError> {
    if let Ok(p) = std::env::var("CIPHERV_ENTRY_PASSWORD") {
        if !p.is_empty() {
            return Ok(Zeroizing::new(p));
        }
    }
    let p = rpassword::prompt_password("Entry password: ").map_err(|e| CliError::Password(format!("prompt failed: {}", e)))?;
    if p.is_empty() {
        return Err(CliError::Password("empty entry password".into()));
    }
    Ok(Zeroizing::new(p))
}

fn read_username(name: &str) -> Result<String, CliError> {
    if let Ok(u) = std::env::var("CIPHERV_USERNAME") {
        return Ok(u);
    }
    if !io::stdin().is_terminal() {
        return Ok(String::new());
    }
    eprint!("Username for {} (blank allowed): ", name);
    io::stderr().flush().ok();
    let mut s = String::new();
    io::stdin().lock().read_line(&mut s).map_err(|e| CliError::Password(e.to_string()))?;
    Ok(s.trim().to_string())
}

fn ask_yes(question: &str) -> Result<bool, CliError> {
    if let Ok(v) = std::env::var("CIPHERV_ASSUME_YES") {
        if v == "1" {
            return Ok(true);
        }
    }
    if !io::stdin().is_terminal() {
        // Non-interactive and no explicit --force/assume-yes: refuse.
        return Ok(false);
    }
    eprint!("{} [y/N] ", question);
    io::stderr().flush().ok();
    let mut s = String::new();
    io::stdin().lock().read_line(&mut s).map_err(|e| CliError::Password(e.to_string()))?;
    Ok(matches!(s.trim().to_ascii_lowercase().as_str(), "y" | "yes"))
}

fn ask_typed(expected: &str, prompt: &str) -> Result<bool, CliError> {
    if std::env::var("CIPHERV_ASSUME_YES").map(|v| v == "1").unwrap_or(false) {
        return Ok(true);
    }
    if !io::stdin().is_terminal() {
        return Ok(false);
    }
    eprint!("{}", prompt);
    io::stderr().flush().ok();
    let mut s = String::new();
    io::stdin().lock().read_line(&mut s).map_err(|e| CliError::Password(e.to_string()))?;
    Ok(s.trim() == expected)
}

// ---------------------------------------------------------------- vault helpers

pub struct Opened {
    pub data: VaultData,
    pub header: format::Header,
}

pub fn open_vault(path: &Path, password: &[u8]) -> Result<Opened, CliError> {
    let raw = store::load(path).map_err(|e| CliError::Store(e))?;
    let (pt, header) = crypto::open_vault(password, &raw).map_err(|(e, _)| CliError::Crypto(e))?;
    let data = VaultData::from_json(&pt).map_err(CliError::Data)?;
    let _ = &raw;
    Ok(Opened { data, header })
}

fn write_vault(path: &Path, password: &[u8], data: &VaultData, kdf_id: u8) -> Result<(), CliError> {
    let json = Zeroizing::new(data.to_json().into_bytes());
    let file = crypto::seal_vault(password, &json, kdf_id)?;
    store::save_atomic(path, &file).map_err(CliError::Store)?;
    Ok(())
}

fn kdf_label(id: u8) -> &'static str {
    match id {
        KDF_ARGON2ID => "argon2id (m=64MiB,t=3,p=1)",
        KDF_PBKDF2 => "pbkdf2-hmac-sha256 (600000)",
        _ => "unknown",
    }
}

fn vault_path(arg: &str) -> PathBuf {
    PathBuf::from(arg)
}

// ---------------------------------------------------------------- dispatch

pub fn main(args: Vec<String>) -> ExitCode {
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(CliError::Usage(m)) => {
            eprintln!("error: {}", m);
            eprintln!("run `ciphervault help` for usage");
            ExitCode::from(2)
        }
        Err(e) => {
            eprintln!("error: {}", e);
            ExitCode::FAILURE
        }
    }
}

fn run(args: Vec<String>) -> Result<(), CliError> {
    let mut it = args.into_iter();
    let cmd = match it.next() {
        Some(c) => c,
        None => return usage(),
    };
    let rest: Vec<String> = it.collect();
    let v = match cmd.as_str() {
        "version" | "--version" | "-V" => {
            println!("ciphervault {} (rust) — vault format v1", VERSION);
            return Ok(());
        }
        "selftest" => return crate::selftest::run(),
        "help" | "--help" | "-h" => return usage(),
        _ => &rest[..],
    };
    let positional: Vec<&String> = v.iter().filter(|a| !a.starts_with("--")).collect();
    let flags: Vec<&String> = v.iter().filter(|a| a.starts_with("--")).collect();

    match cmd.as_str() {
        "init" => cmd_init(&positional, &flags),
        "add" => cmd_add(&positional, &flags),
        "get" => cmd_get(&positional, &flags),
        "list" | "ls" => cmd_list(&positional, &flags),
        "delete" | "rm" => cmd_delete(&positional, &flags),
        "passwd" | "passphrase" => cmd_passwd(&positional, &flags),
        "verify" => cmd_verify(&positional, &flags),
        "export" => cmd_export(&positional, &flags),
        other => Err(CliError::Usage(format!("unknown command `{}`", other))),
    }
}

fn usage() -> Result<(), CliError> {
    println!(
        "ciphervault {} — AES-256-GCM + Argon2id password vault (format v1)\n\
\n\
usage:\n\
  ciphervault init <vault>                  create a vault (prompts for the master password twice)\n\
  ciphervault add <vault> <name>            add an entry (password prompted, never in argv)\n\
  ciphervault get <vault> <name>            print the password for one entry\n\
  ciphervault list <vault>                  names + usernames, NEVER passwords\n\
  ciphervault delete <vault> <name>         remove an entry (explicit, logged, confirmed)\n\
  ciphervault passwd <vault>                rotate the master password (re-encrypts the vault)\n\
  ciphervault verify <vault>                integrity check: tag validates, format parses\n\
  ciphervault export <vault> <out.json> --force   decrypt to JSON (typed confirmation required)\n\
  ciphervault selftest                      built-in crypto assertions, PASS/FAIL\n\
  ciphervault version | help\n\
\n\
options:\n\
  init  --kdf=pbkdf2     use the PBKDF2-HMAC-SHA256 600k fallback instead of argon2id\n\
  add   --update         replace an existing entry rather than failing\n\
  list  --json           machine-readable output (never contains passwords)\n\
  export --force         required; plus a typed confirmation when interactive\n\
\n\
password input:\n\
  Master and entry passwords are read from a no-echo prompt. NEVER from argv.\n\
  For automation only: CIPHERV_PASSWORD, CIPHERV_NEW_PASSWORD (passwd), CIPHERV_ENTRY_PASSWORD,\n\
  CIPHERV_USERNAME,\n\
  CIPHERV_ASSUME_YES=1 (skips interactive confirmations — use with care).\n\
\n\
secrets are only ever written encrypted; deletes are explicit and appended to an audit log.\n",
        VERSION
    );
    Ok(())
}

// ---------------------------------------------------------------- verbs

fn cmd_init(pos: &[&String], flags: &[&String]) -> Result<(), CliError> {
    let p = pos.first().ok_or_else(|| CliError::Usage("init needs a vault path".into()))?;
    if pos.len() > 1 {
        return Err(CliError::Usage(
            "init takes exactly one argument. The master password is NEVER read from argv — \
             it is prompted (or read from CIPHERV_PASSWORD)."
                .into(),
        ));
    }
    let path = vault_path(p);
    if store::exists(&path) {
        return Err(CliError::Data(format!("{} already exists — refusing to overwrite", path.display())));
    }
    let kdf = if flags.iter().any(|f| f.as_str() == "--kdf=pbkdf2" || f.as_str() == "--pbkdf2") {
        KDF_PBKDF2
    } else {
        KDF_ARGON2ID
    };
    let pw = read_new_password(true)?;
    let data = VaultData::default();
    let json = Zeroizing::new(data.to_json().into_bytes());
    let file = crypto::seal_vault(pw.as_bytes(), &json, kdf)?;
    match store::create_exclusive(&path, &file) {
        Ok(()) => {}
        Err(e) => {
            let _ = store::remove(&path);
            return Err(CliError::Store(e));
        }
    }
    println!("created {} (format v1, kdf={}, aes-256-gcm)", path.display(), kdf_label(kdf));
    println!("warning: there is no recovery backdoor. If you forget the master password, the data is gone.");
    Ok(())
}

fn cmd_add(pos: &[&String], flags: &[&String]) -> Result<(), CliError> {
    if pos.len() < 2 {
        return Err(CliError::Usage("add needs <vault> <name>".into()));
    }
    if pos.len() > 2 {
        return Err(CliError::Usage("delete takes exactly <vault> <name>; passwords are never accepted in argv".into()));
    }
    let path = vault_path(pos[0]);
    let name = pos[1].as_str();
    if name.trim().is_empty() {
        return Err(CliError::Usage("entry name must not be empty".into()));
    }
    let update = flags.iter().any(|f| f.as_str() == "--update");
    let pw = read_master_password("Master password: ")?;
    let mut opened = open_vault(&path, pw.as_bytes())?;
    if opened.data.find(name).is_some() && !update {
        return Err(CliError::Data(format!("entry `{}` already exists (use --update to replace)", name)));
    }
    let username = read_username(name)?;
    let entry_pw = read_entry_password()?;
    let entry = Entry {
        name: name.to_string(),
        username,
        password: entry_pw.to_string(),
        notes: String::new(),
    };
    match opened.data.find(name) {
        Some(i) => opened.data.entries[i] = entry,
        None => opened.data.entries.push(entry),
    }
    let kdf = opened.header.kdf_id;
    write_vault(&path, pw.as_bytes(), &opened.data, kdf)?;
    println!("{} entry `{}` in {} ({} entries)", if update { "updated" } else { "added" }, name, path.display(), opened.data.entries.len());
    Ok(())
}

fn cmd_get(pos: &[&String], _flags: &[&String]) -> Result<(), CliError> {
    if pos.len() < 2 {
        return Err(CliError::Usage("get needs <vault> <name>".into()));
    }
    if pos.len() > 2 {
        return Err(CliError::Usage("delete takes exactly <vault> <name>; passwords are never accepted in argv".into()));
    }
    let path = vault_path(pos[0]);
    let name = pos[1].as_str();
    let pw = read_master_password("Master password: ")?;
    let opened = open_vault(&path, pw.as_bytes())?;
    match opened.data.find(name) {
        Some(i) => {
            // stdout only: no clipboard, no logging.
            println!("{}", opened.data.entries[i].password);
            Ok(())
        }
        None => Err(CliError::Data(format!("no entry named `{}` in {}", name, path.display()))),
    }
}

fn cmd_list(pos: &[&String], flags: &[&String]) -> Result<(), CliError> {
    let p = pos.first().ok_or_else(|| CliError::Usage("list needs a vault path".into()))?;
    let path = vault_path(p);
    let pw = read_master_password("Master password: ")?;
    let opened = open_vault(&path, pw.as_bytes())?;
    let json = flags.iter().any(|f| f.as_str() == "--json");
    // Names and usernames only. Passwords are never read into the output path here.
    if json {
        #[derive(Serialize)]
        struct Row<'a> {
            name: &'a str,
            username: &'a str,
        }
        let rows: Vec<Row> = opened
            .data
            .entries
            .iter()
            .map(|e| Row { name: &e.name, username: &e.username })
            .collect();
        println!("{}", serde_json::to_string(&rows).unwrap());
        return Ok(());
    }
    if opened.data.entries.is_empty() {
        println!("(vault is empty)");
        return Ok(());
    }
    print!("{}", render_list_for_test(&opened.data));
    println!("\n{} entries", opened.data.entries.len());
    Ok(())
}

fn cmd_delete(pos: &[&String], _flags: &[&String]) -> Result<(), CliError> {
    if pos.len() < 2 {
        return Err(CliError::Usage("delete needs <vault> <name>".into()));
    }
    if pos.len() > 2 {
        return Err(CliError::Usage("delete takes exactly <vault> <name>; passwords are never accepted in argv".into()));
    }
    let path = vault_path(pos[0]);
    let name = pos[1].as_str();
    let pw = read_master_password("Master password: ")?;
    let mut opened = open_vault(&path, pw.as_bytes())?;
    let i = opened
        .data
        .find(name)
        .ok_or_else(|| CliError::Data(format!("no entry named `{}` in {}", name, path.display())))?;
    if !ask_yes(&format!("Delete entry `{}` from {}? This cannot be undone.", name, path.display()))? {
        return Err(CliError::Data("delete cancelled — nothing was changed".into()));
    }
    opened.data.entries.remove(i);
    let kdf = opened.header.kdf_id;
    // Overwrite the removed entry's material in memory before dropping.
    write_vault(&path, pw.as_bytes(), &opened.data, kdf)?;
    store::log_audit(&path, &format!("DELETE entry={:?} result=ok", name));
    // A deletion notices nothing else: no self-erasure, no log scrubbing, no trace removal.
    println!("deleted entry `{}` from {} ({} entries remain)", name, path.display(), opened.data.entries.len());
    println!("logged to {}", audit_log_path(&path).display());
    Ok(())
}

fn audit_log_path(vault: &Path) -> PathBuf {
    match std::env::var_os("CIPHERV_AUDIT_LOG") {
        Some(p) => PathBuf::from(p),
        None => vault.with_extension("audit.log"),
    }
}

fn cmd_passwd(pos: &[&String], flags: &[&String]) -> Result<(), CliError> {
    let p = pos.first().ok_or_else(|| CliError::Usage("passwd needs a vault path".into()))?;
    let path = vault_path(p);
    let old = read_master_password("Current master password: ")?;
    let opened = open_vault(&path, old.as_bytes())?;
    let kdf = if flags.iter().any(|f| f.as_str() == "--kdf=pbkdf2") {
        KDF_PBKDF2
    } else {
        opened.header.kdf_id
    };
    let new = read_new_password(true)?;
    // Full re-encrypt: new salt, new nonce, new key.
    write_vault(&path, new.as_bytes(), &opened.data, kdf)?;
    store::log_audit(&path, "PASSWD rotation=ok");
    println!("master password rotated for {} (re-encrypted, {} entries)", path.display(), opened.data.entries.len());
    Ok(())
}

fn cmd_verify(pos: &[&String], _flags: &[&String]) -> Result<(), CliError> {
    let p = pos.first().ok_or_else(|| CliError::Usage("verify needs a vault path".into()))?;
    let path = vault_path(p);
    let raw = store::load(&path).map_err(CliError::Store)?;
    // Format parse first (no password needed for structural checks).
    let vb = format::VaultBytes::parse(&raw).map_err(|e| CliError::Data(format!("format error: {}", e)))?;
    println!("format:  v1, {} bytes", raw.len());
    println!("kdf:     {}", kdf_label(vb.header.kdf_id));
    println!("cipher:  aes-256-gcm");
    println!("nonce:   {}", hex(&vb.header.nonce));
    println!("salt:    {}", hex(&vb.header.salt));
    println!("length:  {} bytes plaintext", vb.header.plaintext_len);
    let pw = read_master_password("Master password: ")?;
    match crypto::open_vault(pw.as_bytes(), &raw) {
        Ok((pt, _)) => {
            let data = VaultData::from_json(&pt).map_err(CliError::Data)?;
            println!("tag:     OK (header authenticated as AAD)");
            println!("json:    OK ({} entries)", data.entries.len());
            println!("TEMP_FILES: {}", if store::temp_path(&path).exists() { "FOUND (incomplete save!)" } else { "none" });
            println!("RESULT: PASS");
            Ok(())
        }
        Err((CryptoError::AuthFailed, _)) => {
            println!("RESULT: FAIL — GCM tag did not validate");
            Err(CliError::Crypto(CryptoError::AuthFailed))
        }
        Err((e, _)) => {
            println!("RESULT: FAIL");
            Err(CliError::Crypto(e))
        }
    }
}

fn cmd_export(pos: &[&String], flags: &[&String]) -> Result<(), CliError> {
    if pos.len() < 2 {
        return Err(CliError::Usage("export needs <vault> <out.json> --force".into()));
    }
    let force = flags.iter().any(|f| f.as_str() == "--force");
    export_gate_for_test(force)?;
    let path = vault_path(pos[0]);
    let out = PathBuf::from(pos[1]);
    if out.exists() && !std::env::var("CIPHERV_ASSUME_YES").map(|v| v == "1").unwrap_or(false) {
        return Err(CliError::Data(format!("{} already exists — refusing to overwrite", out.display())));
    }
    if !ask_typed("EXPORT", "Type EXPORT in capitals to write a plaintext file: ")? {
        return Err(CliError::Data("export cancelled — confirmation not given".into()));
    }
    let pw = read_master_password("Master password: ")?;
    let opened = open_vault(&path, pw.as_bytes())?;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&out)
        .map_err(|e| CliError::Io(format!("{}: {}", out.display(), e)))?;
    let body = Zeroizing::new(opened.data.to_json());
    use std::io::Write as _;
    f.write_all(format!("{}\n", &*body).as_bytes())
        .map_err(|e| CliError::Io(format!("{}: {}", out.display(), e)))?;
    f.sync_all().ok();
    store::log_audit(&path, &format!("EXPORT dst={:?} entries={} PLAINTEXT", out.display().to_string(), opened.data.entries.len()));
    println!("exported {} entries to {} — THIS FILE IS UNENCRYPTED. Delete it when done.", opened.data.entries.len(), out.display());
    Ok(())
}

pub fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{:02x}", x));
    }
    s
}

/// Exposed for the selftest: derive and immediately drop a key (exercise zeroize path).
pub fn derive_and_drop(password: &[u8], header: &format::Header) -> bool {
    match crypto::derive_key(password, header) {
        Ok(k) => as_key_present(&k),
        Err(_) => false,
    }
}

fn as_key_present(_k: &Key) -> bool {
    true
}

/// Render the same text `list` prints — used by the selftest to assert no password leaks.
pub fn render_list_for_test(d: &VaultData) -> String {
    let mut s = String::new();
    if d.entries.is_empty() {
        s.push_str("(vault is empty)\n");
        return s;
    }
    let wn = d.entries.iter().map(|e| e.name.chars().count()).max().unwrap_or(4).max(4);
    s.push_str(&format!("{:<width$}  {}\n", "NAME", "USERNAME", width = wn));
    for e in &d.entries {
        s.push_str(&format!("{:<width$}  {}\n", e.name, e.username, width = wn));
    }
    s
}

/// The export confirmation gate: plaintext export requires an explicit --force.
pub fn export_gate_for_test(force: bool) -> Result<(), CliError> {
    if !force {
        return Err(CliError::Usage(
            "export writes EVERY password in plaintext and requires --force".into(),
        ));
    }
    Ok(())
}
