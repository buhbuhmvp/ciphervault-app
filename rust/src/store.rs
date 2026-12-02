//! Vault file I/O: atomic save (temp + fsync + rename) and restrictive reads.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub enum StoreError {
    Io(io::Error, String),
    NoTempLeftover,
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::Io(e, p) => write!(f, "{}: {}", p, e),
            StoreError::NoTempLeftover => write!(f, "internal: empty path"),
        }
    }
}
impl std::error::Error for StoreError {}

fn io_err(e: io::Error, p: &Path) -> StoreError {
    StoreError::Io(e, p.display().to_string())
}

/// `<path>.tmp` — same directory as the target, so rename() is atomic on the same volume.
pub fn temp_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(".tmp");
    PathBuf::from(s)
}

/// Read the whole vault file. Secrets are never written unencrypted, and the vault we
/// read here is always ciphertext; the caller wipes the derived plaintext.
pub fn load(path: &Path) -> Result<Vec<u8>, StoreError> {
    let mut f = File::open(path).map_err(|e| io_err(e, path))?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf).map_err(|e| io_err(e, path))?;
    Ok(buf)
}

pub fn exists(path: &Path) -> bool {
    path.is_file()
}

/// Create a new file that refuses to overwrite. Mode 0600 on unix.
fn create_new_private(path: &Path) -> Result<File, StoreError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path).map_err(|e| io_err(e, path))
}

/// fsync the containing directory so the rename itself is durable (unix).
#[cfg(unix)]
fn sync_dir(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}
#[cfg(not(unix))]
fn sync_dir(_dir: &Path) {}

/// Write `data` to `path` atomically:
///   1. write to `<path>.tmp` (created 0600, refused if it already exists as a symlink/regular file we did not write — we truncate instead)
///   2. flush + sync_all (fsync) so the bytes are on disk
///   3. rename over the target (atomic on NTFS and POSIX rename)
///   4. fsync the directory
/// On any failure the temp file is removed, so a crash cannot leave a half-written vault
/// in place of the real one and no `.tmp` is left behind.
pub fn save_atomic(path: &Path, data: &[u8]) -> Result<(), StoreError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            fs::create_dir_all(parent).map_err(|e| io_err(e, parent))?;
        }
    }
    let tmp = temp_path(path);

    // Clean up a stale temp from a previous crash, then create fresh.
    if tmp.exists() {
        let _ = fs::remove_file(&tmp);
    }
    let result = (|| -> Result<(), StoreError> {
        let mut f = create_new_private(&tmp)?;
        f.write_all(data).map_err(|e| io_err(e, &tmp))?;
        f.flush().map_err(|e| io_err(e, &tmp))?;
        f.sync_all().map_err(|e| io_err(e, &tmp))?;
        drop(f);
        fs::rename(&tmp, path).map_err(|e| io_err(e, path))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
        return result;
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            sync_dir(parent);
        }
        // Windows cannot fsync a directory handle without extra API; rename durability on
        // NTFS is provided by the file sync_all above plus the metadata journal.
    }
    if tmp.exists() {
        return Err(StoreError::NoTempLeftover);
    }
    Ok(())
}

/// Create a vault that must not already exist. Returns Err if the file is present.
pub fn create_exclusive(path: &Path, data: &[u8]) -> Result<(), StoreError> {
    if exists(path) {
        return Err(StoreError::Io(
            io::Error::new(io::ErrorKind::AlreadyExists, "file already exists"),
            path.display().to_string(),
        ));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            fs::create_dir_all(parent).map_err(|e| io_err(e, parent))?;
        }
    }
    save_atomic(path, data)
}

/// Remove a file created moments ago (used when init fails after writing, so a failed
/// init leaves no partial artifact). Explicit only.
pub fn remove(path: &Path) -> io::Result<()> {
    fs::remove_file(path)
}

/// Append an audit line (explicit deletes are logged per spec). Never logs secrets.
pub fn log_audit(vault: &Path, line: &str) {
    let log = match std::env::var_os("CIPHERV_AUDIT_LOG") {
        Some(p) => PathBuf::from(p),
        None => vault.with_extension("audit.log"),
    };
    let ts = timestamp();
    let entry = format!("{} {} {}\n", ts, vault.display(), line);
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    if let Ok(mut f) = opts.open(&log) {
        let _ = f.write_all(entry.as_bytes());
        let _ = f.sync_all();
    }
}

/// UTC timestamp without pulling a date crate: seconds since epoch are enough for an audit trail.
pub fn timestamp() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => format!("t={}.{:03}Z", d.as_secs(), d.subsec_millis()),
        Err(_) => "t=?".to_string(),
    }
}
