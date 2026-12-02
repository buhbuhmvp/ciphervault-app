// CipherVault — Rust host (Win32, no crates).
// Generated shell; reads project.json beside the exe.
// Build: rustc -O main.rs -o app.exe
#![windows_subsystem = "windows"]

use std::fs;

#[link(name = "user32")]
extern "system" {
    fn MessageBoxW(hwnd: isize, text: *const u16, caption: *const u16, utype: u32) -> i32;
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn manifest_path() -> Option<std::path::PathBuf> {
    let exe = std::env::current_exe().ok()?;
    exe.parent()?.parent().map(|d| d.join("project.json"))
}

fn read_manifest() -> Option<(String, String)> {
    let path = manifest_path()?;
    let text = fs::read_to_string(path).ok()?;
    let grab = |key: &str| -> Option<String> {
        let k = format!("\"{}\"", key);
        let start = text.find(&k)? + k.len();
        let colon = text[start..].find(':')? + start;
        let q1 = text[colon..].find('"')? + colon;
        let q2 = text[q1 + 1..].find('"')? + q1 + 1;
        Some(text[q1 + 1..q2].to_string())
    };
    Some((grab("name")?, grab("version")?))
}

fn main() {
    let selftest = std::env::args().any(|a| a == "--selftest");
    let (name, version) = read_manifest().unwrap_or_else(|| ("CipherVault".into(), "?".into()));
    let msg = format!("{}\nversion {}\nRust host · Copper Spice", name, version);

    if selftest {
        let p = manifest_path().map(|p| p.display().to_string())
                               .unwrap_or_else(|| "?".into());
        println!("selftest: manifest = {}", p);
        println!("  name    = {}", name);
        println!("  version = {}", version);
        println!("  OK");
        return;
    }
    let m = wide(&msg);
    let c = wide("Rust host");
    unsafe { MessageBoxW(0, m.as_ptr(), c.as_ptr(), 0x40); }
}
