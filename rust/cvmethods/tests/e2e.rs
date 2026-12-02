//! End-to-end tests against the built `cvmethods` binary.
//!
//! Every test spawns the real executable in a fresh process, with secrets supplied through
//! environment variables (the CLI's documented automation path) and stdin closed. That is what
//! makes the lockout tests meaningful: the counter must survive a process exit, which can only
//! be shown by running the program twice.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const EXE_NAME: &str = if cfg!(windows) { "cvmethods.exe" } else { "cvmethods" };

fn exe() -> PathBuf {
    // target/debug/deps/e2e-<hash>.exe  ->  target/debug/cvmethods.exe
    // Walk up from the test binary until we sit next to the crate binary.
    let mut dir = std::env::current_exe().expect("test exe path");
    dir.pop();
    for _ in 0..4 {
        // Never accept target/debug/deps/cvmethods.exe: that is the test harness, not the CLI.
        if dir.file_name().map(|n| n != "deps").unwrap_or(false) {
            let cand = dir.join(EXE_NAME);
            if cand.is_file() {
                return cand;
            }
        }
        if !dir.pop() {
            break;
        }
    }
    panic!("{} not found near {}", EXE_NAME, std::env::current_exe().unwrap().display());
}

fn workdir(tag: &str) -> PathBuf {
    use std::time::{SystemTime, UNIX_EPOCH};
    let n = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let d = std::env::temp_dir().join(format!("cvmm-{}-{}-{}", tag, std::process::id(), n));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("create workdir");
    d
}

struct Run {
    out: Output,
}

impl Run {
    fn ok(&self) -> bool {
        self.out.status.success()
    }
    fn stdout(&self) -> String {
        String::from_utf8_lossy(&self.out.stdout).to_string()
    }
    fn stderr(&self) -> String {
        String::from_utf8_lossy(&self.out.stderr).to_string()
    }
    fn all(&self) -> String {
        format!("{}\n{}", self.stdout(), self.stderr())
    }
}

fn run_env(vars: &[(&str, &str)], args: &[&str]) -> Run {
    let mut c = Command::new(exe());
    c.args(args).stdin(std::process::Stdio::null());
    for k in [
        "CIPHERV_PASSWORD",
        "CIPHERV_PIN",
        "CIPHERV_TOTP_CODE",
        "CIPHERV_DESTROY_WORD",
        "CIPHERV_ENTRY_PASSWORD",
        "CIPHERV_AUDIT_LOG",
        "CIPHERV_BIOMETRIC_VERIFIER",
        "CIPHERV_LOCKOUT_CAP_SECS",
    ] {
        c.env_remove(k);
    }
    for (k, v) in vars {
        c.env(k, v);
    }
    let run = Run { out: c.output().expect("spawn binary") };
    if std::env::var("CVMM_ECHO").is_ok() {
        println!("$ {:?}\n   ok={}\n{}{}", args, run.ok(), run.stdout(), run.stderr());
    }
    run
}

const PW: &str = "correct horse battery staple";

fn init_vault(dir: &Path) -> PathBuf {
    let v = dir.join("v.vault");
    let r = run_env(&[("CIPHERV_PASSWORD", PW)], &["init", v.to_str().unwrap()]);
    assert!(r.ok(), "init failed: {}", r.all());
    v
}

/// init + convert to a key-slot vault. A plain vault has only a password slot, so conversion
/// is done by adding a *new* method (here a PIN).
fn init_slots(dir: &Path) -> PathBuf {
    let v = init_vault(dir);
    let r = run_env(&[("CIPHERV_PASSWORD", PW), ("CIPHERV_PIN", "314159")],
                    &["add-method", v.to_str().unwrap(), "pin"]);
    assert!(r.ok(), "add-method pin failed: {}", r.all());
    assert!(PathBuf::from(format!("{}.keyring.json", v.display())).is_file(), "key-file missing");
    // Conversion must leave the password slot working.
    let r = run_env(&[("CIPHERV_PASSWORD", PW)], &["unlock", v.to_str().unwrap(), "--method=password"]);
    assert!(r.ok(), "password slot must survive conversion: {}", r.all());
    v
}

fn add_entry(v: &Path, name: &str, pw: &str) {
    let r = run_env(
        &[("CIPHERV_PASSWORD", PW), ("CIPHERV_ENTRY_PASSWORD", pw), ("CIPHERV_USERNAME", "u@example.com")],
        &["add", v.to_str().unwrap(), name],
    );
    assert!(r.ok(), "add failed: {}", r.all());
}

fn line_after(hay: &str, prefix: &str) -> String {
    hay.lines().find_map(|l| l.strip_prefix(prefix)).unwrap_or("").trim().to_string()
}

fn totp_now(v: &Path) -> String {
    let r = run_env(&[], &["totp", v.to_str().unwrap()]);
    assert!(r.ok(), "totp helper: {}", r.all());
    r.stdout().trim().to_string()
}

// ---------------------------------------------------------------- A: every method unlocks alone

#[test]
fn each_method_alone_unlocks_the_same_vault() {
    let dir = workdir("methods");
    let v = init_slots(&dir);
    add_entry(&v, "github", "gh-secret-1");
    let vs = v.to_str().unwrap();

    let r = run_env(&[("CIPHERV_PASSWORD", PW), ("CIPHERV_PIN", "482913")], &["add-method", vs, "pin"]);
    assert!(r.ok(), "add-method pin: {}", r.all());
    assert!(r.all().contains("WARNING: a PIN is weak"), "PIN warning must be printed: {}", r.all());

    let r = run_env(&[("CIPHERV_PASSWORD", PW)], &["add-method", vs, "totp"]);
    assert!(r.ok(), "add-method totp: {}", r.all());
    let secret_b32 = r
        .stdout()
        .lines()
        .find_map(|l| l.strip_prefix("TOTP secret (base32; SHA-1, 6 digits, 30 s): "))
        .expect("totp secret printed")
        .trim()
        .to_string();

    let verifier = dir.join("hello.cmd");
    std::fs::write(&verifier, format!("@echo {}\r\n", "11".repeat(32))).unwrap();
    let cmd = format!("\"{}\"", verifier.display());
    let r = run_env(&[("CIPHERV_PASSWORD", PW), ("CIPHERV_BIOMETRIC_VERIFIER", &cmd)],
                    &["add-method", vs, "biometric"]);
    assert!(r.ok(), "add-method biometric: {}", r.all());

    // Four unlocks, four separate processes, each with exactly ONE credential in the env.
    let r = run_env(&[("CIPHERV_PASSWORD", PW)], &["unlock", vs, "--method=password"]);
    assert!(r.ok(), "password unlock: {}", r.all());
    let fp_pw = line_after(&r.stdout(), "data-key fingerprint: ");

    let r = run_env(&[("CIPHERV_PIN", "482913")], &["unlock", vs, "--method=pin"]);
    assert!(r.ok(), "pin unlock with no password in env: {}", r.all());
    let fp_pin = line_after(&r.stdout(), "data-key fingerprint: ");

    let code = totp_now(&v);
    let r = run_env(&[("CIPHERV_TOTP_CODE", &code)], &["unlock", vs, "--method=totp"]);
    assert!(r.ok(), "totp unlock: {}", r.all());
    let fp_totp = line_after(&r.stdout(), "data-key fingerprint: ");

    let r = run_env(&[("CIPHERV_BIOMETRIC_VERIFIER", &cmd)], &["unlock", vs, "--method=biometric"]);
    assert!(r.ok(), "biometric unlock: {}", r.all());
    let fp_bio = line_after(&r.stdout(), "data-key fingerprint: ");

    assert!(!fp_pw.is_empty(), "fingerprint must be printed");
    assert_eq!(fp_pw, fp_pin, "pin must yield the same data key");
    assert_eq!(fp_pw, fp_totp, "totp must yield the same data key");
    assert_eq!(fp_pw, fp_bio, "biometric must yield the same data key");

    let r = run_env(&[("CIPHERV_PIN", "482913")], &["unlock", vs, "--method=pin"]);
    assert!(r.stdout().contains("(1 entries)"), "entry count: {}", r.stdout());

    let r = run_lk(&[("CIPHERV_PIN", "000000")], &["unlock", vs, "--method=pin"]);
    assert!(!r.ok(), "wrong PIN must fail");
    assert!(r.all().contains("wrong `pin` credential"), "reason: {}", r.all());
    assert!(secret_b32.len() >= 32, "secret b32: {}", secret_b32);

    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------- B: persistent lockout

/// The lockout delay is capped for this test so the suite runs in seconds. The *shape* being
/// proven is unchanged: 1, 2, 4, 8 ... 2^(n-1), flattening at the cap.
const CAP: &str = "2";

fn run_lk(vars: &[(&str, &str)], args: &[&str]) -> Run {
    let mut v: Vec<(&str, &str)> = vec![("CIPHERV_LOCKOUT_CAP_SECS", CAP)];
    v.extend_from_slice(vars);
    run_env(&v, args)
}

#[test]
fn wrong_pin_counter_survives_process_restart_and_delay_escalates() {
    let dir = workdir("lockout");
    let v = init_slots(&dir);
    add_entry(&v, "bank", "bank-secret");
    let r = run_lk(&[("CIPHERV_PASSWORD", PW), ("CIPHERV_PIN", "137924")],
                   &["add-method", v.to_str().unwrap(), "pin"]);
    assert!(r.ok(), "{}", r.all());
    let vs = v.to_str().unwrap();

    // --- process #1: first wrong PIN ---
    let p1 = run_lk(&[("CIPHERV_PIN", "999999")], &["unlock", vs, "--method=pin"]);
    assert!(!p1.ok(), "wrong pin must fail: {}", p1.all());
    assert!(p1.all().contains("Failed attempt 1 recorded"), "{}", p1.all());

    // --- process #2, immediately: even the CORRECT pin is inside the window, which proves the
    //     counter was persisted to disk by the previous process, not held in memory. ---
    let p2 = run_lk(&[("CIPHERV_PIN", "137924")], &["unlock", vs, "--method=pin"]);
    assert!(!p2.ok(), "correct pin inside the lockout window must be refused: {}", p2.all());
    assert!(p2.all().contains("locked out"), "{}", p2.all());
    assert!(p2.all().contains("1 consecutive failed attempt"), "{}", p2.all());

    // --- process #3 after the window: the counter continues at 2, not back at 1 ---
    wait_for_unlock_window(vs);
    let p3 = run_lk(&[("CIPHERV_PIN", "999998")], &["unlock", vs, "--method=pin"]);
    assert!(p3.all().contains("Failed attempt 2 recorded"), "counter did not persist across processes: {}", p3.all());

    // Escalation schedule, read from the persisted state in a further process.
    wait_for_unlock_window(vs);
    let p4 = run_lk(&[("CIPHERV_PIN", "111111")], &["unlock", vs, "--method=pin"]);
    assert!(p4.all().contains("Failed attempt 3 recorded"), "{}", p4.all());
    let st = run_lk(&[], &["lockout-status", vs]);
    assert!(st.ok(), "{}", st.all());
    assert!(st.stdout().contains("failed_attempts: 3"), "{}", st.stdout());
    assert!(st.stdout().contains("delay_if_fail_now: 2 s"), "capped delay reached: {}", st.stdout());
    assert!(st.stdout().contains("delay_cap: 2 s"), "{}", st.stdout());

    // A correct PIN after the window clears the counter, in yet another process.
    wait_for_unlock_window(vs);
    let good = run_lk(&[("CIPHERV_PIN", "137924")], &["unlock", vs, "--method=pin"]);
    assert!(good.ok(), "correct pin after window: {}", good.all());
    let st = run_lk(&[], &["lockout-status", vs]);
    assert!(st.stdout().contains("failed_attempts: 0"), "success must reset: {}", st.stdout());

    let _ = std::fs::remove_dir_all(&dir);
}

/// The pure escalation schedule, 1 -> 2 -> 4 -> 8 -> ... -> 300, with the production cap.
#[test]
fn delay_schedule_is_exponential_up_to_300s() {
    use cvmethods::lockout::{delay_for, delay_cap};
    // No cap override in this process: production behaviour.
    std::env::remove_var("CIPHERV_LOCKOUT_CAP_SECS");
    assert_eq!(delay_cap(), 300);
    let want = [
        (0u32, 0u64),
        (1, 1),
        (2, 2),
        (3, 4),
        (4, 8),
        (5, 16),
        (6, 32),
        (7, 64),
        (8, 128),
        (9, 256),
        (10, 300),
        (11, 300),
        (12, 300),
        (100, 300),
    ];
    for (n, d) in want {
        assert_eq!(delay_for(n), d, "delay after {} failures", n);
    }
    // next_allowed_at is absolute: it is a deadline, not a countdown held in memory.
    let mut l = cvmethods::lockout::Lockout::new();
    assert_eq!(l.record_failure(1_000), 1);
    assert_eq!(l.next_allowed_at, 1_001);
    assert_eq!(l.remaining(1_000), 1);
    assert!(l.is_locked(1_000));
    assert!(!l.is_locked(1_001));
    assert_eq!(l.record_failure(1_001), 2);
    assert_eq!(l.next_allowed_at, 1_003);
    l.record_success();
    assert_eq!((l.failed_attempts, l.next_allowed_at), (0, 0));
}

/// Fail counters already on disk keep escalating across processes even when the delay window
/// is short: the persisted attempt count is what drives the schedule.
#[test]
fn persisted_counter_keeps_escalating_across_processes() {
    let dir = workdir("persist");
    let v = init_slots(&dir);
    let lp = PathBuf::from(format!("{}.lockout.json", v.display()));
    let vs = v.to_str().unwrap();

    // Three independent processes, each failing once, each after clearing the delay window by
    // rewriting only the deadline (the MAC is recomputed by the program on every failure, so we
    // let the program own the file and just wait out a 1 s cap).
    for expect in 1..=3u32 {
        wait_for_unlock_window(vs);
        let r = run_lk(&[("CIPHERV_PASSWORD", "not-the-password")], &["unlock", vs, "--method=password"]);
        assert!(
            r.all().contains(&format!("Failed attempt {} recorded", expect)),
            "expected attempt {} in a fresh process: {}",
            expect,
            r.all()
        );
    }
    let st = run_lk(&[], &["lockout-status", vs]);
    assert!(st.stdout().contains("failed_attempts: 3"), "{}", st.stdout());

    // The sidecar really is on disk and holds the counter (not just process memory).
    let txt = std::fs::read_to_string(&lp).unwrap();
    assert!(txt.contains("\"failed_attempts\": 3"), "{}", txt);

    let _ = std::fs::remove_dir_all(&dir);
}

fn wait_for_unlock_window(v: &str) {
    for _ in 0..40 {
        let st = run_lk(&[], &["lockout-status", v]);
        let s = st.stdout();
        let rem: u64 = s
            .lines()
            .find(|l| l.starts_with("next_allowed_at:"))
            .and_then(|l| l.split("(in ").nth(1))
            .and_then(|x| x.trim_end_matches(" s)").parse().ok())
            .unwrap_or(0);
        if rem == 0 {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(rem * 1000 + 120));
    }
    panic!("lockout never expired");
}

#[test]
fn failed_logins_never_modify_or_delete_the_vault() {
    let dir = workdir("nowipe");
    let v = init_slots(&dir);
    add_entry(&v, "x", "y");
    let before = std::fs::read(&v).unwrap();
    for _ in 0..3 {
        let _ = run_lk(&[("CIPHERV_PASSWORD", "wrong-password-attempt")],
                       &["unlock", v.to_str().unwrap(), "--method=password"]);
        let _ = std::fs::remove_file(format!("{}.lockout.json", v.display()));
    }
    let after = std::fs::read(&v).unwrap();
    assert_eq!(before, after, "failed logins must never modify the vault file");
    assert!(v.is_file(), "no auto-wipe: the vault must survive failed logins");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tampered_lockout_sidecar_fails_closed() {
    let dir = workdir("tamper");
    let v = init_slots(&dir);
    let _ = run_lk(&[("CIPHERV_PASSWORD", "nope-nope-nope")],
                   &["unlock", v.to_str().unwrap(), "--method=password"]);
    let lp = PathBuf::from(format!("{}.lockout.json", v.display()));
    let txt = std::fs::read_to_string(&lp).expect("sidecar written");
    assert!(txt.contains("\"failed_attempts\": 1"), "{}", txt);
    std::fs::write(&lp, txt.replace("\"failed_attempts\": 1", "\"failed_attempts\": 0")).unwrap();
    let r = run_lk(&[("CIPHERV_PASSWORD", PW)], &["unlock", v.to_str().unwrap(), "--method=password"]);
    assert!(!r.ok(), "a hand-edited counter must be refused");
    assert!(r.all().contains("MAC mismatch"), "{}", r.all());
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------- C: audit chain

#[test]
fn audit_chain_verifies_and_detects_a_tampered_entry() {
    let dir = workdir("audit");
    let v = init_slots(&dir);
    let vs = v.to_str().unwrap();
    let logp = dir.join("v.audit.log");

    let _ = run_lk(&[("CIPHERV_PASSWORD", "bad-one-here")], &["unlock", vs, "--method=password"]);
    let _ = run_env(&[("CIPHERV_PASSWORD", PW)], &["unlock", vs, "--method=password"]);
    let _ = run_env(&[("CIPHERV_PASSWORD", PW)], &["destroy", vs]);

    let r = run_env(&[], &["audit-verify", logp.to_str().unwrap()]);
    assert!(r.ok(), "chain should verify: {}", r.all());
    assert!(r.stdout().contains("RESULT: PASS"), "{}", r.stdout());
    let entries: usize = r
        .stdout()
        .lines()
        .find_map(|l| l.strip_prefix("entries: "))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(entries >= 4, "expected several entries, got {}", entries);

    // Edit a failure into a success, leaving the stored hash as it was.
    let txt = std::fs::read_to_string(&logp).unwrap();
    let tampered = txt.replacen("fail: wrong `password` credential", "ok", 1);
    assert_ne!(txt, tampered, "test needs a failure line to tamper with");
    std::fs::write(&logp, &tampered).unwrap();
    let r = run_env(&[], &["audit-verify", logp.to_str().unwrap()]);
    assert!(!r.ok(), "tampered log must fail verification");
    assert!(r.stdout().contains("RESULT: FAIL"), "{}", r.stdout());
    assert!(r.all().contains("does not recompute"), "{}", r.all());

    // Remove a middle line instead.
    let lines: Vec<&str> = txt.lines().collect();
    let mut squeezed = String::new();
    for (i, l) in lines.iter().enumerate() {
        if i == 1 {
            continue;
        }
        squeezed.push_str(l);
        squeezed.push('\n');
    }
    std::fs::write(&logp, squeezed).unwrap();
    let r = run_env(&[], &["audit-verify", logp.to_str().unwrap()]);
    assert!(!r.ok(), "removed entry must fail verification");
    assert!(r.all().contains("sequence gap"), "{}", r.all());

    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------- D: explicit destroy

#[test]
fn destroy_requires_password_and_typed_word() {
    let dir = workdir("destroy");
    let v = init_slots(&dir);
    add_entry(&v, "k", "v");
    let vs = v.to_str().unwrap();

    let r = run_env(&[("CIPHERV_PASSWORD", "definitely-not-it"), ("CIPHERV_DESTROY_WORD", "DESTROY")],
                    &["destroy", vs]);
    assert!(!r.ok(), "wrong password must not destroy");
    assert!(r.all().contains("wrong master password"), "{}", r.all());
    assert!(v.is_file(), "vault must survive");

    let r = run_env(&[("CIPHERV_PASSWORD", PW), ("CIPHERV_DESTROY_WORD", "destroy")], &["destroy", vs]);
    assert!(!r.ok(), "lowercase word must not destroy");
    assert!(r.all().contains("cancelled"), "{}", r.all());
    assert!(v.is_file(), "vault must survive");

    let r = run_env(&[("CIPHERV_PASSWORD", PW)], &["destroy", vs]);
    assert!(!r.ok(), "no confirmation word must not destroy");
    assert!(v.is_file(), "vault must survive");

    let r = run_env(&[("CIPHERV_PASSWORD", PW), ("CIPHERV_DESTROY_WORD", "DESTROY")], &["destroy", vs]);
    assert!(r.ok(), "destroy with both gates: {}", r.all());
    assert!(!v.exists(), "vault file must be gone");
    assert!(!PathBuf::from(format!("{}.keyring.json", v.display())).exists(), "key-file must be gone");

    let r = run_env(&[], &["audit-verify", vs]);
    assert!(r.ok(), "audit chain must still verify after destroy: {}", r.all());
    assert!(r.all().contains("DESTROY"), "final destroy entry present: {}", r.all());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn destroy_refuses_directories_globs_and_non_vaults() {
    let dir = workdir("refuse");
    let md = dir.to_str().unwrap();

    let sub = dir.join("adir");
    std::fs::create_dir_all(&sub).unwrap();
    let r = run_env(&[("CIPHERV_PASSWORD", PW), ("CIPHERV_DESTROY_WORD", "DESTROY")],
                    &["destroy", sub.to_str().unwrap()]);
    assert!(!r.ok(), "directory must be refused");
    assert!(r.all().contains("is a directory"), "{}", r.all());
    assert!(sub.is_dir(), "directory must still exist");

    let plain = dir.join("notes.txt");
    std::fs::write(&plain, b"just notes, not a vault\n").unwrap();
    let r = run_env(&[("CIPHERV_PASSWORD", PW), ("CIPHERV_DESTROY_WORD", "DESTROY")],
                    &["destroy", plain.to_str().unwrap()]);
    assert!(!r.ok(), "non-vault must be refused");
    assert!(r.all().contains("no CIPHERV1 magic"), "{}", r.all());
    assert!(plain.is_file(), "non-vault must still exist");

    let glob = format!("{}/*.vault", md);
    let r = run_env(&[("CIPHERV_PASSWORD", PW), ("CIPHERV_DESTROY_WORD", "DESTROY")], &["destroy", &glob]);
    assert!(!r.ok(), "glob must be refused");
    assert!(r.all().contains("glob"), "{}", r.all());

    // CIPHERV1 magic but a broken header: passes the magic gate, fails the password gate,
    // and is never deleted.
    let fake = dir.join("fake.vault");
    let mut b = b"CIPHERV1".to_vec();
    b.extend_from_slice(&[0u8; 60]);
    std::fs::write(&fake, &b).unwrap();
    let r = run_env(&[("CIPHERV_PASSWORD", PW), ("CIPHERV_DESTROY_WORD", "DESTROY")],
                    &["destroy", fake.to_str().unwrap()]);
    assert!(!r.ok(), "fake vault must not be destroyed");
    assert!(fake.is_file(), "fake vault file must still exist");

    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------- extras

#[test]
fn totp_rejects_wrong_and_malformed_codes() {
    let dir = workdir("totp");
    let v = init_slots(&dir);
    let r = run_env(&[("CIPHERV_PASSWORD", PW)], &["add-method", v.to_str().unwrap(), "totp"]);
    assert!(r.ok(), "{}", r.all());
    let vs = v.to_str().unwrap();

    let code = totp_now(&v);
    let r = run_env(&[("CIPHERV_TOTP_CODE", &code)], &["unlock", vs, "--method=totp"]);
    assert!(r.ok(), "current code accepted: {}", r.all());

    let wrong = if code == "000000" { "111111" } else { "000000" };
    let r = run_lk(&[("CIPHERV_TOTP_CODE", wrong)], &["unlock", vs, "--method=totp"]);
    assert!(!r.ok(), "wrong code must fail");
    assert!(r.all().contains("TOTP rejected"), "{}", r.all());

    let r = run_lk(&[("CIPHERV_TOTP_CODE", "12")], &["unlock", vs, "--method=totp"]);
    assert!(!r.ok(), "malformed code must fail");
    assert!(r.all().contains("exactly 6 digits"), "{}", r.all());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn keyfile_cannot_be_moved_to_another_vault() {
    let d1 = workdir("bind1");
    let d2 = workdir("bind2");
    let a = init_slots(&d1);
    let b = init_vault(&d2);
    let r = run_env(&[("CIPHERV_PASSWORD", PW), ("CIPHERV_PIN", "271828")],
                    &["add-method", b.to_str().unwrap(), "pin"]);
    assert!(r.ok(), "{}", r.all());
    let kf_a = PathBuf::from(format!("{}.keyring.json", a.display()));
    let kf_b = PathBuf::from(format!("{}.keyring.json", b.display()));
    std::fs::copy(&kf_a, &kf_b).unwrap();
    let r = run_env(&[("CIPHERV_PASSWORD", PW)], &["unlock", b.to_str().unwrap(), "--method=password"]);
    assert!(!r.ok(), "a key-file from another vault must not open this one: {}", r.all());
    assert!(r.all().contains("binding mismatch") || r.all().contains("wrong"), "{}", r.all());
    let _ = std::fs::remove_dir_all(&d1);
    let _ = std::fs::remove_dir_all(&d2);
}

#[test]
fn biometric_verifier_failure_does_not_unlock() {
    let dir = workdir("biofail");
    let v = init_slots(&dir);
    let ok_file = dir.join("ok.cmd");
    std::fs::write(&ok_file, format!("@echo {}\r\n", "ab".repeat(32))).unwrap();
    let ok_cmd = format!("\"{}\"", ok_file.display());
    let r = run_env(&[("CIPHERV_PASSWORD", PW), ("CIPHERV_BIOMETRIC_VERIFIER", &ok_cmd)],
                    &["add-method", v.to_str().unwrap(), "biometric"]);
    assert!(r.ok(), "{}", r.all());
    assert!(r.all().contains("does not call Windows Hello directly"), "must state the limitation: {}", r.all());

    let bad = dir.join("bad.cmd");
    std::fs::write(&bad, "exit /b 1\r\n").unwrap();
    let bad_cmd = format!("\"{}\"", bad.display());
    let r = run_lk(&[("CIPHERV_BIOMETRIC_VERIFIER", &bad_cmd)],
                   &["unlock", v.to_str().unwrap(), "--method=biometric"]);
    assert!(!r.ok(), "failed presence check must not unlock");
    assert!(r.all().contains("presence check did not pass"), "{}", r.all());

    let junk = dir.join("junk.cmd");
    std::fs::write(&junk, "@echo not-a-key\r\n").unwrap();
    let junk_cmd = format!("\"{}\"", junk.display());
    let r = run_lk(&[("CIPHERV_BIOMETRIC_VERIFIER", &junk_cmd)],
                   &["unlock", v.to_str().unwrap(), "--method=biometric"]);
    assert!(!r.ok(), "short verifier output must not unlock");
    assert!(r.all().contains("64 hex characters"), "{}", r.all());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn removing_the_last_method_is_refused() {
    let salt: [u8; 16] = [7u8; 16];
    let dek = cvmethods::keyring::new_data_key().unwrap();
    let mut kr = cvmethods::keyring::Keyring::empty(&salt);
    kr.add_slot(cvmethods::keyring::MethodParams::Password, PW.as_bytes(), &dek, &salt).unwrap();
    let e = kr.remove("password").unwrap_err();
    assert!(e.to_string().contains("unopenable"), "{}", e);
}

// ---------------------------------------------------------------- conversion rules

#[test]
fn first_conversion_is_atomic_and_password_add_is_refused() {
    let dir = workdir("convert");
    let v = init_slots(&dir);
    add_entry(&v, "keep", "me");
    let vs = v.to_str().unwrap();
    let before = std::fs::read(&v).unwrap();

    // Re-adding `password` to a already-converted vault is refused, not a silent rewrite.
    let r = run_env(&[("CIPHERV_PASSWORD", PW)], &["add-method", vs, "password"]);
    assert!(!r.ok(), "password already exists; must refuse");
    assert!(r.all().contains("already has a `password` method"), "{}", r.all());
    assert_eq!(std::fs::read(&v).unwrap(), before, "a refused add must not touch the vault");
    assert!(!PathBuf::from(format!("{}.keyring.json", v.display())).exists());

    // A conversion that fails mid-way (bad biometric verifier) must also leave it untouched.
    let r = run_env(&[("CIPHERV_PASSWORD", PW), ("CIPHERV_BIOMETRIC_VERIFIER", "exit /b 3")],
                    &["add-method", vs, "biometric"]);
    assert!(!r.ok(), "broken verifier must fail the conversion");
    assert_eq!(std::fs::read(&v).unwrap(), before, "failed conversion must not touch the vault");
    assert!(!PathBuf::from(format!("{}.keyring.json", v.display())).exists(),
            "failed conversion must not leave a key-file");

    // The vault still opens.
    let r = run_env(&[("CIPHERV_PASSWORD", PW)], &["unlock", vs, "--method=password"]);
    assert!(r.ok(), "vault must still work: {}", r.all());

    // And a *plain* vault (no key-file) refuses `add-method password` with the conversion hint.
    let d2 = workdir("convert2");
    let plain = init_vault(&d2);
    let before2 = std::fs::read(&plain).unwrap();
    let r = run_env(&[("CIPHERV_PASSWORD", PW)], &["add-method", plain.to_str().unwrap(), "password"]);
    assert!(!r.ok(), "plain vault must refuse add-method password");
    assert!(r.all().contains("single-password vault"), "{}", r.all());
    assert_eq!(std::fs::read(&plain).unwrap(), before2, "refusal must not touch the vault");
    let _ = std::fs::remove_dir_all(&d2);

    let _ = std::fs::remove_dir_all(&dir);
}
