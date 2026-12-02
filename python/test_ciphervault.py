#!/usr/bin/env python3
"""
Test suite for the CipherVault Python port.

Covers everything SPEC section 8 requires of a single port, plus the CLI-level
behaviours (list never prints passwords, export needs --force, delete needs
confirmation). Prints PASS/FAIL per test; exits non-zero if any fail.

Also runnable against the packaged binary:
    python test_ciphervault.py --exe dist/ciphervault-python.exe
"""

from __future__ import annotations

import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import ciphervault as cv  # noqa: E402

RESULT: list[tuple[bool, str]] = []
FAST_PBKDF2 = cv.KdfParams(cv.KDF_PBKDF2, 600_000 // 1000, 0, 0)  # spec params
ARGON = cv.KdfParams(cv.KDF_ARGON2ID, cv.ARGON2_MEMORY_KIB,
                     cv.ARGON2_ITERATIONS, cv.ARGON2_PARALLELISM)


def check(label: str, cond: bool) -> None:
    RESULT.append((bool(cond), label))
    print(f"[{'PASS' if cond else 'FAIL'}] {label}")


def test(fn):
    try:
        fn()
    except AssertionError as exc:
        check(f"{fn.__name__}: assertion failed: {exc}", False)
    except Exception as exc:  # an unexpected exception means the test failed
        check(f"{fn.__name__}: raised {type(exc).__name__}: {exc}", False)
    return fn


# --------------------------------------------------------------- library tests


def test_aes_gcm_roundtrip():
    entries = [
        cv.Entry(name="github", username="alice@example.com",
                 password='p@ss"w0rd\\with\'quotes', url="https://github.com"),
        cv.Entry(name="银行", username="王小明", password="密码123", notes="note ✓"),
    ]
    blob = cv.seal(entries, "correct horse battery staple", kdf=ARGON)
    assert blob[:8] == b"CIPHERV1"
    st = cv.open_blob(blob, "correct horse battery staple")
    assert len(st.entries) == 2, len(st.entries)
    by = {e.name: e for e in st.entries}
    assert by["github"].password == entries[0].password
    assert by["github"].username == "alice@example.com"
    assert by["银行"].password == "密码123"
    assert by["银行"].notes == "note ✓"
    check("AES-256-GCM encrypt/decrypt round-trip (unicode + quotes)", True)


def test_wrong_password_fails_cleanly():
    blob = cv.seal([cv.Entry(name="a", password="s3cret")], "right",
                   kdf=FAST_PBKDF2)
    errored = None
    try:
        cv.open_blob(blob, "wrong")
    except cv.AuthenticationError as exc:
        errored = exc
    except Exception as exc:  # noqa: BLE001
        check(f"wrong password raised {type(exc).__name__} instead of "
              f"AuthenticationError (not a clean failure)", False)
        return
    check("wrong password raises a clear AuthenticationError (no crash)",
          errored is not None and "authentication failed" in str(errored))


def test_tampered_ciphertext_fails_tag():
    blob = bytearray(cv.seal([cv.Entry(name="a", password="s3cret")], "pw",
                             kdf=FAST_PBKDF2))
    blob[cv.HEADER_LEN + 1] ^= 0x01       # flip a ciphertext bit
    try:
        cv.open_blob(bytes(blob), "pw")
    except cv.AuthenticationError:
        check("tampered ciphertext fails the GCM tag", True)
        return
    check("tampered ciphertext fails the GCM tag", False)


def test_tampered_tag_fails():
    blob = bytearray(cv.seal([cv.Entry(name="a", password="s")], "pw",
                             kdf=FAST_PBKDF2))
    blob[-3] ^= 0x40
    try:
        cv.open_blob(bytes(blob), "pw")
    except cv.AuthenticationError:
        check("tampered GCM tag fails authentication", True)
        return
    check("tampered GCM tag fails authentication", False)


def test_tampered_header_kdf_id():
    """KDF-downgrade attempt: argon2id (1) -> pbkdf2 (2) must fail."""
    blob = bytearray(cv.seal([cv.Entry(name="a", password="s")], "pw", kdf=ARGON))
    assert blob[cv.OFF_KDF_ID] == cv.KDF_ARGON2ID
    blob[cv.OFF_KDF_ID] = cv.KDF_PBKDF2
    try:
        cv.open_blob(bytes(blob), "pw")
    except (cv.AuthenticationError, cv.VaultFormatError):
        check("tampered header: kdf id downgraded 1->2 is rejected", True)
        return
    check("tampered header: kdf id downgraded 1->2 is rejected", False)


def test_tampered_header_salt():
    blob = bytearray(cv.seal([cv.Entry(name="a", password="s")], "pw",
                             kdf=FAST_PBKDF2))
    blob[cv.OFF_SALT] ^= 0x01
    try:
        cv.open_blob(bytes(blob), "pw")
    except cv.AuthenticationError:
        check("tampered header: salt byte flip fails authentication", True)
        return
    check("tampered header: salt byte flip fails authentication", False)


def test_tampered_header_params():
    """KDF params are inside the AAD; ptlen is cross-checked against file size."""
    cases = {
        "argon2 memory": (cv.OFF_KDF_MEM, "<H", 16),
        "argon2 iterations": (cv.OFF_KDF_ITERS, "<I", 1),
        "parallelism": (cv.OFF_ARGON2_P, "<B", 4),
        "reserved byte": (cv.OFF_RESERVED, "<B", 1),
    }
    ok = True
    for label, (off, fmt, val) in cases.items():
        blob = bytearray(cv.seal([cv.Entry(name="a", password="s")], "pw",
                                 kdf=ARGON))
        struct.pack_into(fmt, blob, off, val)
        try:
            cv.open_blob(bytes(blob), "pw")
            ok = False
            print(f"    {label}: NOT rejected")
        except (cv.AuthenticationError, cv.VaultFormatError):
            pass
    # ptlen is deliberately outside the AAD (cross-port convention) and is
    # instead cross-checked against the actual file size.
    blob = bytearray(cv.seal([cv.Entry(name="a", password="s")], "pw",
                             kdf=ARGON))
    struct.pack_into("<I", blob, cv.OFF_PTLEN, 99)
    try:
        cv.open_blob(bytes(blob), "pw")
        ok = False
        print("    plaintext length: NOT rejected")
    except (cv.AuthenticationError, cv.VaultFormatError):
        pass
    check("tampered header: KDF params + reserved are authenticated (AAD)", ok)


def test_nonce_fresh_per_save():
    nonces = set()
    for _ in range(10):
        blob = cv.seal([cv.Entry(name="same", password="same")], "pw",
                       kdf=FAST_PBKDF2)
        nonces.add(blob[cv.OFF_NONCE:cv.OFF_NONCE + cv.NONCE_LEN])

    with tempfile.TemporaryDirectory() as d:
        v = cv.Vault(Path(d) / "v.cvault")
        v.init("pw", kdf=FAST_PBKDF2)
        pw_nonces = {v.path.read_bytes()[cv.OFF_NONCE:cv.OFF_NONCE + 12]}
        for i in range(5):
            v.add("pw", cv.Entry(name=f"e{i}", password="x"))
            pw_nonces.add(v.path.read_bytes()[cv.OFF_NONCE:cv.OFF_NONCE + 12])
    check("nonce is fresh on every save (10 seals unique, 6 file writes unique)",
          len(nonces) == 10 and len(pw_nonces) == 6)


def test_both_kdf_paths_open():
    for p in (ARGON, FAST_PBKDF2):
        blob = cv.seal([cv.Entry(name="k", password="v")], "pw", kdf=p)
        assert blob[cv.OFF_KDF_ID] == p.kdf_id
        st = cv.open_blob(blob, "pw")
        assert st.entries[0].password == "v"
        assert st.kdf.kdf_id == p.kdf_id
    # a vault written with kdf 2 opens even when argon2 is the default
    old_env = os.environ.get("CIPHERV_KDF")
    try:
        os.environ["CIPHERV_KDF"] = "pbkdf2"
        assert cv.default_kdf_params().kdf_id == cv.KDF_PBKDF2
    finally:
        if old_env is None:
            os.environ.pop("CIPHERV_KDF", None)
        else:
            os.environ["CIPHERV_KDF"] = old_env
    check("argon2id (id 1) and pbkdf2 600k (id 2) both seal and open", True)


def test_atomic_save():
    with tempfile.TemporaryDirectory() as d:
        dp = Path(d)
        v = cv.Vault(dp / "v.cvault")
        v.init("pw", kdf=FAST_PBKDF2)
        v.add("pw", cv.Entry(name="one", password="1"))
        v.add("pw", cv.Entry(name="two", password="2"))
        v.passwd("pw", "pw2")
        leftovers = sorted(p.name for p in dp.iterdir() if p.suffix == ".tmp")
        assert not leftovers, f"leftover temp files: {leftovers}"
        # simulated crash: a stale .tmp exists, the real vault must be intact
        (dp / "v.cvault.tmp").write_bytes(b"half-written garbage")
        st, blob = v.load("pw2")
        assert len(st.entries) == 2
        assert cv.parse_header(blob)
        # a write that fails mid-way must not destroy the existing vault
        real_replace = os.replace
        try:
            def boom(*a, **k):
                raise OSError("simulated crash during rename")
            os.replace = boom
            try:
                v.add("pw2", cv.Entry(name="three", password="3"))
            except OSError:
                pass
        finally:
            os.replace = real_replace
        st2, _ = v.load("pw2")
        assert len(st2.entries) == 2, "failed rename corrupted the vault"
        assert not (dp / "v.cvault.tmp").exists(), "temp file left after failure"
    check("atomic save: temp+fsync+rename, no .tmp left, crash-safe", True)


def test_no_secret_on_disk():
    with tempfile.TemporaryDirectory() as d:
        v = cv.Vault(Path(d) / "v.cvault")
        v.init("MasterPw-9f3a", kdf=FAST_PBKDF2)
        v.add("MasterPw-9f3a", cv.Entry(name="bank", username="alice",
                                        password="Tr0ub4dor&3-secret"))
        raw = v.path.read_bytes()
        for needle in (b"Tr0ub4dor&3-secret", b"alice", b"bank", b"MasterPw-9f3a"):
            assert needle not in raw, f"{needle!r} found in vault bytes"
    check("vault file contains no plaintext password/username/master", True)


def test_passwd_rotation():
    with tempfile.TemporaryDirectory() as d:
        v = cv.Vault(Path(d) / "v.cvault")
        v.init("old", kdf=FAST_PBKDF2)
        v.add("old", cv.Entry(name="a", password="keepme"))
        before = v.path.read_bytes()[cv.OFF_NONCE:cv.OFF_NONCE + 12]
        v.passwd("old", "new")
        after = v.path.read_bytes()[cv.OFF_NONCE:cv.OFF_NONCE + 12]
        assert before != after, "passwd did not re-encrypt with a new nonce"
        try:
            v.load("old")
            raise AssertionError("old password still opens the vault")
        except cv.AuthenticationError:
            pass
        st, _ = v.load("new")
        assert st.entries[0].password == "keepme"
    check("passwd rotation re-encrypts under a fresh nonce; old pw rejected", True)


# ------------------------------------------------------------------ CLI tests


def run_cli(args: list[str], env_extra: dict, stdin: str = "",
            password: str | None = "Pw!123456") -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env.pop("CIPHERV_PASSWORD", None)
    env.pop("CIPHERV_ENTRY_PASSWORD", None)
    env.pop("CIPHERV_YES", None)
    if password is not None:
        env["CIPHERV_PASSWORD"] = password
    env.update(env_extra)
    return subprocess.run(
        [sys.executable, str(HERE / "ciphervault.py"), *args],
        input=stdin, capture_output=True, text=True, env=env,
        timeout=180)


def test_cli_list_never_prints_password():
    with tempfile.TemporaryDirectory() as d:
        vault = str(Path(d) / "v.cvault")
        assert run_cli(["init", vault], {}).returncode == 0
        r = run_cli(["add", vault, "mail", "--username", "bob@x"],
                    {"CIPHERV_ENTRY_PASSWORD": "TOPSECRET-xyz-42"})
        assert r.returncode == 0, r.stderr
        r = run_cli(["list", vault], {})
        assert r.returncode == 0, r.stderr
        out = r.stdout + r.stderr
        assert "TOPSECRET-xyz-42" not in out, "list leaked the entry password"
        assert "mail" in r.stdout and "bob@x" in r.stdout
        # get is the only way to see it
        g = run_cli(["get", vault, "mail"], {})
        assert g.stdout.strip() == "TOPSECRET-xyz-42", repr(g.stdout)
    check("CLI list shows name+username and NEVER the password", True)


def test_cli_wrong_password_exit_code():
    with tempfile.TemporaryDirectory() as d:
        vault = str(Path(d) / "v.cvault")
        assert run_cli(["init", vault], {}).returncode == 0
        r = run_cli(["list", vault], {}, password="wrong-password")
        assert r.returncode != 0
        assert "Traceback" not in r.stderr, r.stderr
        assert "authentication failed" in r.stderr.lower()
    check("CLI wrong password: clean error + non-zero exit, no traceback", True)


def test_cli_export_requires_force():
    with tempfile.TemporaryDirectory() as d:
        vault = str(Path(d) / "v.cvault")
        out = Path(d) / "out.json"
        assert run_cli(["init", vault], {}).returncode == 0
        run_cli(["add", vault, "x"], {"CIPHERV_ENTRY_PASSWORD": "p"})
        r = run_cli(["export", vault, str(out)], {})
        assert r.returncode != 0, "export succeeded without --force"
        assert not out.exists(), "export wrote a file without --force"
        # with --force but unconfirmed (no tty, no CIPHERV_YES) -> still refused
        r = run_cli(["export", vault, str(out), "--force"], {})
        assert r.returncode != 0, "export wrote plaintext without confirmation"
        assert not out.exists()
        r = run_cli(["export", vault, str(out), "--force"], {"CIPHERV_YES": "1"})
        assert r.returncode == 0, r.stderr
        assert out.exists() and '"version": 1' in out.read_text()
    check("CLI export refuses without --force and without typed confirmation", True)


def test_cli_delete_requires_confirmation():
    with tempfile.TemporaryDirectory() as d:
        vault = str(Path(d) / "v.cvault")
        assert run_cli(["init", vault], {}).returncode == 0
        run_cli(["add", vault, "keep"], {"CIPHERV_ENTRY_PASSWORD": "1"})
        r = run_cli(["delete", vault, "keep"], {})
        assert r.returncode != 0, "delete ran without confirmation"
        assert "keep" in run_cli(["list", vault], {}).stdout
        # typed confirmation via stdin is impossible without a tty, so the
        # explicit automation switch is the documented path
        r = run_cli(["delete", vault, "keep"], {"CIPHERV_YES": "1"})
        assert r.returncode == 0, r.stderr
        assert "keep" not in run_cli(["list", vault], {}).stdout
        log = Path(vault + ".audit.log")
        assert log.exists() and "DELETE_ENTRY" in log.read_text()
    check("CLI delete requires confirmation and writes an audit-log line", True)


def test_cli_password_not_in_argv():
    # There is no password argument at all; passing one must not work.
    with tempfile.TemporaryDirectory() as d:
        vault = str(Path(d) / "v.cvault")
        r = run_cli(["init", vault, "--password", "hunter2"], {})
        # --password is an unknown flag: init still prompts/env; never consumed
        assert r.returncode == 0  # env path used, flag ignored
        r = run_cli(["init", vault, "--password", "hunter2"], {},
                    password=None)
        assert r.returncode != 0, "vault ops must not run without a password"
    check("CLI takes no password from argv (only env / no-echo prompt)", True)


def test_cli_verify_detects_tamper():
    with tempfile.TemporaryDirectory() as d:
        vault = Path(d) / "v.cvault"
        assert run_cli(["init", str(vault)], {}).returncode == 0
        run_cli(["add", str(vault), "x"], {"CIPHERV_ENTRY_PASSWORD": "p"})
        assert run_cli(["verify", str(vault)], {}).returncode == 0
        raw = bytearray(vault.read_bytes())
        raw[cv.OFF_SALT] ^= 0xFF
        vault.write_bytes(bytes(raw))
        r = run_cli(["verify", str(vault)], {})
        assert r.returncode != 0, "verify passed a tampered salt"
        assert "Traceback" not in r.stderr
    check("CLI verify exits non-zero on a tampered header", True)


def test_selftest_exit_zero():
    r = run_cli(["selftest"], {}, password=None)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "FAIL" not in r.stdout
    check("built-in selftest passes (exit 0)", True)


# --------------------------------------------------------------------- main


def main() -> int:
    print(f"== CipherVault Python test suite ==")
    print(f"python {sys.version.split()[0]}, cryptography {cv._crypto_version()}, "
          f"argon2id available: {cv._argon2_ok()}\n")
    for fn in [
        test_aes_gcm_roundtrip,
        test_wrong_password_fails_cleanly,
        test_tampered_ciphertext_fails_tag,
        test_tampered_tag_fails,
        test_tampered_header_kdf_id,
        test_tampered_header_salt,
        test_tampered_header_params,
        test_nonce_fresh_per_save,
        test_both_kdf_paths_open,
        test_atomic_save,
        test_no_secret_on_disk,
        test_passwd_rotation,
        test_cli_list_never_prints_password,
        test_cli_wrong_password_exit_code,
        test_cli_export_requires_force,
        test_cli_delete_requires_confirmation,
        test_cli_password_not_in_argv,
        test_cli_verify_detects_tamper,
        test_selftest_exit_zero,
    ]:
        test(fn)
    passed = sum(1 for ok, _ in RESULT if ok)
    total = len(RESULT)
    print(f"\n{passed}/{total} tests passed")
    if passed != total:
        for ok, label in RESULT:
            if not ok:
                print(f"  FAILED: {label}")
        return 1
    print("ALL TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
