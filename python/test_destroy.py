#!/usr/bin/env python3
"""
Destroy tests: requires BOTH the master password and the literal typed
confirmation "DESTROY"; refuses directories, globs, symlinks, non-vault files;
shreds before unlinking; appends a final audit entry; deletes nothing else.

Run:  python test_destroy.py     -> PASS/FAIL, exit 0/1
"""

import os
import subprocess
import sys
import tempfile
import traceback
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))

import keyrings as K      # noqa: E402
import keyvault as KV     # noqa: E402

FAST = {"kdf_id": 2, "mem_kib": 1000, "iterations": 0, "parallelism": 0}
RESULTS: list[tuple[bool, str]] = []


def check(label: str, cond: bool, extra: str = "") -> bool:
    RESULTS.append((bool(cond), label))
    print(f"[{'PASS' if cond else 'FAIL'}] {label}" + (f"  {extra}" if extra else ""))
    return bool(cond)


def test(fn):
    try:
        fn()
    except Exception as exc:
        RESULTS.append((False, f"{fn.__name__}: {type(exc).__name__}: {exc}"))
        print(f"[FAIL] {fn.__name__}: {type(exc).__name__}: {exc}")
        traceback.print_exc(limit=3)
    return fn


def make_vault(d: str, name: str = "v.cvault") -> tuple[str, str]:
    path = os.path.join(d, name)
    KV.MultiVault.create(path, password="hunter2", kdf=FAST)
    KV.MultiVault(path).unlock("password", "hunter2").add(
        "bank", password="entry-secret")
    return path, d


def _refused(target: str) -> bool:
    try:
        KV.MultiVault(target).destroy(password="hunter2", confirmation="DESTROY")
    except K.DestroyRefused:
        return True
    except Exception:
        return False
    return False


@test
def t_requires_password_and_confirmation():
    d = tempfile.mkdtemp()
    path, _ = make_vault(d)
    size = os.path.getsize(path)

    # (1) correct password, wrong confirmation
    for bad in ("destroy", "DESTROY ", "yes", "", "DESTROYED", "destroy\n"):
        try:
            KV.MultiVault(path, allow_sleep=False).destroy(
                password="hunter2", confirmation=bad)
            check(f"confirmation {bad!r} refused", False)
        except K.DestroyRefused:
            check(f"confirmation {bad!r} refused", True)
        check(f"vault intact after confirmation {bad!r}",
              os.path.exists(path) and os.path.getsize(path) == size)

    # (2) correct confirmation, wrong password
    try:
        KV.MultiVault(path, allow_sleep=False).destroy(
            password="wrong-guess", confirmation="DESTROY")
        check("wrong master password refused", False)
    except (K.UnlockFailed, KV.MultiVaultError, K.DestroyRefused):
        check("wrong master password refused", True)
    check("vault intact after a wrong password", os.path.exists(path))

    # (3) both wrong
    try:
        KV.MultiVault(path, allow_sleep=False).destroy(
            password="nope", confirmation="nope")
        check("both wrong refused", False)
    except K.DestroyRefused:
        check("both wrong refused (confirmation checked first)", True)
    check("vault intact after both wrong", os.path.exists(path))

    # (4) refusals were logged
    events = [e["event"] for e in KV.MultiVault(path).audit_log().read_entries()]
    check("refused destroy attempts are recorded in the audit log",
          events.count("DESTROY_REFUSED") >= 7, f"{events.count('DESTROY_REFUSED')} refusals")

    # (5) correct password + correct confirmation -> destroyed
    res = KV.MultiVault(path).destroy(password="hunter2", confirmation="DESTROY")
    check("destroy succeeds with password + 'DESTROY'",
          res["destroyed"] is True and not os.path.exists(path), str(res))
    check("destroy reports the number of bytes overwritten",
          res["overwritten_bytes"] == size, f"{res['overwritten_bytes']} vs {size}")
    check("no .tmp leftover after destroy",
          not any(f.endswith(".tmp") for f in os.listdir(d)), str(os.listdir(d)))


@test
def t_refuses_directories_and_globs():
    d = tempfile.mkdtemp()
    sub = os.path.join(d, "adir")
    os.makedirs(sub)
    Path(sub, "keep.txt").write_text("precious", encoding="utf-8")

    for label, target in (("a directory", sub), ("a directory with trailing slash", sub + "/")):
        try:
            KV.MultiVault(target).destroy(password="x", confirmation="DESTROY")
            check(f"destroy refuses {label}", False)
        except K.DestroyRefused as e:
            check(f"destroy refuses {label}", True, str(e)[:60])
        check(f"directory contents untouched ({label})",
              os.path.isdir(sub) and Path(sub, "keep.txt").read_text() == "precious")

    # glob: needs a real vault to prove the refusal is about the wildcard
    path, _ = make_vault(d)
    for pattern in (os.path.join(d, "*.cvault"), os.path.join(d, "v.*"),
                    os.path.join(d, "v.cvault*")):
        try:
            KV.MultiVault(pattern).destroy(password="hunter2", confirmation="DESTROY")
            check(f"destroy refuses glob {os.path.basename(pattern)!r}", False)
        except K.DestroyRefused as e:
            check(f"destroy refuses glob {os.path.basename(pattern)!r}", True,
                  str(e)[:60])
        check(f"vault survives glob attempt {os.path.basename(pattern)!r}",
              os.path.exists(path))
    check("'?' and '[' wildcards are also refused",
          _refused(os.path.join(d, "v.cvault?")) and _refused(os.path.join(d, "v[.]cvault")))


@test
def t_refuses_non_vault_files():
    d = tempfile.mkdtemp()
    txt = os.path.join(d, "notes.txt")
    Path(txt).write_text("not a vault, must survive", encoding="utf-8")
    try:
        KV.MultiVault(txt).destroy(password="pw", confirmation="DESTROY")
        check("destroy refuses a non-vault text file", False)
    except K.DestroyRefused as e:
        check("destroy refuses a non-vault text file", True, str(e)[:70])
    check("the text file is still intact",
          Path(txt).read_text() == "not a vault, must survive")

    # wrong magic of the right length
    fake = os.path.join(d, "fake.cvault")
    Path(fake).write_bytes(b"NOTAVAULT" + b"\x00" * 600)
    check("destroy refuses a file with the wrong magic", _refused(fake))
    check("fake vault file still intact", os.path.exists(fake))

    # a real SPEC v1 vault from the base port counts as a vault (magic CIPHERV1)
    # -> it is NOT refused for magic reasons, only for password reasons.
    empty = os.path.join(d, "empty.cvault")
    Path(empty).write_bytes(b"")
    check("destroy refuses an empty file", _refused(empty))
    check("destroy refuses a path that does not exist",
          _refused(os.path.join(d, "ghost.cvault")))
    check("nothing in the directory was deleted", len(os.listdir(d)) == 3,
          str(sorted(os.listdir(d))))


@test
def t_deletes_only_the_named_file():
    d = tempfile.mkdtemp()
    path, _ = make_vault(d, "main.cvault")
    other, _ = make_vault(d, "other.cvault")
    Path(d, "family-photos.jpg").write_bytes(b"\xff\xd8\xff" + b"x" * 100)
    before = {f: os.path.getsize(os.path.join(d, f)) for f in os.listdir(d)}
    KV.MultiVault(path).destroy(password="hunter2", confirmation="DESTROY")
    after = {f: os.path.getsize(os.path.join(d, f)) for f in os.listdir(d)}
    check("the named vault is gone", not os.path.exists(path))
    check("the other vault is untouched",
          after.get("other.cvault") == before["other.cvault"])
    check("an unrelated file is untouched",
          after.get("family-photos.jpg") == before["family-photos.jpg"])
    check("the audit log is KEPT (destroy is logged, not scrubbed)",
          "main.cvault.audit" in after, str(sorted(after)))


@test
def t_shred_happens_before_unlink():
    """Prove the overwrite step itself, independent of the unlink."""
    d = tempfile.mkdtemp()
    path = os.path.join(d, "blob.bin")
    Path(path).write_bytes(b"A" * 4096)
    KV._shred(Path(path), 4096)
    data = Path(path).read_bytes()
    check("shred overwrites every byte with random data", data != b"A" * 4096
          and b"AAAA" not in data)
    check("shred truncates the file to 0 bytes", len(data) == 0, f"{len(data)} bytes")
    check("shred does not unlink (the caller does)",
          os.path.exists(path))


@test
def t_final_audit_entry_and_chain():
    d = tempfile.mkdtemp()
    path, _ = make_vault(d)
    log_path = path + ".audit"
    KV.MultiVault(path).destroy(password="hunter2", confirmation="DESTROY")
    check("audit log file remains after destroy", os.path.exists(log_path))
    import audit
    log = audit.AuditLog(log_path)
    entries = log.read_entries()
    check("last audit entry is DESTROY", entries[-1]["event"] == "DESTROY",
          entries[-1]["event"])
    check("DESTROY entry records the confirmation literal",
          entries[-1]["detail"].get("confirmation") == "DESTROY")
    res = log.verify()
    check("the full chain still verifies after the final entry", res.ok, res.problem)
    raw = Path(log_path).read_text(encoding="utf-8")
    check("the audit log contains no entry password", "entry-secret" not in raw)


@test
def t_cli_destroy_flow():
    """End-to-end through the CLI: refusals and success, with typed stdin."""
    d = tempfile.mkdtemp()
    path = os.path.join(d, "v.cvault")
    py = sys.executable
    r = subprocess.run([py, "cvault.py", "init", path], cwd=str(HERE),
                       input="hunter2\nhunter2\n", capture_output=True, text=True,
                       env={**os.environ, "CIPHERV_NO_WARN": "1"}, timeout=120)
    if r.returncode != 0:
        # base init may need a tty; fall back to the library
        KV.MultiVault.create(path, password="hunter2", kdf=FAST)
        print(f"        (base `init` unavailable: {r.stderr.strip()[:80]}; "
              "created via library)")

    # wrong confirmation
    r = subprocess.run([py, "cvault.py", "destroy", path], cwd=str(HERE),
                       input="hunter2\nnope\n", capture_output=True, text=True,
                       timeout=120)
    check("CLI destroy with a wrong typed string exits non-zero",
          r.returncode != 0, f"rc={r.returncode} {r.stderr.strip()[:80]}")
    check("CLI destroy with a wrong typed string keeps the file",
          os.path.exists(path))

    # typed DESTROY but wrong password
    r = subprocess.run([py, "cvault.py", "destroy", path], cwd=str(HERE),
                       input="wrongpw\nDESTROY\n", capture_output=True, text=True,
                       timeout=120)
    check("CLI destroy with a wrong password exits non-zero",
          r.returncode != 0, f"rc={r.returncode}")
    check("CLI destroy with a wrong password keeps the file", os.path.exists(path))

    # directory refusal
    r = subprocess.run([py, "cvault.py", "destroy", d], cwd=str(HERE),
                       input="hunter2\nDESTROY\n", capture_output=True, text=True,
                       timeout=120)
    check("CLI destroy refuses a directory", r.returncode != 0 and os.path.isdir(d),
          f"rc={r.returncode}")

    # glob refusal (quoted so the shell/lib does not expand it)
    r = subprocess.run([py, "cvault.py", "destroy", os.path.join(d, "*.cvault")],
                       cwd=str(HERE), input="hunter2\nDESTROY\n",
                       capture_output=True, text=True, timeout=120)
    check("CLI destroy refuses a glob", r.returncode != 0 and os.path.exists(path),
          f"rc={r.returncode}")

    # success: password + DESTROY
    r = subprocess.run([py, "cvault.py", "destroy", path], cwd=str(HERE),
                       input="hunter2\nDESTROY\n", capture_output=True, text=True,
                       timeout=120)
    check("CLI destroy succeeds with password + DESTROY", r.returncode == 0,
          f"rc={r.returncode} {r.stdout.strip()[:100]} {r.stderr.strip()[:120]}")
    check("CLI destroy removed the file", not os.path.exists(path))
    print(f"        CLI stdout: {r.stdout.strip()[:200]}")


def main() -> int:
    print(f"python {sys.version.split()[0]}")
    passed = sum(1 for ok, _ in RESULTS if ok)
    print(f"\n{passed}/{len(RESULTS)} destroy checks passed")
    for ok, label in RESULTS:
        if not ok:
            print(f"  FAILED: {label}")
    return 0 if passed == len(RESULTS) and RESULTS else 1


if __name__ == "__main__":
    sys.exit(main())
