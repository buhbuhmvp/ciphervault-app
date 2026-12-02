#!/usr/bin/env python3
"""
cvault — CipherVault CLI with multi-method unlock, lockout and destroy.

This front-end delegates the ORIGINAL SPEC verbs (init/add/get/list/delete/
passwd/verify/export/selftest) to ciphervault.py unchanged, and implements the
new ones itself:

    cvault init <vault>                create a multi-method vault
    cvault add-method <vault> <m>      add password|pin|totp|biometric
    cvault unlock <vault>              open via any configured method
    cvault destroy <vault>             SHRED + unlink (password + "DESTROY")
    cvault audit-verify <vault>        verify the hash-chained audit log
    cvault status <vault>              methods, lockout state, audit health

Master passwords are never taken from argv. Order of precedence, same as the
base port: CIPHERV_PASSWORD env, then a no-echo prompt.
"""

from __future__ import annotations

import getpass
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import audit            # noqa: E402
import keyrings as K    # noqa: E402
import keyvault as KV   # noqa: E402
import lockout as L     # noqa: E402

try:
    import ciphervault as base
except ImportError:      # pragma: no cover
    base = None

USAGE = """cvault — CipherVault, multi-method unlock front-end (format CIVKEYR1)

usage:
  cvault init        <vault> [--pin N] [--totp]      create (password twice)
  cvault unlock      <vault> [--method M] [--allow-sleep]
  cvault add-method  <vault> <password|pin|totp|biometric> [--verifier CMD]
  cvault remove-method <vault> <method>
  cvault list        <vault>
  cvault get         <vault> <name> [--method M]
  cvault add         <vault> <name> [--username U] [--method M]
  cvault status      <vault>
  cvault audit-verify <vault>
  cvault destroy     <vault>                         password + typed DESTROY
  cvault selftest | totp-vectors
  cvault --help

methods: password (Argon2id), pin (weak — warned), totp (RFC 6238),
         biometric (requires an EXTERNAL verifier command; not implemented here)

secrets are read from a no-echo prompt or CIPHERV_PASSWORD — never from argv.
"""


def err(msg: str, code: int = 1) -> int:
    print(f"cvault: {msg}", file=sys.stderr)
    return code


def ask_secret(prompt: str) -> str:
    """CIPHERV_PASSWORD (documented automation warning), then a no-echo prompt,
    then — for pipelines/tests only — one line of stdin."""
    env = os.environ.get("CIPHERV_PASSWORD")
    if env is not None:
        print("warning: reading the master password from $CIPHERV_PASSWORD "
              "(automation only; env vars can leak to child processes)",
              file=sys.stderr)
        return env
    if not sys.stdin.isatty():
        line = sys.stdin.readline()
        if line == "":
            raise KV.MultiVaultError(f"no terminal and no stdin for {prompt.strip()}; "
                                     "set CIPHERV_PASSWORD")
        return line.rstrip("\r\n")
    return getpass.getpass(prompt)


def ask_line(prompt: str) -> str:
    """For non-secret input (codes, confirmations) in tests and scripts."""
    if not sys.stdin.isatty():
        line = sys.stdin.readline()
        if line == "":
            raise KV.MultiVaultError("no input for confirmation")
        return line.rstrip("\r\n")
    return input(prompt)


def pop_flag(argv: list[str], name: str) -> str | None:
    """Remove `--name VALUE` or `--name=VALUE` from argv, returning the value."""
    for i, a in enumerate(argv):
        if a == name and i + 1 < len(argv):
            v = argv[i + 1]
            del argv[i:i + 2]
            return v
        if a.startswith(name + "="):
            v = a.split("=", 1)[1]
            del argv[i]
            return v
    return None


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help", "help"):
        print(USAGE, end="")
        return 0 if args else 2

    verb = args[0]
    rest = args[1:]
    method_opt = pop_flag(rest, "--method")
    verifier = pop_flag(rest, "--verifier")
    pin_opt = pop_flag(rest, "--pin")
    allow_sleep = "--allow-sleep" in rest
    rest = [a for a in rest if a != "--allow-sleep"]
    flags = {a for a in rest if a.startswith("--")}
    pos = [a for a in rest if not a.startswith("--")]

    try:
        if verb == "totp-vectors":
            return totp_vectors()

        if verb == "audit-verify":
            if not pos:
                return err("audit-verify needs <vault>")
            return audit_verify(pos[0])

        if verb == "status":
            if not pos:
                return err("status needs <vault>")
            v = KV.MultiVault(pos[0])
            st = v.status()
            print(f"vault      {v.path}")
            print(f"methods    {', '.join(st['methods'])}")
            lo = st["lockout"]
            print(f"lockout    failures={lo['failures']} locked={lo['locked']} "
                  f"wait={lo['seconds_remaining']}s next_delay={lo['next_delay_if_fails']}s")
            a = st["audit"]
            print(f"audit      {'OK' if a['ok'] else 'TAMPERED'} "
                  f"entries={a['entries']} head={str(a['head'])[:16]}…"
                  + (f"  ({a['problem']})" if not a["ok"] else ""))
            print(f"bytes      {st['bytes']}")
            return 0

        if verb == "init":
            if not pos:
                return err("init needs <vault>")
            path = pos[0]
            if os.path.exists(path) and "--force" not in flags:
                return err(f"vault already exists: {path} (pass --force)")
            pw = ask_secret("Master password: ")
            if os.environ.get("CIPHERV_PASSWORD") is None:
                again = ask_secret("Confirm master password: ")
                if again != pw:
                    return err("passwords do not match")
            v = KV.MultiVault.create(path, password=pw, pin=pin_opt,
                                     with_totp="--totp" in flags)
            print(f"created {v.path} (format CIVKEYR1) methods={','.join(KV.MultiVault(path).status()['methods'])}")
            if v.last_totp_secret:
                print(f"TOTP secret (base32, show once): {v.last_totp_secret}")
                print(f"  or scan: {K.totp_provisioning_uri(K.b32decode(v.last_totp_secret), 'vault')}")
            pin_warned()
            print("no recovery: lose every credential and the data is gone.",
                  file=sys.stderr)
            return 0

        if verb == "unlock":
            if not pos:
                return err("unlock needs <vault>")
            return do_unlock(pos[0], method_opt, allow_sleep)

        if verb == "list":
            if not pos:
                return err("list needs <vault>")
            sess = open_session(pos[0], method_opt, allow_sleep)
            rows = sess.entries
            if not rows:
                print("(no entries)")
                return 0
            for e in rows:
                print(f"{e.get('username') or '-':<32}  {e.get('name')}")
            return 0

        if verb == "get":
            if len(pos) < 2:
                return err("get needs <vault> <name>")
            sess = open_session(pos[0], method_opt, allow_sleep)
            sys.stdout.write(sess.get(pos[1])["password"] + "\n")
            return 0

        if verb == "add":
            if len(pos) < 2:
                return err("add needs <vault> <name>")
            user = pop_flag(rest, "--username") or ""
            sess = open_session(pos[0], method_opt, allow_sleep)
            epw = os.environ.get("CIPHERV_ENTRY_PASSWORD")
            if epw is None:
                if not sys.stdin.isatty():
                    return err("no terminal for the entry password; "
                               "set CIPHERV_ENTRY_PASSWORD")
                epw = getpass.getpass("Entry password: ")
            sess.add(pos[1], password=epw, username=user)
            print(f"added '{pos[1]}'")
            return 0

        if verb == "add-method":
            if len(pos) < 2:
                return err("add-method needs <vault> <password|pin|totp|biometric>")
            return add_method(pos[0], pos[1], verifier)

        if verb == "remove-method":
            if len(pos) < 2:
                return err("remove-method needs <vault> <method>")
            pw = ask_secret("Master password: ")
            KV.MultiVault(pos[0], allow_sleep=allow_sleep).remove_method(
                pos[1], password=pw)
            print(f"removed {pos[1]} method")
            return 0

        if verb == "destroy":
            if not pos:
                return err("destroy needs exactly one <vault> path")
            if len(pos) > 1:
                return err("destroy takes ONE path (no lists, no globs)")
            return do_destroy(pos[0], allow_sleep)

        if verb == "selftest":
            rc = 0
            if base is not None:
                rc = base.selftest()
            print("\n--- TOTP RFC 6238 vectors ---")
            rc = totp_vectors() or rc
            return rc

        # everything else: hand to the base port unchanged
        if base is not None and verb in ("delete", "passwd", "verify", "export"):
            return base.main(args)

        return err(f"unknown command '{verb}'\n\n" + USAGE, 2)

    except K.LockedOutError as exc:
        return err(str(exc), 7)
    except L.LockedOut as exc:
        return err(f"locked out: {exc.seconds_remaining:.1f}s remaining", 7)
    except K.DestroyRefused as exc:
        return err(str(exc), 8)
    except K.UnlockFailed as exc:
        return err(str(exc), 4)
    except K.KeyringError as exc:
        return err(str(exc))
    except KeyboardInterrupt:
        print("\naborted", file=sys.stderr)
        return 130


def pin_warned() -> None:
    pass  # the warning is printed by keyrings.add_pin itself


def open_session(path: str, method: str | None, allow_sleep: bool) -> KV.Session:
    v = KV.MultiVault(path, allow_sleep=allow_sleep)
    if method is None:
        st = v.status()
        method = st["methods"][0] if st["methods"] else "password"
        if "password" in st["methods"]:
            method = "password"
    cred = ask_secret(f"{method}: ")
    return v.unlock(method, cred)


def do_unlock(path: str, method: str | None, allow_sleep: bool) -> int:
    v = KV.MultiVault(path, allow_sleep=allow_sleep)
    methods = v.status()["methods"]
    if method is None:
        method = "password" if "password" in methods else methods[0]
    if method == "totp":
        code = ask_line("TOTP code: ")
        sess = v.unlock("totp", code)
    elif method == "biometric":
        sess = v.unlock("biometric", "")
    else:
        sess = v.unlock(method, ask_secret(f"{method}: "))
    print(f"unlocked {v.path} via {method}  entries={len(sess.entries)}")
    return 0


def add_method(path: str, method: str, verifier: str | None) -> int:
    v = KV.MultiVault(path)
    pw = ask_secret("Master password: ")
    if method == "pin":
        pin = ask_line("New PIN (4-12 digits): ")
        out = v.add_method("pin", password=pw, credential=pin)
        print("PIN added. " + K.PIN_WARNING)
    elif method == "totp":
        out = v.add_method("totp", password=pw)
        print(f"TOTP secret (base32, show once): {out['secret_b32']}")
        print(f"  provisioning URI: {out['otpauth']}")
    elif method == "biometric":
        if not verifier:
            return err("biometric needs --verifier <cmd>: this tool does not "
                       "implement biometrics itself and will not fake it.", 3)
        out = v.add_method("biometric", password=pw,
                           verifier=verifier.split() if " " in verifier else verifier)
        print(f"biometric slot added, bound to: {verifier}")
        print(f"store this token IN the verifier (hex): {out['verifier_token_hex']}")
        print(K.BIOMETRIC_NOTE)
    elif method == "password":
        return err("the master password method always exists; use "
                   "'cvault passwd' from ciphervault.py to rotate it")
    else:
        return err(f"unknown method {method!r}")
    print(f"methods now: {', '.join(KV.MultiVault(path).status()['methods'])}")
    return 0


def do_destroy(path: str, allow_sleep: bool) -> int:
    v = KV.MultiVault(path, allow_sleep=allow_sleep)
    # Pre-flight BEFORE asking for anything secret, so a directory or a glob
    # never consumes a password attempt.
    try:
        v._validate_destroy_target(None, allow_non_cvault=False)
    except K.DestroyRefused as exc:
        return err(str(exc), 8)
    print(f"About to PERMANENTLY destroy {path}")
    print("The file is overwritten with random bytes, then unlinked. "
          "There is no recovery.")
    pw = ask_secret("Master password: ")
    confirm = ask_line("Type DESTROY to confirm: ")
    res = v.destroy(password=pw, confirmation=confirm)
    print(f"destroyed {res['path_name']} ({res['overwritten_bytes']} bytes "
          f"overwritten); recorded in {audit.AuditLog(path + '.audit').path.name}")
    return 0


def audit_verify(path: str) -> int:
    log = audit.AuditLog(path + ".audit")
    res = log.verify()
    if res.ok:
        print(f"OK  audit chain verified  entries={res.entries}")
        print(f"    head={res.head}")
        return 0
    print(f"TAMPERED  {path}.audit")
    print(f"    {res.problem}")
    print("    The log was modified, reordered or truncated — treat every "
          "entry as untrusted.")
    return 9


def totp_vectors() -> int:
    """RFC 6238 Appendix B (SHA1 seed 12345678901234567890), 6-digit forms."""
    secret = b"12345678901234567890"
    table = [(59, "287082"), (1111111109, "081804"), (1111111111, "050471"),
             (1234567890, "005924"), (2000000000, "279037"),
             (20000000000, "353130")]
    ok = 0
    for t, want in table:
        got = K.totp(secret, t)
        hit = got == want
        ok += hit
        print(f"[{'PASS' if hit else 'FAIL'}] RFC6238 T={t:<12} {got} == {want}")
    print(f"{ok}/{len(table)} TOTP vectors passed")
    return 0 if ok == len(table) else 1


if __name__ == "__main__":
    sys.exit(main())
