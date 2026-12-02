#!/usr/bin/env python3
"""
CipherVault keyring tests: TOTP RFC 6238/4226 vectors, per-method unlock,
slot integrity, design guards.

Run:  python test_keyrings.py        -> prints PASS/FAIL, exit 0/1
"""

import os
import sys
import tempfile
import time
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import keyrings as K          # noqa: E402
import keyvault as KV         # noqa: E402

RESULTS: list[tuple[bool, str]] = []
FAST = {"kdf_id": 2, "mem_kib": 1000, "iterations": 0, "parallelism": 0}  # pbkdf2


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
        traceback.print_exc(limit=2)
    return fn


# ---------------------------------------------------------------- RFC vectors
# RFC 6238 Appendix B: SHA1 seed "12345678901234567890" (ASCII, 20 bytes)
RFC_SECRET_ASCII = b"12345678901234567890"
# NOTE: the brief's string "GEZDGNBVGYDLTBMGY3TQOJQ" is NOT the base32encoding
# of the RFC seed (it decodes to b'123456¹Æç&').
# The correct encoding is asserted in the test below.
RFC_SECRET_B32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
BRIEF_SECRET_B32 = "GEZDGNBVGYDLTBMGY3TQOJQ"
# T0=0, X=30, SHA1, 8 digits (RFC table) — truncated to 6 digits for our default
RFC_VECTORS = [
    (59,          "94287082", "287082"),
    (1111111109,  "07081804", "081804"),
    (1111111111,  "14050471", "050471"),
    (1234567890,  "89005924", "005924"),
    (2000000000,  "69279037", "279037"),
    (20000000000, "65353130", "353130"),
]


@test
def t_totp_rfc6238_vectors():
    print(f"\n--- RFC 6238 TOTP vectors (SHA1, secret {RFC_SECRET_B32!r}) ---")
    try:
        secret = K.b32decode(RFC_SECRET_B32)
    except Exception:
        secret = b""
    check(f"base32 {RFC_SECRET_B32} decodes to the RFC ASCII seed",
          secret == RFC_SECRET_ASCII, f"got {secret!r}")
    check("encoding check: b32encode(RFC seed) == that string",
          K.b32encode(RFC_SECRET_ASCII) == RFC_SECRET_B32)
    import base64
    brief_seed = base64.b32decode(BRIEF_SECRET_B32 + "=" * ((-len(BRIEF_SECRET_B32)) % 8))
    print(f"        brief string {BRIEF_SECRET_B32!r} decodes to {brief_seed!r}"
          " — not the RFC seed; using the verified encoding")
    ok8 = ok6 = 0
    for t, want8, want6 in RFC_VECTORS:
        got8 = K.totp(secret, t, digits=8)
        got6 = K.totp(secret, t)
        print(f"        T={t:<12} RFC8={want8} got8={got8} ({'ok' if got8 == want8 else 'MISMATCH'})"
              f"   RFC6={want6} got6={got6} ({'ok' if got6 == want6 else 'MISMATCH'})")
        ok8 += got8 == want8
        ok6 += got6 == want6
    check(f"RFC 6238 8-digit vectors match ({ok8}/{len(RFC_VECTORS)})",
          ok8 == len(RFC_VECTORS))
    check(f"RFC 6238 6-digit truncations match ({ok6}/{len(RFC_VECTORS)})",
          ok6 == len(RFC_VECTORS))
    # counter derivation: T=59 -> step 1; T=1111111109 -> 37037036
    check("time step 30s: T=59 -> counter 1, T=1111111109 -> 37037036",
          K.totp_counter(59) == 1 and K.totp_counter(1111111109) == 37037036)
    hotp_vec = K.hotp(b"12345678901234567890", 0, digits=6)
    check("RFC 4226 HOTP App.D counter 0 -> 755224", hotp_vec == "755224",
          f"got {hotp_vec}")


@test
def t_totp_skew_window():
    secret = K.b32decode(RFC_SECRET_B32)
    now = 1111111109.0
    at_prev = K.totp(secret, now - 30)
    at_next = K.totp(secret, now + 30)
    at_2back = K.totp(secret, now - 60)
    at_cur = K.totp(secret, now)
    check("code from t-30 accepted (±1 step skew)",
          K.verify_totp(secret, at_prev, now) == -1)
    check("code from t+30 accepted (±1 step skew)",
          K.verify_totp(secret, at_next, now) == 1)
    check("current code accepted (offset 0)", K.verify_totp(secret, at_cur, now) == 0)
    check("code from t-60 rejected (outside ±1 step)",
          K.verify_totp(secret, at_2back, now) is None)
    check("non-numeric / empty code rejected",
          K.verify_totp(secret, "", now) is None
          and K.verify_totp(secret, "abcdef", now) is None)


# ------------------------------------------------------------ keyring basics


@test
def t_each_method_alone_opens():
    d = tempfile.mkdtemp()
    path = os.path.join(d, "v.cvault")
    v = KV.MultiVault.create(path, password="correct horse", pin="4821",
                             with_totp=True, kdf=FAST)
    v.audit_log().append("NOTE", {"x": 1})
    s = v.unlock("password", "correct horse")
    s.add("github", password="gh-secret", username="me")
    totp_secret = K.b32decode(v.last_totp_secret)

    # Each method alone must produce the SAME entries from the same file.
    for method, cred in (("password", "correct horse"), ("pin", "4821"),
                         ("totp", K.totp(totp_secret))):
        sess = KV.MultiVault(path).unlock(method, cred)
        got = sess.get("github")["password"]
        check(f"{method} alone opens the vault and yields the entry",
              got == "gh-secret", f"entry password match ({method})")

    # Data key must be identical across methods
    keys = set()
    for method, cred in (("password", "correct horse"), ("pin", "4821"),
                         ("totp", K.totp(totp_secret))):
        keys.add(KV.MultiVault(path).unlock(method, cred).ring.data_key)
    check("all methods unwrap the SAME 32-byte data key", len(keys) == 1
          and len(next(iter(keys))) == 32)

    # wrong credentials are rejected (each attempt is a fresh lockout cycle:
    # a successful unlock between them resets the persisted counter)
    for method, bad in (("password", "wrong"), ("pin", "0000"),
                        ("totp", "000000")):
        try:
            KV.MultiVault(path).unlock(method, bad)
            check(f"wrong {method} credential rejected", False)
        except K.UnlockFailed:
            check(f"wrong {method} credential rejected", True)
        KV.MultiVault(path).unlock("password", "correct horse")  # reset counter


@test
def t_method_missing_and_no_last_removal():
    r = K.Keyring.create()
    r.add_password("pw", kdf=FAST)
    try:
        r.remove("password")
        check("refuses to remove the last unlock method", False)
    except K.KeyringError as e:
        check("refuses to remove the last unlock method", "last" in str(e))
    try:
        r.unlock("pin", "1234")
        check("unlock with an unconfigured method fails", False)
    except K.UnlockFailed:
        check("unlock with an unconfigured method fails", True)


@test
def t_slot_tamper_detected():
    """Relabel / salt-swap / KDF-downgrade of a slot must fail the GCM tag."""
    r = K.Keyring.create()
    r.add_password("pw", kdf=FAST)
    r.add_pin("1234", kdf=FAST, warn=False)
    data_key = r.data_key
    d = r.to_json()
    pin = [s for s in d["slots"] if s["method"] == "pin"][0]

    # (a) relabel pin -> password (method + method_id)
    import copy
    t = copy.deepcopy(d)
    s0 = [s for s in t["slots"] if s["method"] == "pin"][0]
    s0["method"], s0["method_id"], s0["slot_id"] = "password", 1, "password"
    ring = K.Keyring.from_json(t, b"\x00" * 32)
    try:
        ring.unlock("password", "1234")
        check("slot relabel (pin->password) rejected by slot AAD", False)
    except K.UnlockFailed:
        check("slot relabel (pin->password) rejected by slot AAD", True)

    # (b) slot salt swap: swap salt AND re-derive consistency is impossible
    # offline, so assert the honest property — a slot's stored salt is what the
    # unwrap uses, and changing only the AAD-bearing salt field breaks the tag
    # only if the ciphertext was produced under a different salt. Test the real
    # attack: move the PIN slot's WRAPPED KEY + tag into the password slot.
    t = copy.deepcopy(d)
    sp = [s for s in t["slots"] if s["method"] == "password"][0]
    pin = [s for s in t["slots"] if s["method"] == "pin"][0]
    sp["wrapped_key"], sp["tag"], sp["nonce"] = (
        pin["wrapped_key"], pin["tag"], pin["nonce"])
    ring = K.Keyring.from_json(t, b"\x00" * 32)
    try:
        ring.unlock("password", "pw")
        check("swapping another slot's wrapped key into the password slot rejected", False)
    except K.UnlockFailed:
        check("swapping another slot's wrapped key into the password slot rejected", True)

    # (c) KDF downgrade in the slot metadata
    t = copy.deepcopy(d)
    sp = [s for s in t["slots"] if s["method"] == "password"][0]
    sp["kdf"] = {"kdf_id": 2, "mem_kib": 1, "iterations": 0, "parallelism": 0}
    ring = K.Keyring.from_json(t, b"\x00" * 32)
    try:
        ring.unlock("password", "pw")
        check("slot KDF downgrade rejected by slot AAD", False)
    except K.UnlockFailed:
        check("slot KDF downgrade rejected by slot AAD", True)

    # (d) wrapped key bit flip
    t = copy.deepcopy(d)
    sp = [s for s in t["slots"] if s["method"] == "password"][0]
    b = bytearray(bytes.fromhex(sp["wrapped_key"])); b[0] ^= 1
    sp["wrapped_key"] = b.hex()
    ring = K.Keyring.from_json(t, b"\x00" * 32)
    try:
        ring.unlock("password", "pw")
        check("wrapped-key bit flip rejected", False)
    except K.UnlockFailed:
        check("wrapped-key bit flip rejected", True)

    # (e) intact copy still works
    ring = K.Keyring.from_json(d, b"\x00" * 32)
    check("untampered slot table still unwraps", ring.unlock("password", "pw") == data_key)


@test
def t_pin_domain_separation():
    """A PIN string must not open the password slot, by design.

    Slots are domain-separated at the KDF input, so even if an attacker gets a
    slot whose salt + nonce came from the password slot, supplying "1234" via
    the PIN slot path derives a different key than the password path did.
    """
    r = K.Keyring.create()
    r.add_password("1234", kdf=FAST)
    r.add_pin("1234", kdf=FAST, warn=False)
    import copy
    # Realistic attack: copy the PIN slot's wrap material into the password
    # slot record, keeping the password slot's AAD identity (method=password,
    # slot_id=password). The PIN wrap was made over AAD(method=2), so it must
    # not verify as AAD(method=1) — and the KDF domain differs too.
    d = copy.deepcopy(r.to_json())
    sp = [s for s in d["slots"] if s["method"] == "password"][0]
    pinslot = [s for s in d["slots"] if s["method"] == "pin"][0]
    sp.update({k: pinslot[k] for k in ("salt", "kdf", "nonce", "wrapped_key", "tag")})
    ring = K.Keyring.from_json(d, b"\x00" * 32)
    try:
        ring.unlock("password", "1234")
        check("PIN-path wrap material cannot open the password slot", False)
    except K.UnlockFailed:
        check("PIN-path wrap material cannot open the password slot", True)

    # Same keyring, direct cross-check: the PIN slot rejects the password value
    try:
        r.unlock("pin", "0000")
        check("a wrong PIN string is rejected by the PIN slot", False)
    except K.UnlockFailed:
        check("a wrong PIN string is rejected by the PIN slot", True)
    check("the right PIN opens the PIN slot", r.unlock("pin", "1234") == r.data_key)
    check("the right password opens the password slot",
          r.unlock("password", "1234") == r.data_key)


@test
def t_pin_warning_and_validation():
    import contextlib, io
    r = K.Keyring.create()
    r.add_password("pw", kdf=FAST)
    buf = io.StringIO()
    with contextlib.redirect_stderr(buf):
        r.add_pin("999999", kdf=FAST)
    msg = buf.getvalue()
    check("PIN setup prints the offline-brute-force warning",
          "PIN" in msg and "brute-force" in msg.lower() and "WARNING" in msg)
    r2 = K.Keyring.create()
    for bad in ("12", "abcd", "1234567890123", ""):
        try:
            r2.add_pin(bad, kdf=FAST, warn=False)
            check(f"invalid PIN {bad!r} rejected", False)
        except K.KeyringError:
            check(f"invalid PIN {bad!r} rejected", True)


@test
def t_biometric_slot_not_faked():
    r = K.Keyring.create()
    r.add_password("pw", kdf=FAST)
    try:
        r.add_biometric(None)
        check("biometric without a verifier is refused (not faked)", False)
    except K.KeyringError as e:
        check("biometric without a verifier is refused (not faked)",
              "external verifier" in str(e))

    # with a scripted verifier: success, failure exit code, wrong token
    slot, token = r.add_biometric(["verifier.exe", "--bio"], kdf=FAST)
    ok = r.unlock("biometric", "", run_verifier=lambda cmd: (0, token.hex() + "\n"))
    check("biometric unlocks when the external verifier returns the token",
          ok == r.data_key)
    for label, fn in (
        ("biometric verifier exit!=0 is rejected",
         lambda cmd: (1, token.hex())),
        ("biometric verifier returning a wrong token is rejected",
         lambda cmd: (0, (b"\x11" * 32).hex())),
        ("biometric verifier returning garbage is rejected",
         lambda cmd: (0, "not-hex")),
    ):
        try:
            r.unlock("biometric", "", run_verifier=fn)
            check(label, False)
        except K.UnlockFailed:
            check(label, True)
    check("biometric slot records its external command",
          r.get("biometric").external["command"] == ["verifier.exe", "--bio"])


@test
def t_totp_secret_drives_key_not_code():
    """The TOTP slot must stay openable as the code rotates (secret-derived wrap)."""
    d = tempfile.mkdtemp()
    path = os.path.join(d, "v.cvault")
    v = KV.MultiVault.create(path, password="pw", with_totp=True, kdf=FAST)
    secret = K.b32decode(v.last_totp_secret)
    t0 = 1_700_000_000
    keys = set()
    for step in range(0, 6):        # six different codes, six different steps
        at = t0 + step * 30
        key = KV.MultiVault(path).unlock("totp", K.totp(secret, at),
                                         totp_now=at).ring.data_key
        keys.add(key)
    check("6 rotating codes over 3 minutes all open the same data key",
          len(keys) == 1)
    # a code with a different secret must fail
    other = K.totp(os.urandom(20), t0)
    try:
        KV.MultiVault(path, allow_sleep=False).unlock("totp", other, totp_now=t0)
        check("code from a different secret rejected", False)
    except K.UnlockFailed:
        check("code from a different secret rejected", True)


@test
def t_no_secret_in_container_plaintext():
    d = tempfile.mkdtemp()
    path = os.path.join(d, "v.cvault")
    v = KV.MultiVault.create(path, password="pw", kdf=FAST)
    KV.MultiVault(path).unlock("password", "pw").add(
        "bank", password="SUPERSECRET-ENTRY-VALUE")
    raw = Path(path).read_bytes()
    for needle in (b"SUPERSECRET-ENTRY-VALUE", b"bank", b"pw"):
        check(f"vault bytes never contain {needle!r}",
              needle not in raw)
    check("container starts with the CIVKEYR1 magic",
          raw[:8] == K.KEYRING_MAGIC)


@test
def t_add_method_requires_password():
    d = tempfile.mkdtemp()
    path = os.path.join(d, "v.cvault")
    KV.MultiVault.create(path, password="pw", kdf=FAST)
    v = KV.MultiVault(path, allow_sleep=False)
    out = v.add_method("pin", password="pw", credential="918273")
    check("add_method(pin) with the correct password succeeds",
          out["method"] == "pin")
    check("new PIN slot opens the vault next time",
          KV.MultiVault(path).unlock("pin", "918273").ring.data_key is not None)
    try:
        KV.MultiVault(path, allow_sleep=False).add_method(
            "totp", password="bad-guess", verifier=None)
        check("add_method with a wrong password is refused", False)
    except (K.UnlockFailed, KV.MultiVaultError):
        check("add_method with a wrong password is refused", True)
    st = KV.MultiVault(path).status()
    check("status lists the configured methods",
          st["methods"] == ["password", "pin"], str(st["methods"]))


def main() -> int:
    print(f"python {sys.version.split()[0]}  argon2id={K._argon2_available()}")
    passed = sum(1 for ok, _ in RESULTS if ok)
    total = len(RESULTS)
    print(f"\n{passed}/{total} keyring checks passed")
    for ok, label in RESULTS:
        if not ok:
            print(f"  FAILED: {label}")
    return 0 if passed == total and total else 1


if __name__ == "__main__":
    sys.exit(main())
