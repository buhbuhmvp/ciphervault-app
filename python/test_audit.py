#!/usr/bin/env python3
"""
Audit-log tests: hash-chain construction, verification, tamper detection
(edit / delete / reorder / insert), append-only behaviour, no secrets logged.

Run:  python test_audit.py     -> PASS/FAIL, exit 0/1
"""

import hashlib
import json
import os
import sys
import tempfile
import traceback
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))

import audit                # noqa: E402
import keyvault as KV       # noqa: E402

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


def fresh_log() -> tuple[audit.AuditLog, str]:
    d = tempfile.mkdtemp()
    return audit.AuditLog(os.path.join(d, "v.cvault.audit")), d


def _manual_hash(prev: str, entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    canon = json.dumps(body, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(prev.encode() + canon).hexdigest()


@test
def t_chain_construction():
    log, _ = fresh_log()
    check("an empty log verifies with head == GENESIS",
          log.verify().ok and log.verify().head == audit.GENESIS)
    e0 = log.append("VAULT_CREATED", {"methods": ["password"]})
    e1 = log.append("UNLOCK_FAIL", {"failures": 1})
    e2 = log.append("UNLOCK_OK", {"method": "pin"})
    check("first entry prev == GENESIS", e0["prev"] == audit.GENESIS)
    check("seq increments 0,1,2", [e["seq"] for e in (e0, e1, e2)] == [0, 1, 2])
    check("each entry links to the previous hash",
          e1["prev"] == e0["hash"] and e2["prev"] == e1["hash"])
    check("hash == sha256(prev || canonical_entry_json)",
          e2["hash"] == _manual_hash(e1["hash"], e2),
          e2["hash"][:16] + "...")
    res = log.verify()
    check("verify() reports ok, 3 entries, head == last hash",
          res.ok and res.entries == 3 and res.head == e2["hash"])


@test
def t_tamper_edit_detected():
    log, _ = fresh_log()
    for i in range(4):
        log.append("E", {"i": i})
    raw = log.path.read_text(encoding="utf-8").splitlines()
    obj = json.loads(raw[2])
    obj["detail"]["i"] = 999                   # edit a field, keep the hash
    raw[2] = json.dumps(obj, sort_keys=True, separators=(",", ":"))
    log.path.write_text("\n".join(raw) + "\n", encoding="utf-8")
    res = log.verify()
    check("edited entry detected as tampering", not res.ok and res.at_seq == 2,
          res.problem)
    check("tamper report names the modified seq", "modified" in res.problem
          or "link" in res.problem, res.problem)


@test
def t_tamper_delete_detected():
    log, _ = fresh_log()
    for i in range(5):
        log.append("E", {"i": i})
    lines = log.path.read_text(encoding="utf-8").splitlines()
    del lines[2]                                # remove the middle entry
    log.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    res = log.verify()
    check("deleted middle entry detected", not res.ok, res.problem)
    check("report mentions a sequence gap or broken link",
          "gap" in res.problem or "link" in res.problem, res.problem)

    log2, _ = fresh_log()
    for i in range(3):
        log2.append("E", {"i": i})
    lines = log2.path.read_text(encoding="utf-8").splitlines()
    log2.path.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
    check("truncated tail still verifies the remaining prefix, but head changed",
          log2.verify().ok and log2.verify().entries == 2,
          "tail truncation is only detectable by pinning head — see verify docstring")


@test
def t_tamper_reorder_and_insert():
    log, _ = fresh_log()
    for i in range(3):
        log.append("E", {"i": i})
    lines = log.path.read_text(encoding="utf-8").splitlines()
    lines[0], lines[2] = lines[2], lines[0]
    log.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    check("reordered entries detected", not log.verify().ok, log.verify().problem)

    log2, _ = fresh_log()
    for i in range(2):
        log2.append("E", {"i": i})
    lines = log2.path.read_text(encoding="utf-8").splitlines()
    fake = json.loads(lines[-1])
    fake["detail"] = {"i": 99}                  # never hashed by the real chain
    lines.insert(1, json.dumps(fake, sort_keys=True, separators=(",", ":")))
    log2.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    check("replayed/inserted entry detected", not log2.verify().ok,
          log2.verify().problem)

    log3, _ = fresh_log()
    log3.append("E", {"i": 0})
    with open(log3.path, "a", encoding="utf-8") as f:
        f.write("{not json\n")
    check("malformed line detected as tampering", not log3.verify().ok,
          log3.verify().problem)


@test
def t_append_refuses_on_head_change():
    """expect_head: an append after an out-of-band edit must fail, not extend."""
    log, _ = fresh_log()
    log.append("E", {"i": 0})
    head = log.head()
    lines = log.path.read_text(encoding="utf-8").splitlines()
    obj = json.loads(lines[0])
    obj["event"] = "SOMETHING_ELSE"
    log.path.write_text(json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n",
                        encoding="utf-8")
    try:
        log.append("E", {"i": 1}, expect_head=head)
        check("append(expect_head=...) refuses after an out-of-band edit", False)
    except audit.AuditTamperError as e:
        check("append(expect_head=...) refuses after an out-of-band edit",
              True, str(e)[:70])
    check("verify() also catches that edit", not log.verify().ok, log.verify().problem)


@test
def t_secrets_never_logged():
    log, _ = fresh_log()
    e = log.append("UNLOCK_ATTEMPT", {
        "password": "hunter2", "pin": "4821", "totp_code": "123456",
        "secret": "S", "data_key": "aa" * 32, "method": "pin", "failures": 2,
    })
    text = log.path.read_text(encoding="utf-8")
    for needle in ("hunter2", "4821", "123456", "aa" * 32):
        check(f"credential {needle[:8]!r} never written to the audit log",
              needle not in text)
    check("secret-named keys are redacted in place",
          e["detail"]["password"] == "<redacted>"
          and e["detail"]["pin"] == "<redacted>"
          and e["detail"]["totp_code"] == "<redacted>")
    check("non-secret fields are preserved",
          e["detail"]["method"] == "pin" and e["detail"]["failures"] == 2)


@test
def t_vault_ops_are_chained():
    d = tempfile.mkdtemp()
    path = os.path.join(d, "v.cvault")
    KV.MultiVault.create(path, password="pw", kdf=FAST)
    KV.MultiVault(path).unlock("password", "pw").add("bank", password="s3cret")
    KV.MultiVault(path).add_method("pin", password="pw", credential="1234")
    try:
        KV.MultiVault(path, allow_sleep=False).unlock("pin", "9999")
    except Exception:
        pass
    log = KV.MultiVault(path).audit_log()
    events = [e["event"] for e in log.read_entries()]
    for want in ("VAULT_CREATED", "UNLOCK_OK", "ENTRY_ADDED", "METHOD_ADDED",
                 "UNLOCK_FAIL"):
        check(f"audit log contains {want}", want in events, str(events))
    check("whole vault audit chain verifies", log.verify().ok)
    blob = Path(path).read_bytes()
    check("audit log content does not leak into the vault ciphertext",
          b"ENTRY_ADDED" not in blob)


def main() -> int:
    print(f"python {sys.version.split()[0]}")
    passed = sum(1 for ok, _ in RESULTS if ok)
    print(f"\n{passed}/{len(RESULTS)} audit checks passed")
    for ok, label in RESULTS:
        if not ok:
            print(f"  FAILED: {label}")
    return 0 if passed == len(RESULTS) and RESULTS else 1


if __name__ == "__main__":
    sys.exit(main())
