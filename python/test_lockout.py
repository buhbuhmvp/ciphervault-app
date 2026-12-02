#!/usr/bin/env python3
"""
Lockout tests: exponential escalation, PERSISTENCE ACROSS A REAL PROCESS
RESTART, enforced wait, and the guarantee that nothing is ever deleted.

Run:  python test_lockout.py     -> PASS/FAIL, exit 0/1
"""

import json
import os
import struct
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))

import keyrings as K      # noqa: E402
import keyvault as KV     # noqa: E402
import lockout as L       # noqa: E402

FAST = {"kdf_id": 2, "mem_kib": 1000, "iterations": 0, "parallelism": 0}
PY = sys.executable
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


# ------------------------------------------------------------------- delay fn


@test
def t_delay_schedule():
    got = [L.delay_for_failures(n) for n in range(1, 14)]
    want = [1, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300, 300, 300]
    check("delay_for_failures = min(2^(n-1), 300)", got == want, str(got))
    check("delay_for_failures(0) == 0", L.delay_for_failures(0) == 0)
    check("cap is exactly 300s", max(got) == 300 and L.DELAY_CAP == 300)


@test
def t_policy_with_fake_clock():
    now = [1000.0]
    pol = L.LockoutPolicy(clock=lambda: now[0], sleep=lambda s: None)
    delays = []
    for _ in range(12):
        now[0] += pol.remaining()          # let time pass
        d = pol.record_failure()
        delays.append(d)
    check("recorded delays escalate 1,2,4,...,300",
          delays[:10] == [1, 2, 4, 8, 16, 32, 64, 128, 256, 300], str(delays[:10]))
    try:
        pol.enforce(allow_sleep=False)
        check("enforce(allow_sleep=False) raises LockedOut during penalty", False)
    except L.LockedOut as e:
        check("enforce(allow_sleep=False) raises LockedOut during penalty",
              e.seconds_remaining > 0)
    slept = []
    pol2 = L.LockoutPolicy({"failures": 3, "next_allowed_at": now[0] + 60,
                            "last_failure_at": now[0]},
                           clock=lambda: now[0], sleep=slept.append)
    waited = pol2.enforce(allow_sleep=True)
    check("enforce(allow_sleep=True) sleeps exactly the remaining penalty",
          slept == [60.0] and waited == 60.0, f"slept={slept}")


def _rewrite_lockout_wait(path: str) -> None:
    """Test helper: zero next_allowed_at (as if time passed) keeping the count."""
    blob = open(path, "rb").read()
    jl = struct.unpack_from("<I", blob, 12)[0]
    meta = json.loads(blob[16:16 + jl])
    meta["lockout"]["next_allowed_at"] = 0
    kr = json.dumps(meta, sort_keys=True, separators=(",", ":")).encode()
    pre = bytearray(blob[:16])
    struct.pack_into("<I", pre, 12, len(kr))
    open(path, "wb").write(bytes(pre) + kr + blob[16 + jl:])


# ----------------------------------------------------------- real persistence


CHILD = r"""
import sys, json
sys.path.insert(0, r"%s")
import keyvault as KV
path = r"%s"
import time
v = KV.MultiVault(path, allow_sleep=True)   # waits out the 1s window from the parent
try:
    v.unlock("password", "WRONG-IN-CHILD")
    print(json.dumps({"result": "UNEXPECTED_SUCCESS"}))
except Exception as e:
    rem = getattr(e, "seconds_remaining", None)
    print(json.dumps({"result": type(e).__name__, "msg": str(e)[:120],
                      "remaining": rem}))
"""


@test
def t_counter_survives_process_restart():
    d = tempfile.mkdtemp()
    path = os.path.join(d, "v.cvault")
    KV.MultiVault.create(path, password="hunter2", kdf=FAST)
    size_before = os.path.getsize(path)

    # --- failure #1 in THIS process (no sleeping)
    try:
        KV.MultiVault(path, allow_sleep=False).unlock("password", "WRONG-0")
        check("wrong password raises UnlockFailed", False)
    except K.UnlockFailed:
        check("wrong password raises UnlockFailed", True)
    st = K.read_lockout(path)
    check("failure #1 persisted to disk: failures==1", st["failures"] == 1, str(st))
    check("failure #1 persisted next_allowed_at ~= now+1s",
          abs(st["next_allowed_at"] - (time.time() + 1)) < 5,
          f"delta={st['next_allowed_at'] - time.time():.2f}s")
    check("the vault FILE still exists after a failed attempt",
          os.path.exists(path) and os.path.getsize(path) > 0, f"{size_before} bytes")
    check("nothing else was deleted from the directory",
          sorted(os.listdir(d)) == ["v.cvault", "v.cvault.audit"],
          str(sorted(os.listdir(d))))

    # failure #2 in a SEPARATE PROCESS: proves a restart does not reset
    r = subprocess.run([PY, "-c", CHILD % (str(HERE), path)],
                       capture_output=True, text=True, timeout=300)
    lines = (r.stdout or "").strip().splitlines()
    payload = json.loads(lines[-1]) if lines else {"result": "NO_OUTPUT",
                                                   "stderr": r.stderr[-300:]}
    print(f"        child process (fresh interpreter) said: {payload}")
    check("child process: 2nd failure was counted in a fresh interpreter "
          "(delay reported = 2s, matching the escalated schedule)",
          "allowed in 2" in payload.get("msg", ""), payload.get("msg", ""))
    st2 = K.read_lockout(path)
    check("counter is 2 after the child's failure (survived restart)",
          st2["failures"] == 2, str(st2))
    check("delay escalated to 2s after 2 failures: "
          "next_allowed_at - last_failure_at == 2",
          abs(st2["next_allowed_at"] - st2["last_failure_at"] - 2) < 0.6,
          f"{st2['next_allowed_at'] - st2['last_failure_at']:.3f}s")

    log = KV.MultiVault(path).audit_log()
    events = [e["event"] for e in log.read_entries()]
    check("audit log has UNLOCK_FAIL entries", events.count("UNLOCK_FAIL") >= 2,
          str(events))
    check("hash chain still verifies after cross-process failures", log.verify().ok)


@test
def t_enforced_wait_is_real():
    d = tempfile.mkdtemp()
    path = os.path.join(d, "v.cvault")
    KV.MultiVault.create(path, password="pw", kdf=FAST)
    t0 = time.monotonic()
    try:
        KV.MultiVault(path).unlock("password", "nope")   # real time.sleep
    except K.UnlockFailed:
        pass
    waited = time.monotonic() - t0
    check("a failed attempt with allow_sleep=True really blocks ~1s (measured)",
          0.9 <= waited <= 8, f"{waited:.2f}s")
    check("after the wait the counter is still recorded",
          K.read_lockout(path)["failures"] == 1)
    check("correct password works after the penalty expires (nothing wiped)",
          KV.MultiVault(path).unlock("password", "pw") is not None)
    check("success resets the counter", K.read_lockout(path)["failures"] == 0)


@test
def t_success_resets_and_escalation_chain():
    now = [5000.0]
    d = tempfile.mkdtemp()
    path = os.path.join(d, "v.cvault")
    KV.MultiVault.create(path, password="pw", kdf=FAST)
    seen = []
    for i in range(4):
        try:
            KV.MultiVault(path, clock=lambda: now[0], sleep=lambda s: None).unlock(
                "password", f"bad{i}")
        except K.UnlockFailed:
            pass
        st = K.read_lockout(path)
        seen.append((st["failures"], round(st["next_allowed_at"] - now[0], 3)))
        now[0] += 400
    check("delays escalate 1,2,4,8 across repeated failures",
          [s[1] for s in seen] == [1.0, 2.0, 4.0, 8.0], str(seen))
    s = KV.MultiVault(path, clock=lambda: now[0]).unlock("password", "pw")
    check("successful unlock after escalation works (no wipe happened)", s is not None)
    check("success zeroes failures", K.read_lockout(path)["failures"] == 0)


@test
def t_refused_during_penalty_without_running_kdf():
    d = tempfile.mkdtemp()
    path = os.path.join(d, "v.cvault")
    KV.MultiVault.create(path, password="pw", kdf=FAST)
    now = [1_000_000.0]
    try:
        KV.MultiVault(path, clock=lambda: now[0], sleep=lambda s: None).unlock(
            "password", "wrong")
    except K.UnlockFailed:
        pass
    # jump only past the FIRST penalty (1s) so the attempt is allowed to start;
    # then fail again, which leaves a 2s penalty that is still running now.
    now[0] += 1.5
    try:
        KV.MultiVault(path, clock=lambda: now[0], sleep=lambda s: None).unlock(
            "password", "wrong2")
    except K.UnlockFailed:
        pass
    check("a 2nd failure leaves an active penalty window",
          K.read_lockout(path)["next_allowed_at"] > now[0])
    t0 = time.perf_counter()
    try:
        # allow_sleep=False => refuse immediately instead of waiting it out
        KV.MultiVault(path, clock=lambda: now[0], sleep=lambda s: None,
                      allow_sleep=False).unlock(
            "password", "pw")        # CORRECT password, still refused
        check("locked-out state refuses even the correct password", False)
    except (L.LockedOut, K.LockedOutError):
        elapsed = time.perf_counter() - t0
        check("locked-out state refuses even the correct password", True)
        check("the refusal is fast (<50ms): no KDF was run",
              elapsed < 0.05, f"{elapsed * 1000:.1f}ms")
    now[0] += 3          # past next_allowed_at
    ok = KV.MultiVault(path, clock=lambda: now[0], sleep=lambda s: None,
                       allow_sleep=False).unlock("password", "pw")
    check("after next_allowed_at passes, the correct password opens it", ok is not None)


@test
def t_failures_recorded_in_audit_with_ordinals():
    d = tempfile.mkdtemp()
    path = os.path.join(d, "v.cvault")
    KV.MultiVault.create(path, password="pw", kdf=FAST)
    for _ in range(3):
        try:
            KV.MultiVault(path, allow_sleep=False).unlock("password", "bad")
        except K.UnlockFailed:
            pass
        _rewrite_lockout_wait(path)
    entries = [e for e in KV.MultiVault(path).audit_log().read_entries()
               if e["event"] == "UNLOCK_FAIL"]
    check("audit log holds 3 failure entries", len(entries) == 3, str(len(entries)))
    check("each audit entry carries its failure ordinal 1,2,3",
          [e["detail"]["failures"] for e in entries] == [1, 2, 3],
          str([e["detail"]["failures"] for e in entries]))
    raw = json.dumps(entries)
    check("audit entries never contain the attempted credential string",
          "bad" not in raw)


# ---------------------------------------------------- the forbidden behaviours


@test
def t_no_automatic_wipe_ever():
    src = "".join((HERE / n).read_text(encoding="utf-8")
                  for n in ("lockout.py", "keyrings.py", "audit.py"))
    # ignore docstring prose; look for real calls
    forbidden = ["os.remove(", "os.unlink(", "shutil.rmtree(", ".unlink()",
                 "os.rmdir(", ".truncate(", "remove_file(", "os.walk("]
    hits = [f for f in forbidden if f in src]
    check("lockout.py/keyrings.py/audit.py contain no deletion/truncation calls",
          hits == [], str(hits))

    kv_lines = (HERE / "keyvault.py").read_text(encoding="utf-8").splitlines()
    destroy_at = next(i for i, ln in enumerate(kv_lines) if ln.startswith("    def destroy("))
    unlink_lines = [i for i, ln in enumerate(kv_lines) if "os.unlink(" in ln]
    check("keyvault.py has exactly 2 os.unlink calls: destroy + tmp cleanup",
          len(unlink_lines) == 2, str([kv_lines[i].strip() for i in unlink_lines]))
    check("the first os.unlink is INSIDE destroy() after the password+confirm gate",
          unlink_lines and unlink_lines[0] > destroy_at
          and any("self.unlock(\"password\"" in ln for ln in kv_lines[destroy_at:unlink_lines[0]]),
          f"destroy at line {destroy_at+1}, unlink at {unlink_lines[0]+1}")
    check("the other os.unlink targets only the .tmp file",
          "str(tmp)" in kv_lines[max(0, unlink_lines[1] - 1)] + kv_lines[unlink_lines[1]],
          kv_lines[unlink_lines[1]].strip())

    d = tempfile.mkdtemp()
    path = os.path.join(d, "v.cvault")
    KV.MultiVault.create(path, password="pw", kdf=FAST)
    size = os.path.getsize(path)
    now = [0.0]
    for i in range(15):
        try:
            KV.MultiVault(path, clock=lambda: now[0], sleep=lambda s: None).unlock(
                "password", f"attempt-{i}")
        except (K.UnlockFailed, L.LockedOut):
            pass
        now[0] += 400
    check("vault still exists after 15 failed attempts",
          os.path.exists(path) and os.path.getsize(path) > 0,
          f"{size} -> {os.path.getsize(path)} bytes")
    check("vault still opens with the right password after 15 failures",
          KV.MultiVault(path).unlock("password", "pw") is not None)


def main() -> int:
    print(f"python {sys.version.split()[0]}")
    passed = sum(1 for ok, _ in RESULTS if ok)
    print(f"\n{passed}/{len(RESULTS)} lockout checks passed")
    for ok, label in RESULTS:
        if not ok:
            print(f"  FAILED: {label}")
    return 0 if passed == len(RESULTS) and RESULTS else 1


if __name__ == "__main__":
    sys.exit(main())
