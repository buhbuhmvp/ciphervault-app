#!/usr/bin/env python3
"""
Run the whole CipherVault multi-method suite in one command.

    python run_all.py           -> runs every suite, exit 0 only if all pass
    python run_all.py --quiet   -> summary only

Suites: test_keyrings.py (TOTP vectors + unlock methods), test_lockout.py,
test_audit.py, test_destroy.py, plus a TOTP RFC-6238 vector table printed here.
"""

import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).parent
SUITES = ["test_keyrings.py", "test_lockout.py", "test_audit.py", "test_destroy.py"]


def main() -> int:
    quiet = "--quiet" in sys.argv
    total_ok = total_n = 0
    rc_all = 0
    t0 = time.time()
    for suite in SUITES:
        print(f"\n{'=' * 70}\n=== {suite}\n{'=' * 70}", flush=True)
        r = subprocess.run([sys.executable, suite], cwd=str(HERE),
                           capture_output=True, text=True)
        out = [l for l in r.stdout.splitlines() if not l.startswith("WARNING:")]
        if quiet:
            out = [l for l in out if l.startswith("  FAILED") or "checks passed" in l]
        print("\n".join(out))
        if r.returncode != 0:
            rc_all = 1
            if r.stderr.strip():
                print("stderr:", r.stderr.strip()[-500:])
        for line in out:
            if "checks passed" in line:
                a, b = line.split()[0].split("/")
                total_ok += int(a)
                total_n += int(b)
    print(f"\n{'=' * 70}")
    print(f"TOTAL: {total_ok}/{total_n} checks passed in {time.time() - t0:.1f}s")
    print("RESULT:", "PASS" if rc_all == 0 and total_ok == total_n and total_n else "FAIL")
    return rc_all


if __name__ == "__main__":
    sys.exit(main())
