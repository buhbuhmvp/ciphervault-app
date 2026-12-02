#!/usr/bin/env python3
"""
CipherVault — persistent exponential lockout.

This is the SAFE replacement for auto-wipe. Nothing is ever deleted because of
failed logins; the vault simply refuses to try, for a growing period.

State (kept inside the vault container, i.e. under the GCM tag):
    failures        consecutive failed attempts
    next_allowed_at unix time before which unlock attempts are refused
    last_failure_at unix time of the most recent failure (informational)

Persistence: because the state lives in the vault container, restarting the
process does not reset it. A failed attempt is written to disk with
`Vault.save_container()` before the error is returned — a caller that crashes
mid-failure still loses no count.

Delay schedule: failure n costs min(2^(n-1), 300) seconds, evaluated with the
count AFTER the increment, i.e. 1st failure -> 1 s, 2nd -> 2 s, ... 9th -> 256 s,
10th and later -> 300 s (cap).

Clock caveats are stated plainly in `describe_limits()`: a user who moves the
system clock backwards can shorten a wait, and a user with write access can
roll the file back to an earlier snapshot. Lockout raises the cost of guessing;
it cannot make an offline attacker's clock cooperative.
"""

from __future__ import annotations

import time

DELAY_CAP = 300.0        # seconds
FIRST_DELAY = 1.0        # seconds


class LockedOut(Exception):
    """Attempt refused: not enough time has passed since the last failure."""

    def __init__(self, seconds_remaining: float, failures: int):
        self.seconds_remaining = max(0.0, float(seconds_remaining))
        self.failures = failures
        super().__init__(
            f"locked out after {failures} failed attempt(s); "
            f"{self.seconds_remaining:.1f}s remaining")


def delay_for_failures(n: int) -> float:
    """Cost of the n-th consecutive failure: min(2^(n-1), 300) seconds."""
    if n <= 0:
        return 0.0
    if n > 16:                # avoid a huge shift; anything here is capped
        return DELAY_CAP
    return min(float(1 << (n - 1)), DELAY_CAP)


def new_state() -> dict:
    return {"failures": 0, "next_allowed_at": 0.0, "last_failure_at": 0.0}


class LockoutPolicy:
    """Pure logic over a state dict; the caller decides how it is persisted.

    `clock` is injectable so tests can advance time without sleeping.
    `sleep` is injectable so enforcement can be observed without waiting.
    """

    def __init__(self, state: dict | None = None, *, clock=time.time,
                 sleep=time.sleep):
        self.state = dict(state or new_state())
        for k, v in new_state().items():
            self.state.setdefault(k, v)
        self.state["failures"] = int(self.state.get("failures") or 0)
        self.state["next_allowed_at"] = float(self.state.get("next_allowed_at") or 0)
        self.state["last_failure_at"] = float(self.state.get("last_failure_at") or 0)
        self._clock = clock
        self._sleep = sleep

    # ------------------------------------------------------------------ read
    @property
    def failures(self) -> int:
        return self.state["failures"]

    def remaining(self) -> float:
        return max(0.0, self.state["next_allowed_at"] - self._clock())

    def is_locked(self) -> bool:
        return self.remaining() > 0

    def check(self) -> None:
        """Raise LockedOut if the vault is currently in a penalty period."""
        rem = self.remaining()
        if rem > 0:
            raise LockedOut(rem, self.failures)

    # ----------------------------------------------------------------- write
    def record_failure(self) -> float:
        """Increment the counter, set next_allowed_at, return the delay (s)."""
        self.state["failures"] += 1
        now = self._clock()
        delay = delay_for_failures(self.state["failures"])
        self.state["last_failure_at"] = now
        self.state["next_allowed_at"] = now + delay
        return delay

    def record_success(self) -> None:
        self.state = new_state()

    # -------------------------------------------------------------- enforce
    def enforce(self, *, allow_sleep: bool = True) -> float:
        """Honour the current penalty.

        allow_sleep=True  -> block (sleep) until the wait elapses, then return.
        allow_sleep=False -> refuse immediately (raise LockedOut).
        Returns the number of seconds waited (0.0 when nothing was pending).
        """
        rem = self.remaining()
        if rem <= 0:
            return 0.0
        if not allow_sleep:
            raise LockedOut(rem, self.failures)
        self._sleep(rem)          # enforced: the process really waits
        return rem

    def describe(self) -> dict:
        rem = self.remaining()
        return {
            "failures": self.failures,
            "locked": rem > 0,
            "seconds_remaining": round(rem, 3),
            "next_delay_if_fails": delay_for_failures(self.failures + 1),
            "cap_seconds": DELAY_CAP,
        }


def describe_limits() -> str:
    return (
        "Lockout limits: (1) the delay is enforced by this process sleeping and "
        "by a persisted next_allowed_at, so restarting does not reset it; "
        "(2) a system clock moved backwards, or restoring an older copy of the "
        "vault file, can shorten a wait — the ciphertext is still the only "
        "thing protecting the secrets; (3) lockout does not slow an offline "
        "attacker who ignores this code — Argon2id does. Nothing is deleted on "
        "failure: automatic wipe is deliberately not implemented."
    )
