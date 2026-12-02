#!/usr/bin/env python3
"""
CipherVault — hash-chained, append-only audit log.

Why a chain
-----------
A plain log file tells you nothing about whether someone edited it. Each entry
here stores:

    seq          monotonically increasing index
    ts           ISO-8601 UTC
    event        short verb, e.g. "UNLOCK_OK", "UNLOCK_FAIL", "DESTROY"
    detail       JSON-safe dict (NEVER secrets, NEVER passwords/codes)
    prev         previous entry's hash (or GENESIS for the first entry)
    hash         sha256(prev || entry_json_canonical)

entry_json_canonical is the JSON of the entry WITHOUT the "hash" field,
serialised with sorted keys and separators (",", ":") so the bytes being
hashed are unambiguous and reproducible.

verify() walks the file, recomputes each hash and checks each prev link. Any
mismatch is reported as tampering (AuditTamperError). It also detects
*deletion from the tail* only insofar as callers keep the last hash: use
`head()` / the returned `expected_head` to pin it elsewhere if you need that.

This log is NOT scrubbed, NOT rotated by this module, and NOT hidden. Trimming
it is exactly the anti-forensic behaviour the project forbids.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path

GENESIS = "0" * 64


class AuditError(Exception):
    pass


class AuditTamperError(AuditError):
    """The chain does not verify: an entry was modified, reordered or inserted."""


def _canonical(entry: dict) -> bytes:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def entry_hash(prev_hash: str, entry: dict) -> str:
    """sha256(previous_entry_hash || canonical_entry_json)."""
    h = hashlib.sha256()
    h.update(prev_hash.encode("ascii"))
    h.update(_canonical(entry))
    return h.hexdigest()


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    entries: int
    head: str             # hash of the last entry, or GENESIS when empty
    problem: str = ""     # human-readable reason when ok is False
    at_seq: int = -1


class AuditLog:
    """Append-only JSONL file with a sha256 prev-hash chain.

    Every append fsyncs, so a crash cannot leave a half-written line silently
    accepted — a torn line fails JSON parsing and verify() reports it.
    """

    def __init__(self, path: str | Path):
        self.path = Path(path)

    # ------------------------------------------------------------------ read
    def read_entries(self) -> list[dict]:
        if not self.path.exists():
            return []
        raw = self.path.read_bytes()
        out: list[dict] = []
        for lineno, line in enumerate(raw.split(b"\n"), start=1):
            if not line.strip():
                continue
            try:
                obj = json.loads(line.decode("utf-8"))
            except Exception as exc:
                raise AuditTamperError(
                    f"line {lineno} is not valid JSON ({exc})") from exc
            if not isinstance(obj, dict):
                raise AuditTamperError(f"line {lineno} is not an object")
            for f in ("seq", "ts", "event", "detail", "prev", "hash"):
                if f not in obj:
                    raise AuditTamperError(f"line {lineno} missing field '{f}'")
            out.append(obj)
        return out

    def head(self) -> str:
        entries = self.read_entries()
        return entries[-1]["hash"] if entries else GENESIS

    # ----------------------------------------------------------------- write
    def append(self, event: str, detail: dict | None = None, *,
               expect_head: str | None = None) -> dict:
        """Append one entry. Returns the stored entry.

        expect_head: if given, the current head must equal it, otherwise the
        log was changed under us -> AuditTamperError (no append happens).
        """
        entries = self.read_entries()
        prev = entries[-1]["hash"] if entries else GENESIS
        if entries:
            # the last entry must itself still hash correctly, or "head" is a
            # stale value lifted from an edited line and pinning it proves
            # nothing.
            want = entry_hash(entries[-1]["prev"], entries[-1])
            if want != entries[-1]["hash"]:
                raise AuditTamperError(
                    f"audit tail entry (seq {entries[-1]['seq']}) does not match "
                    f"its own hash — refusing to append")
        if expect_head is not None and prev != expect_head:
            raise AuditTamperError(
                f"audit head changed (expected {expect_head[:12]}…, "
                f"found {prev[:12]}…) — refusing to append")
        seq = (entries[-1]["seq"] + 1) if entries else 0
        entry = {
            "seq": seq,
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "event": str(event),
            "detail": _scrub(detail or {}),
            "prev": prev,
        }
        entry["hash"] = entry_hash(prev, entry)

        self.path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(entry, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False).encode("utf-8") + b"\n"
        needs_newline = False
        if self.path.exists() and self.path.stat().st_size > 0:
            with open(self.path, "rb") as f:
                f.seek(-1, os.SEEK_END)
                needs_newline = f.read(1) != b"\n"
        with open(self.path, "ab") as f:
            if needs_newline:
                f.write(b"\n")
            f.write(line)
            f.flush()
            os.fsync(f.fileno())
        return entry

    # ---------------------------------------------------------------- verify
    def verify(self) -> VerifyResult:
        """Recompute the whole chain. Never raises for brokenness — reports it."""
        try:
            entries = self.read_entries()
        except AuditTamperError as exc:
            return VerifyResult(ok=False, entries=0, head=GENESIS,
                                problem=str(exc))
        prev = GENESIS
        for i, e in enumerate(entries):
            seq = e.get("seq")
            if seq != i:
                return VerifyResult(False, len(entries), prev,
                                    f"sequence gap: entry {i} has seq={seq!r}",
                                    at_seq=i)
            if e["prev"] != prev:
                return VerifyResult(False, len(entries), prev,
                                    f"broken link at seq {seq}: prev="
                                    f"{str(e['prev'])[:16]}… expected "
                                    f"{prev[:16]}…", at_seq=seq)
            want = entry_hash(prev, e)
            if want != e["hash"]:
                return VerifyResult(False, len(entries), prev,
                                    f"entry seq {seq} modified: stored hash "
                                    f"{str(e['hash'])[:16]}… but content hashes "
                                    f"to {want[:16]}…", at_seq=seq)
            prev = e["hash"]
        return VerifyResult(True, len(entries), prev)


# Explicit deny-list: secrets must never reach the audit log, even by mistake.
_FORBIDDEN_KEYS = ("password", "passphrase", "pin", "code", "secret", "token",
                   "key", "data_key", "wrapping_key", "totp")


def _scrub(detail: dict) -> dict:
    out: dict = {}
    for k, v in detail.items():
        if any(bad in str(k).lower() for bad in _FORBIDDEN_KEYS):
            out[str(k)] = "<redacted>"
        elif isinstance(v, dict):
            out[str(k)] = _scrub(v)
        else:
            out[str(k)] = v if isinstance(v, (str, int, float, bool, type(None))) \
                else repr(v)
    return out
