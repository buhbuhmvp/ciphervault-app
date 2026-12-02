#!/usr/bin/env python3
"""
CipherVault (Python) — multi-method vault + destroy, on top of keyrings.

Layers
------
ciphervault.py   base v1 format: AES-256-GCM, Argon2id header, header-as-AAD
keyrings.py      data-key wrapping slots (password / PIN / TOTP / biometric)
lockout.py       persistent exponential delay, no wipe
audit.py         hash-chained append-only log
keyvault.py      THIS: ties them together; owns the on-disk container
                 (CIVKEYR1 wrapper) and the `destroy` path.

Container payload: the base port's v1 blob is not used verbatim because its
payload key is the master password. Here the payload is encrypted directly with
the DATA KEY in the same layout, and the base module supplies the header
builder/parser so the field offsets stay in sync with SPEC.md:

    header  = _base.build_header(pseudo_kdf, salt, nonce, ptlen)   (51 bytes)
    body    = AESGCM(data_key).encrypt(nonce, plaintext_json, header)

The `pseudo_kdf` recorded in the header is a truthful copy of the password
slot's KDF parameters, so `cvault inspect` reports what actually protects the
vault. Changing it is caught because the whole header is the AAD of the payload.

Lockout enforcement lives in `MultiVault.unlock()`: every failed attempt is
written to disk (inside the container) BEFORE the error is raised, and the
enforced wait is real (`lockout.LockoutPolicy.enforce()` sleeps).
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import struct
import sys
import time
from pathlib import Path

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError as exc:  # pragma: no cover
    raise SystemExit("ciphervault: needs cryptography") from exc

import audit
import lockout
import keyrings
from keyrings import (Container, DestroyRefused, Keyring,  # noqa: F401
                      KeyringError, METHOD_IDS, UnlockFailed, parse_container)

try:
    import ciphervault as base
except ImportError:  # pragma: no cover
    base = None  # type: ignore

KEYRING_SUFFIXES = (".cvault", ".ciphervault")


class MultiVaultError(KeyringError):
    pass


# ------------------------------------------------------------------ helpers


def _rand(n: int) -> bytes:
    return secrets.token_bytes(n)


def _pseudo_kdf(ring: Keyring) -> "base.KdfParams":
    ps = ring.get("password") or (ring.slots[0] if ring.slots else None)
    if ps is None:
        raise MultiVaultError("vault has no unlock methods")
    if base is None:
        raise MultiVaultError("base module ciphervault.py is required")
    k = ps.kdf
    return base.KdfParams(kdf_id=int(k["kdf_id"]), mem_kib=int(k["mem_kib"]),
                          iterations=int(k["iterations"]),
                          parallelism=int(k["parallelism"]))


def _plaintext(entries: list[dict]) -> bytes:
    return json.dumps({"version": 1, "entries": list(entries)},
                      separators=(",", ":"), sort_keys=True).encode("utf-8")


class MultiVault:
    """A vault file whose content key is wrapped by N independent slots."""

    def __init__(self, path: str | Path, *,
                 clock=time.time, sleep=time.sleep,
                 allow_sleep: bool = True):
        self.path = Path(path)
        self.clock = clock
        self.sleep = sleep
        self.allow_sleep = allow_sleep   # tests set False to refuse, not wait

    # -------------------------------------------------------------- paths
    def audit_log(self) -> audit.AuditLog:
        return audit.AuditLog(self.path.with_name(self.path.name + ".audit"))

    # --------------------------------------------------------------- create
    @classmethod
    def create(cls, path: str | Path, *, password: str,
               pin: str | None = None, totp_secret_b32: str | None = None,
               with_totp: bool = False,
               entries: list[dict] | None = None,
               kdf: dict | None = None, clock=time.time,
               sleep=time.sleep) -> "MultiVault":
        v = cls(path, clock=clock, sleep=sleep)
        v.last_totp_secret = None
        ring = Keyring.create()
        ring.add_password(password, kdf=kdf)
        if pin:
            ring.add_pin(pin)
        totp_raw = None
        if with_totp or totp_secret_b32 is not None:
            _, totp_raw = ring.add_totp(totp_secret_b32)
        v._write(ring, lockout.new_state(), entries or [])
        v.last_totp_secret = keyrings.b32encode(totp_raw) if totp_raw else None
        v.audit_log().append("VAULT_CREATED", {
            "methods": ring.methods(),
            "path_name": v.path.name,
        })
        return v

    # ------------------------------------------------------------ raw read
    def _read(self) -> tuple[dict, bytes, bytes, bytes]:
        try:
            blob = self.path.read_bytes()
        except FileNotFoundError as exc:
            raise MultiVaultError(f"vault not found: {self.path}") from exc
        return parse_container(blob)

    def _write(self, ring: Keyring, lockout_state: dict,
               entries: list[dict]) -> None:
        pt = _plaintext(entries)
        salt, nonce = _rand(keyrings.SALT_LEN), _rand(keyrings.NONCE_LEN)
        header = base.build_header(_pseudo_kdf(ring), salt, nonce, len(pt))
        ct = AESGCM(ring.data_key).encrypt(nonce, pt, header)
        assert header[16:32] == salt and header[35:47] == nonce
        cont = Container(keyring=ring, lockout=lockout_state,
                         audit_head=self._head_quiet(),
                         payload_header=header, payload_ct=ct[:len(pt)],
                         payload_tag=ct[len(pt):])
        _atomic_write(self.path, cont.to_blob())

    def _head_quiet(self) -> str:
        try:
            return self.audit_log().head()
        except audit.AuditError:
            return audit.GENESIS

    # ------------------------------------------------------------- unlock
    def unlock(self, method: str, credential: str | bytes, *,
               totp_now: float | None = None,
               run_verifier=None) -> "Session":
        """Open the vault. Enforces the persisted lockout before trying.

        On failure: increments + persists the counter, appends a chained audit
        entry, then raises (after enforcing the wait when allow_sleep is set).
        """
        meta, header, ct, tag = self._read()
        pol = lockout.LockoutPolicy(meta.get("lockout"), clock=self.clock,
                                    sleep=self.sleep)
        # Refuse without touching the KDF if still in a penalty period.
        pol.enforce(allow_sleep=self.allow_sleep)

        slot_methods = {s["method"] for s in meta.get("slots", [])}
        if method not in slot_methods:
            self._fail("UNLOCK_METHOD_MISSING", {"method": method, "attempt": True},
                       credential=None)
            raise UnlockFailed(f"{method} unlock is not configured on this vault")

        # Rebuild the ring without the data key: from_json only needs slots for
        # unwrapping, so pass a placeholder and replace it with the result.
        ring = Keyring.from_json(meta, b"\x00" * keyrings.DATA_KEY_LEN)
        try:
            data_key = ring.unlock(method, credential, totp_now=totp_now,
                                   run_verifier=run_verifier)
        except KeyringError:
            delay = self._fail("UNLOCK_FAIL", {"method": method}, credential)
            raise UnlockFailed(
                f"unlock failed: wrong {method} credential or the vault file was "
                f"modified (next attempt allowed in {delay:.0f}s)") from None

        ring.data_key = data_key
        try:
            pt = AESGCM(data_key).decrypt(header[35:47], ct + tag, header)
        except InvalidTag:
            delay = self._fail("PAYLOAD_TAG_FAIL", {"method": method}, credential)
            raise UnlockFailed("unlock failed: vault content failed authentication "
                               f"(next attempt allowed in {delay:.0f}s)") from None
        doc = json.loads(pt.decode("utf-8"))
        if doc.get("version") != 1:
            raise MultiVaultError("unsupported payload version")

        # Success: reset like every other counter, then persist an atomic write.
        pol.record_success()
        self._write(ring, lockout.new_state(), doc["entries"])
        self.audit_log().append("UNLOCK_OK", {
            "method": method,
            "kdf": keyrings.kdf_name(ring.get(method).kdf),
        })
        return Session(self, ring, doc.get("entries", []))

    def _fail(self, event: str, detail: dict, credential) -> float:
        meta, *_ = self._read()
        pol = lockout.LockoutPolicy(meta.get("lockout"), clock=self.clock,
                                    sleep=self.sleep)
        delay = pol.record_failure()
        # persist FIRST (restart must not lose the count), then log, then wait
        meta["lockout"] = pol.state
        self._persist_meta_only(meta, pol.state)
        self.audit_log().append(event, {
            "detail": detail,
            "failures": pol.failures,
            "delay_seconds": delay,
            "wall_clock": int(self.clock()),
        })
        try:
            pol.enforce(allow_sleep=self.allow_sleep)
        except lockout.LockedOut:
            pass
        return delay

    def _persist_meta_only(self, meta: dict, lockout_state: dict) -> None:
        """Rewrite only the lockout block; slots and payload stay byte-identical."""
        blob = self.path.read_bytes()
        jl = struct.unpack_from("<I", blob, 12)[0]
        meta = dict(meta)
        meta.pop("_header", None)
        kr = json.dumps(meta, sort_keys=True, separators=(",", ":")).encode("utf-8")
        pre = bytearray(blob[:keyrings.KEYRING_PREAMBLE])
        struct.pack_into("<I", pre, 12, len(kr))
        _atomic_write(self.path, bytes(pre) + kr + blob[keyrings.KEYRING_PREAMBLE + jl:])

    # --------------------------------------------------------- method mgmt
    def add_method(self, method: str, *, password: str, credential: str | bytes = "",
                   verifier: list[str] | str | None = None,
                   run_verifier=None) -> dict:
        """Add a slot. Requires the master password (re-authentication)."""
        sess = self.unlock("password", password)
        ring = sess.ring
        out: dict = {"method": method}
        if method == "password":
            raise MultiVaultError("a password method already exists")
        if method == "pin":
            ring.add_pin(str(credential))
        elif method == "totp":
            _, raw = ring.add_totp(str(credential) or None)
            out["secret_b32"] = keyrings.b32encode(raw)
            out["otpauth"] = keyrings.totp_provisioning_uri(
                raw, account=self.path.stem)
        elif method == "biometric":
            _, token = ring.add_biometric(verifier)
            out["verifier_token_hex"] = token.hex()
            out["note"] = keyrings.BIOMETRIC_NOTE
        else:
            raise MultiVaultError(f"unknown method {method!r}")
        self._write(ring, lockout.new_state(), sess.entries)
        self.audit_log().append("METHOD_ADDED", {
            "method": method,
            "kdf": keyrings.kdf_name(ring.get(method).kdf),
        })
        return out

    def remove_method(self, method: str, *, password: str) -> None:
        sess = self.unlock("password", password)
        sess.ring.remove(method)
        self._write(sess.ring, lockout.new_state(), sess.entries)
        self.audit_log().append("METHOD_REMOVED", {"method": method})

    # -------------------------------------------------------------- status
    def status(self) -> dict:
        meta, header, ct, tag = self._read()
        pol = lockout.LockoutPolicy(meta.get("lockout"), clock=self.clock)
        return {
            "format": meta.get("version"),
            "methods": [s["method"] for s in meta.get("slots", [])],
            "lockout": pol.describe(),
            "bytes": len(self.path.read_bytes()),
            "audit": self.audit_log().verify().__dict__,
        }

    # ------------------------------------------------------------- destroy
    def destroy(self, *, password: str, confirmation: str,
                allow_non_cvault: bool = False) -> dict:
        """EXPLICIT destroy: overwrite with random bytes, unlink, log.

        Refusals (all raise DestroyRefused, nothing is touched):
          * a path that is not an existing regular file
          * a directory or anything that resolves to a directory
          * a glob / wildcard-looking path (defence against shell expansion)
          * a symlink (never follow — could point anywhere)
          * a file whose magic is not CIVKEYR1 / CIPHERV1
          * a wrong master password
          * confirmation != "DESTROY" exactly
        """
        self._validate_destroy_target(None, allow_non_cvault=False)
        n_before = None
        if confirmation != "DESTROY":
            self.audit_log().append("DESTROY_REFUSED", {
                "reason": "confirmation not typed exactly",
            })
            raise DestroyRefused(
                "refusing to destroy: type DESTROY exactly to confirm")
        self.unlock("password", password)     # raises if wrong; also logs attempts
        # Re-validate after unlock because the file was just rewritten.
        self._validate_destroy_target(n_before, allow_non_cvault=allow_non_cvault)

        size = self.path.stat().st_size
        _shred(self.path, size)
        os.unlink(self.path)
        self.audit_log().append("DESTROY", {
            "path_name": self.path.name,
            "bytes_overwritten": size,
            "confirmation": "DESTROY",
        })
        return {"destroyed": True, "overwritten_bytes": size,
                "path_name": self.path.name}

    def _validate_destroy_target(self, _n, *, allow_non_cvault: bool) -> None:
        p = self.path
        raw = str(p)
        if any(ch in raw for ch in "*?[") or "\\*" in raw:
            raise DestroyRefused("refusing: wildcard in path — destroy takes one "
                                 "explicit file, never a glob")
        if not p.exists():
            raise DestroyRefused(f"refusing: no such file {p}")
        if p.is_symlink():
            raise DestroyRefused("refusing: path is a symlink (not followed)")
        if p.is_dir():
            raise DestroyRefused("refusing: path is a directory — destroy only "
                                 "takes a single vault file")
        if not p.is_file():
            raise DestroyRefused("refusing: path is not a regular file")
        try:
            head = p.read_bytes()[:8]
        except OSError as exc:
            raise DestroyRefused(f"refusing: cannot read {p}: {exc}") from exc
        ok = head in (keyrings.KEYRING_MAGIC, b"CIPHERV1")
        if not ok and not allow_non_cvault:
            raise DestroyRefused(
                "refusing: this file is not a CipherVault vault (magic mismatch)")


class Session:
    def __init__(self, vault: MultiVault, ring: Keyring, entries: list[dict]):
        self.vault = vault
        self.ring = ring
        self.entries = list(entries)

    def get(self, name: str) -> dict:
        for e in self.entries:
            if e.get("name") == name:
                return e
        raise MultiVaultError(f"no such entry: {name}")

    def add(self, name: str, *, password: str, username: str = "") -> None:
        self.entries = [e for e in self.entries if e.get("name") != name]
        self.entries.append({
            "name": name, "username": username, "password": password,
            "url": "", "notes": "",
            "updated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        })
        self.entries.sort(key=lambda e: str(e.get("name", "")).lower())
        self.vault._write(self.ring, lockout.new_state(), self.entries)
        self.vault.audit_log().append("ENTRY_ADDED", {"name": name})


# ------------------------------------------------------------------ shredding


def _shred(path: Path, size: int, *, passes: int = 1) -> None:
    """Overwrite with CSPRNG bytes, flush, fsync, then truncate to 0.

    Honest scope: on SSDs, copy-on-write filesystems and journalled storage the
    overwrite may not reach the physical blocks; on some media this is best
    effort only, and it is NOT claimed to make recovery impossible.
    """
    with open(path, "r+b", buffering=0) as f:
        written = 0
        chunk = 1 << 16
        while written < size:
            n = min(chunk, size - written)
            f.write(secrets.token_bytes(n))
            written += n
        f.flush()
        os.fsync(f.fileno())
    with open(path, "r+b", buffering=0) as f:
        f.truncate(0)
        f.flush()
        os.fsync(f.fileno())


def _atomic_write(path: Path, data: bytes) -> None:
    """<path>.tmp -> fsync -> os.replace, owner-only mode. SPEC §3."""
    path = Path(path)
    parent = path.parent if str(path.parent) else Path(".")
    parent.mkdir(parents=True, exist_ok=True)
    tmp = parent / (path.name + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(str(tmp), str(path))
    except BaseException:
        try:
            os.unlink(str(tmp))
        except OSError:
            pass
        raise
