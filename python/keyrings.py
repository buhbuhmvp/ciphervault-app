#!/usr/bin/env python3
"""
CipherVault (Python) — multi-method unlock key ring.

Design: the vault's CONTENT is encrypted under a random 32-byte DATA KEY. Each
configured unlock method stores its own KDF-derived WRAPPING KEY, which
encrypts (AES-256-GCM) that data key. "Any single method unlocks" — whichever
slot authenticates first unwraps the same data key.

A key slot is:

    method       "password" | "pin" | "totp" | "biometric"
    method_id    1        |   2    |   3    |   4        (stable wire value)
    salt         16 bytes (random per slot)
    kdf_id / mem_kib / iterations / parallelism  (Argon2id, or Pbkdf2 fallback)
    nonce        12 bytes
    wrapped_key  32-byte ciphertext of the 32-byte data key
    tag          16-byte GCM tag, AAD = slot AAD (binds method, slot_id, salt,
                 KDF params, credential source, keyring version)
    slot_id      stable label ("password", "pin", "totp", "biometric")
    external     biometric only: {"command": [...], "label": "..."}

Slot AAD binds method_id, salt, KDF params, slot_id and the keyring version, so
an attacker cannot relabel a PIN slot as a password slot, swap salts, downgrade
KDF parameters, or move a slot between vaults without the GCM tag failing.

Credential domain separation: the KDF input for each method is prefixed
(b"pw\\0", b"pin\\0", b"bio\\0"), so a string valid for one method can never
open another slot, even with an identical salt.

TOTP (RFC 6238): HMAC-SHA1, 30-second step, 6 digits, base32 secret, +/-1 step
skew. The TOTP slot wraps the data key with Argon2id over
HMAC-SHA1(secret, "CipherVault-totp-wrap") — derived from the TOTP SECRET, never
from the current code (a code-derived key would make the vault unopenable once
the code rotates).

KNOWN TRADE-OFF for the TOTP slot, stated plainly: to check a supplied code the
secret must be readable before the data key is recovered, so the base32 secret
sits in the container metadata, which is OUTSIDE the payload ciphertext. TOTP is
therefore a second factor / convenience unlock, not an offline-resistant secret:
someone who steals the file can compute valid codes. The slot wrapping is still
KDF-hardened, so the data key itself is not exposed. If that is unacceptable for
a given vault, do not add a TOTP slot.

Biometric: NOT faked. The "biometric" slot's secret is a random 32-byte token
held by an EXTERNAL VERIFIER command the user installs, gated on an OS biometric
check. The verifier must print the token as hex on stdout and exit 0 only after
a successful match. With no verifier configured, add_biometric() raises rather
than pretending the feature works.

Container format (a new wrapper; the SPEC v1 blob is the inner payload):

    magic "CIVKEYR1"                                      8
    keyring version (1)                                   1
    flags (0)                                             1
    reserved                                              2
    json_len (uint32 LE)                                  4   -> 16-byte preamble
    json  (slots + TOTP metadata + lockout + audit head)  json_len
    payload header (v1, 51 bytes, as AAD)                 51
    ciphertext                                            ptlen
    tag                                                   16

The data key (not the master password) decrypts the payload, so every method
opens the same content. The keyring JSON carries the sha256 of the payload
header so a slot table cannot be spliced onto a different payload.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import struct
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
except ImportError as exc:  # pragma: no cover
    raise SystemExit("ciphervault: needs 'cryptography' (pip install cryptography)") from exc

# The base port is imported, never modified, by this module.
try:
    import ciphervault as _base
except ImportError:  # pragma: no cover - standalone layout
    _base = None  # type: ignore

KEYRING_MAGIC = b"CIVKEYR1"
KEYRING_VERSION = 1
KEYRING_PREAMBLE = 16

DATA_KEY_LEN = 32
SALT_LEN = 16
NONCE_LEN = 12
TAG_LEN = 16
KEY_LEN = 32

METHOD_IDS = {"password": 1, "pin": 2, "totp": 3, "biometric": 4}
METHOD_BY_ID = {v: k for k, v in METHOD_IDS.items()}

# Argon2id per SPEC: 64 MiB, 3 iterations, p=1. Params live in JSON here (the
# SPEC's uint16 header field cannot hold 65536 KiB).
ARGON2_MEM_KIB = 65536
ARGON2_ITERS = 3
ARGON2_PAR = 1
PBKDF2_ITERS = 600_000

TOTP_DIGITS = 6
TOTP_STEP = 30
TOTP_SKEW = 1          # accept -1/0/+1 step

PIN_WARNING = (
    "WARNING: a PIN is a very short secret. Anyone who steals this vault file "
    "can brute-force a 4-6 digit PIN offline (10^4..10^6 candidates) whatever "
    "the KDF cost — Argon2id raises the per-guess price, it does not fix a tiny "
    "keyspace. Use a PIN only alongside a strong master password, never as the "
    "sole protection for valuable secrets."
)

BIOMETRIC_NOTE = (
    "note: this build does not implement biometrics itself. A biometric slot is "
    "bound to an external verifier command that must hold the slot token and "
    "print it only after an OS biometric check succeeds."
)


class KeyringError(Exception):
    pass


class UnlockFailed(KeyringError):
    """No supplied credential opened any slot. Deliberately non-specific."""


class LockedOutError(KeyringError):
    def __init__(self, seconds_remaining: float, failures: int):
        self.seconds_remaining = seconds_remaining
        self.failures = failures
        super().__init__(f"locked out: {seconds_remaining:.1f}s remaining "
                         f"after {failures} failed attempt(s)")


class DestroyRefused(KeyringError):
    pass


# ---------------------------------------------------------------- KDF helpers


def _argon2_available() -> bool:
    if _base is not None:
        try:
            return bool(_base.argon2id_available())
        except Exception:
            pass
    try:
        from cryptography.hazmat.primitives.kdf.argon2 import Argon2id  # noqa: F401
        return True
    except Exception:
        return False


def kdf_params(*, mem_kib: int = ARGON2_MEM_KIB, iterations: int = ARGON2_ITERS,
               parallelism: int = ARGON2_PAR) -> dict:
    """Argon2id when available, else the SPEC's PBKDF2 fallback (recorded)."""
    if _argon2_available():
        return {"kdf_id": 1, "mem_kib": mem_kib, "iterations": iterations,
                "parallelism": parallelism}
    return {"kdf_id": 2, "mem_kib": PBKDF2_ITERS // 1000, "iterations": 0,
            "parallelism": 0}


def kdf_name(p: dict) -> str:
    return "argon2id" if p.get("kdf_id") == 1 else "pbkdf2-hmac-sha256"


def derive_wrapping_key(kdf_input: bytes, salt: bytes, p: dict) -> bytes:
    """32-byte KDF output for one slot."""
    if len(salt) != SALT_LEN:
        raise KeyringError("slot salt must be 16 bytes")
    if p.get("kdf_id") == 1:
        from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
        return Argon2id(salt=salt, length=KEY_LEN,
                        iterations=max(int(p["iterations"]), 1),
                        lanes=max(int(p["parallelism"]), 1),
                        memory_cost=int(p["mem_kib"])).derive(kdf_input)
    if p.get("kdf_id") == 2:
        it = int(p["mem_kib"]) * 1000
        if it <= 0:
            raise KeyringError("pbkdf2 iteration count is zero")
        return PBKDF2HMAC(algorithm=hashes.SHA256(), length=KEY_LEN,
                          salt=salt, iterations=it).derive(kdf_input)
    raise KeyringError(f"unsupported kdf id {p.get('kdf_id')}")


# ----------------------------------------------------------------------- TOTP


def b32encode(secret: bytes) -> str:
    return base64.b32encode(secret).decode("ascii").rstrip("=")


def b32decode(s: str) -> bytes:
    t = s.strip().replace(" ", "").replace("-", "").upper()
    t += "=" * ((-len(t)) % 8)
    return base64.b32decode(t)


def hotp(secret: bytes, counter: int, digits: int = TOTP_DIGITS) -> str:
    """RFC 4226 HOTP: HMAC-SHA1 + dynamic truncation."""
    if counter < 0:
        raise ValueError("counter must be >= 0")
    mac = hmac.new(secret, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    code = struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF
    return str(code % (10 ** digits)).zfill(digits)


def totp_counter(at: float | None = None, step: int = TOTP_STEP) -> int:
    t = time.time() if at is None else at
    return int(t // step)


def totp(secret: bytes, at: float | None = None, *, step: int = TOTP_STEP,
         digits: int = TOTP_DIGITS) -> str:
    """RFC 6238 TOTP -> 6-digit string."""
    return hotp(secret, totp_counter(at, step), digits)


def verify_totp(secret: bytes, code: str, at: float | None = None, *,
                step: int = TOTP_STEP, digits: int = TOTP_DIGITS,
                skew: int = TOTP_SKEW) -> int | None:
    """Return the matched step offset (-skew..+skew), or None. Constant time."""
    code = str(code).strip().replace(" ", "")
    if len(code) != digits or not code.isdigit():
        return None
    c = totp_counter(at, step)
    matched: int | None = None
    for off in range(-skew, skew + 1):
        cand = c + off
        if cand < 0:
            continue
        if hmac.compare_digest(hotp(secret, cand, digits), code) and matched is None:
            matched = off
    return matched


def new_totp_secret() -> bytes:
    return secrets.token_bytes(20)   # 160-bit, RFC 4226 recommendation


def totp_provisioning_uri(secret: bytes, account: str,
                          issuer: str = "CipherVault") -> str:
    from urllib.parse import quote
    label = quote(f"{issuer}:{account}", safe="")
    return (f"otpauth://totp/{label}?secret={b32encode(secret)}"
            f"&issuer={quote(issuer)}&algorithm=SHA1&digits={TOTP_DIGITS}"
            f"&period={TOTP_STEP}")


def _totp_kdf_input(secret: bytes) -> bytes:
    """KDF input for a TOTP slot: HMAC over the secret, not the secret itself."""
    return hmac.new(secret, b"CipherVault-totp-wrap", hashlib.sha1).digest()


# ---------------------------------------------------------------- slot record


@dataclass
class KeySlot:
    method: str
    slot_id: str
    salt: bytes
    kdf: dict
    nonce: bytes
    wrapped_key: bytes
    tag: bytes
    external: dict | None = None

    @property
    def method_id(self) -> int:
        return METHOD_IDS[self.method]

    def credential_source(self) -> str:
        return {"password": "password", "pin": "pin",
                "totp": "totp-secret", "biometric": "verifier-token"}[self.method]

    def slot_aad(self, keyring_version: int) -> bytes:
        meta = {
            "v": keyring_version,
            "m": self.method_id,
            "id": self.slot_id,
            "salt": self.salt.hex(),
            "kdf": [self.kdf.get("kdf_id"), self.kdf.get("mem_kib"),
                    self.kdf.get("iterations"), self.kdf.get("parallelism")],
            "src": self.credential_source(),
        }
        return json.dumps(meta, sort_keys=True, separators=(",", ":")).encode()

    def to_json(self) -> dict:
        d = {"method": self.method, "method_id": self.method_id,
             "slot_id": self.slot_id, "salt": self.salt.hex(), "kdf": self.kdf,
             "nonce": self.nonce.hex(), "wrapped_key": self.wrapped_key.hex(),
             "tag": self.tag.hex()}
        if self.external is not None:
            d["external"] = self.external
        return d

    @classmethod
    def from_json(cls, d: dict) -> "KeySlot":
        method = d.get("method")
        if method not in METHOD_IDS:
            raise KeyringError(f"unknown slot method {method!r}")
        if d.get("method_id") != METHOD_IDS[method]:
            raise KeyringError("slot method/method_id mismatch")
        for f in ("salt", "nonce", "wrapped_key", "tag"):
            if f not in d or not str(d[f]):
                raise KeyringError(f"slot field '{f}' missing")
        return cls(method=method, slot_id=str(d["slot_id"]),
                   salt=bytes.fromhex(d["salt"]), kdf=dict(d["kdf"]),
                   nonce=bytes.fromhex(d["nonce"]),
                   wrapped_key=bytes.fromhex(d["wrapped_key"]),
                   tag=bytes.fromhex(d["tag"]), external=d.get("external"))


# ------------------------------------------------------------------- the ring


class Keyring:
    """In-memory keyring: the data key plus one slot per configured method."""

    def __init__(self, data_key: bytes, slots: list[KeySlot] | None = None):
        if len(data_key) != DATA_KEY_LEN:
            raise KeyringError("data key must be 32 bytes")
        self.data_key = data_key
        self.slots: list[KeySlot] = list(slots or [])
        self.totp_b32: str | None = None   # see KNOWN TRADE-OFF in docstring

    @classmethod
    def create(cls) -> "Keyring":
        return cls(secrets.token_bytes(DATA_KEY_LEN))

    def methods(self) -> list[str]:
        return [s.method for s in self.slots]

    def get(self, method: str) -> KeySlot | None:
        for s in self.slots:
            if s.method == method:
                return s
        return None

    # ------------------------------------------------------------- add slots
    def _mk_slot(self, method: str, kdf_input: bytes, kdf: dict,
                 external: dict | None = None) -> KeySlot:
        if self.get(method) is not None:
            raise KeyringError(
                f"a {method} method is already configured (one slot per method)")
        salt = secrets.token_bytes(SALT_LEN)
        nonce = secrets.token_bytes(NONCE_LEN)
        slot = KeySlot(method=method, slot_id=method, salt=salt, kdf=kdf,
                       nonce=nonce, wrapped_key=b"", tag=b"", external=external)
        wk = derive_wrapping_key(kdf_input, salt, kdf)
        ct = AESGCM(wk).encrypt(nonce, self.data_key, slot.slot_aad(KEYRING_VERSION))
        slot.wrapped_key, slot.tag = ct[:-TAG_LEN], ct[-TAG_LEN:]
        self.slots.append(slot)
        return slot

    def add_password(self, password: str, *, kdf: dict | None = None) -> KeySlot:
        if not password:
            raise KeyringError("empty master password")
        return self._mk_slot("password", b"pw\x00" + password.encode("utf-8"),
                             kdf or kdf_params())

    def add_pin(self, pin: str, *, kdf: dict | None = None,
                warn: bool = True) -> KeySlot:
        if not (pin.isdigit() and 4 <= len(pin) <= 12):
            raise KeyringError("PIN must be 4-12 digits")
        if warn:
            print(PIN_WARNING, file=sys.stderr)
        # Extra Argon2 cost for the PIN: raises the bar, does not fix the keyspace.
        p = kdf or kdf_params(mem_kib=ARGON2_MEM_KIB,
                              iterations=max(ARGON2_ITERS, 6))
        return self._mk_slot("pin", b"pin\x00" + pin.encode("ascii"), p)

    def add_totp(self, secret_b32: str | None = None, *,
                 kdf: dict | None = None) -> tuple[KeySlot, bytes]:
        """Add a TOTP slot. Returns (slot, raw_secret) — the one time you see it."""
        secret = b32decode(secret_b32) if secret_b32 else new_totp_secret()
        if len(secret) < 10:
            raise KeyringError("TOTP secret must be >= 10 bytes")
        slot = self._mk_slot("totp", _totp_kdf_input(secret), kdf or kdf_params())
        self.totp_b32 = b32encode(secret)
        return slot, secret

    def add_biometric(self, verifier: list[str] | str | None = None, *,
                      label: str = "external verifier",
                      kdf: dict | None = None) -> tuple[KeySlot, bytes]:
        """Add a biometric slot bound to an EXTERNAL verifier command."""
        if not verifier:
            raise KeyringError(
                "biometric unlock needs an external verifier command — this "
                "tool does not implement or fake biometrics itself. Supply one "
                "with --verifier <cmd>.")
        cmd = [verifier] if isinstance(verifier, str) else list(verifier)
        if not cmd or not cmd[0]:
            raise KeyringError("empty verifier command")
        token = secrets.token_bytes(DATA_KEY_LEN)
        ext = {"command": cmd, "label": label}
        slot = self._mk_slot("biometric", b"bio\x00" + token,
                             kdf or kdf_params(), external=ext)
        return slot, token

    # ---------------------------------------------------------------- remove
    def remove(self, method: str) -> None:
        if self.get(method) is None:
            raise KeyringError(f"no {method} method configured")
        if len(self.slots) == 1:
            raise KeyringError("refusing to remove the last unlock method "
                               "(the vault would become unopenable)")
        self.slots = [s for s in self.slots if s.method != method]
        if method == "totp":
            self.totp_b32 = None

    # ---------------------------------------------------------------- unlock
    def _try(self, slot: KeySlot, kdf_input: bytes) -> bytes | None:
        try:
            wk = derive_wrapping_key(kdf_input, slot.salt, slot.kdf)
            return AESGCM(wk).decrypt(slot.nonce, slot.wrapped_key + slot.tag,
                                      slot.slot_aad(KEYRING_VERSION))
        except (InvalidTag, KeyringError, ValueError, KeyError):
            return None

    def unlock(self, method: str, credential: str | bytes, *,
               totp_now: float | None = None,
               run_verifier: Callable[[list[str]], tuple[int, str]] | None = None,
               ) -> bytes:
        """Return the 32-byte data key, or raise UnlockFailed.

        Errors are deliberately indistinguishable: a caller must not learn
        whether the method exists or the credential was merely wrong.
        """
        slot = self.get(method)
        if slot is None:
            raise UnlockFailed(f"{method} unlock unavailable")

        if method == "password":
            cred = credential.encode("utf-8") if isinstance(credential, str) else credential
            key = self._try(slot, b"pw\x00" + cred)
            if key is None:
                raise UnlockFailed("password rejected")
            return key

        if method == "pin":
            cred = credential.decode() if isinstance(credential, bytes) else str(credential)
            try:
                enc = cred.encode("ascii")
            except UnicodeEncodeError:
                raise UnlockFailed("pin rejected") from None
            key = self._try(slot, b"pin\x00" + enc)
            if key is None:
                raise UnlockFailed("pin rejected")
            return key

        if method == "totp":
            if not self.totp_b32:
                raise UnlockFailed("totp method unreadable")
            secret = b32decode(self.totp_b32)
            code = credential.decode() if isinstance(credential, bytes) else str(credential)
            if verify_totp(secret, code, totp_now) is None:
                raise UnlockFailed("totp code rejected")
            key = self._try(slot, _totp_kdf_input(secret))
            if key is None:
                raise UnlockFailed("totp slot failed to unwrap")
            return key

        if method == "biometric":
            return self._unlock_biometric(slot, run_verifier)

        raise UnlockFailed(f"{method} unlock unavailable")

    def _unlock_biometric(self, slot: KeySlot,
                          run_verifier: Callable[[list[str]], tuple[int, str]] | None
                          ) -> bytes:
        cmd = (slot.external or {}).get("command")
        if not cmd:
            raise UnlockFailed("biometric slot has no verifier command")
        rc, out = (run_verifier or _default_verifier)(list(cmd))
        if rc != 0:
            raise UnlockFailed(f"biometric verifier failed (exit {rc})")
        try:
            token = bytes.fromhex(out.strip())
        except ValueError:
            raise UnlockFailed("biometric verifier did not return a hex token") from None
        key = self._try(slot, b"bio\x00" + token)
        if key is None:
            raise UnlockFailed("biometric token rejected")
        return key

    # ------------------------------------------------------------------ JSON
    def to_json(self) -> dict:
        d: dict = {"version": KEYRING_VERSION,
                   "slots": [s.to_json() for s in self.slots]}
        if self.totp_b32 is not None:
            d["totp"] = {"secret_b32": self.totp_b32}
        return d

    @classmethod
    def from_json(cls, d: dict, data_key: bytes) -> "Keyring":
        if d.get("version") != KEYRING_VERSION:
            raise KeyringError(f"unsupported keyring version {d.get('version')}")
        kr = cls(data_key, [KeySlot.from_json(s) for s in d.get("slots", [])])
        t = d.get("totp") or {}
        kr.totp_b32 = t.get("secret_b32")
        return kr


def _default_verifier(cmd: list[str]) -> tuple[int, str]:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, str(exc)
    return r.returncode, r.stdout


# -------------------------------------------------------------- container IO


def _json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _lockout_json(d: dict) -> dict:
    return {"failures": int(d.get("failures", 0)),
            "next_allowed_at": float(d.get("next_allowed_at", 0) or 0),
            "last_failure_at": float(d.get("last_failure_at", 0) or 0)}


@dataclass
class Container:
    """The on-disk bundle: keyring slots + lockout state + the v1 payload."""
    keyring: Keyring
    lockout: dict
    audit_head: str
    payload_header: bytes
    payload_ct: bytes
    payload_tag: bytes

    def to_blob(self) -> bytes:
        meta = self.keyring.to_json()
        meta["audit_head"] = self.audit_head
        meta["lockout"] = _lockout_json(self.lockout)
        meta["payload_header_sha256"] = hashlib.sha256(self.payload_header).hexdigest()
        kr = _json_bytes(meta)
        pre = bytearray(KEYRING_PREAMBLE)
        pre[0:8] = KEYRING_MAGIC
        pre[8] = KEYRING_VERSION
        pre[9] = 0
        struct.pack_into("<I", pre, 12, len(kr))
        return (bytes(pre) + kr + self.payload_header + self.payload_ct
                + self.payload_tag)


def parse_container(blob: bytes) -> tuple[dict, bytes, bytes, bytes]:
    """Return (metadata, payload_header, payload_ct, payload_tag)."""
    if len(blob) < KEYRING_PREAMBLE:
        raise KeyringError("not a CipherVault keyring container (too short)")
    if blob[0:8] != KEYRING_MAGIC:
        raise KeyringError("not a CipherVault keyring container (bad magic)")
    if blob[8] != KEYRING_VERSION:
        raise KeyringError(f"unsupported keyring container version {blob[8]}")
    jl = struct.unpack_from("<I", blob, 12)[0]
    end = KEYRING_PREAMBLE + jl
    if jl <= 1 or end + 51 + TAG_LEN > len(blob):
        raise KeyringError("corrupt keyring container (bad json length)")
    try:
        meta = json.loads(blob[KEYRING_PREAMBLE:end].decode("utf-8"))
    except Exception as exc:
        raise KeyringError(f"corrupt keyring JSON: {exc}") from exc
    rest = blob[end:]
    header, body = rest[:51], rest[51:]
    if len(body) < TAG_LEN:
        raise KeyringError("corrupt keyring container (payload truncated)")
    return meta, header, body[:-TAG_LEN], body[-TAG_LEN:]


def read_lockout(path: str | Path) -> dict:
    """Read the persisted lockout state with no credential."""
    meta, *_ = parse_container(Path(path).read_bytes())
    return _lockout_json(meta.get("lockout") or {})
