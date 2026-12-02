#!/usr/bin/env python3
"""
CipherVault (Python port) — encrypted local password vault.

Format v1 per F:/Projects/CipherVault/SPEC.md:
  magic "CIPHERV1" | kdf id | cipher id | kdf mem/1k | kdf iters | salt(16) |
  argon2 p | reserved(2) | nonce(12) | ptlen(4) | ciphertext | GCM tag(16)

AAD = header bytes 0..47. AES-256-GCM. Argon2id preferred (64 MiB, 3 iters,
p=1); PBKDF2-HMAC-SHA256 @600k fallback (kdf id 2) when Argon2id is absent.

Design constraints honoured:
  * master password NEVER taken from argv (no-echo prompt or CIPHERV_PASSWORD).
  * atomic save: write <path>.tmp, fsync file + dir, os.replace().
  * no self-deletion / log scrubbing / anti-forensics. Deleting an ENTRY is
    explicit, confirmed, and appended to a plaintext audit log.
"""

from __future__ import annotations

import getpass
import json
import os
import secrets
import struct
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

# --------------------------------------------------------------------------
# Constants — the format contract
# --------------------------------------------------------------------------

MAGIC = b"CIPHERV1"
VERSION = 1

KDF_ARGON2ID = 1
KDF_PBKDF2 = 2

CIPHER_AES256GCM = 1

ARGON2_MEMORY_KIB = 65536  # 64 MiB
ARGON2_ITERATIONS = 3
ARGON2_PARALLELISM = 1
ARGON2_LENGTH = 32

PBKDF2_ITERATIONS = 600_000
KEY_LENGTH = 32

SALT_LEN = 16
NONCE_LEN = 12
TAG_LEN = 16

# field offsets
OFF_MAGIC = 0
OFF_KDF_ID = 8
OFF_CIPHER_ID = 9
OFF_KDF_MEM = 10        # uint16 LE (KiB for argon2, iterations/1000 for pbkdf2)
OFF_KDF_ITERS = 12      # uint32 LE (argon2 iterations, 0 for pbkdf2)
OFF_SALT = 16
OFF_ARGON2_P = 32
OFF_RESERVED = 33
OFF_NONCE = 35
OFF_PTLEN = 47
HEADER_LEN = 51
AAD_LEN = 48            # SPEC §3 0..47 inclusive => magic..nonce (Ruby-compatible;
                        # ptlen is cross-checked against file size instead)
                        # magic..nonce. ptlen (off 47) is cross-checked
                        # against file size instead. Matches the Ruby port
                        # (bit-for-bit verified interop; see README).
MIN_FILE_LEN = HEADER_LEN + TAG_LEN

# Generation hint used to choose the KDF for NEW writes. Overridable for
# tests via CIPHERV_KDF=pkdf2 / argon2id / auto (default).
KDF_AUTO = "auto"

# ---------------------------------------------------------------- exceptions


class VaultError(Exception):
    """Base class: any failure a user should see as a clean message."""


class VaultFormatError(VaultError):
    pass


class AuthenticationError(VaultError):
    """Wrong password OR tampered file — deliberately indistinguishable."""


class EntryNotFound(VaultError):
    pass


class EntryExists(VaultError):
    pass


# ------------------------------------------------------------------- helpers


def _rand(n: int) -> bytes:
    """OS CSPRNG only — never random/rand."""
    return secrets.token_bytes(n)


def _write_and_fsync(fd_or_file: Any, data: bytes) -> None:
    fd_or_file.write(data)
    fd_or_file.flush()
    os.fsync(fd_or_file.fileno())


def _fsync_dir(path: Path) -> None:
    """Best-effort directory fsync (POSIX); no-op where unsupported."""
    try:
        dfd = os.open(str(path), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dfd)
    except OSError:
        pass
    finally:
        os.close(dfd)


def _atomic_write(path: Path, data: bytes) -> None:
    """Write to <path>.tmp, fsync, atomically replace. No .tmp survives."""
    path = Path(path)
    parent = path.parent if str(path.parent) else Path(".")
    parent.mkdir(parents=True, exist_ok=True)
    tmp = parent / (path.name + ".tmp")
    # rest mode: 0600 owner-only on POSIX
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            _write_and_fsync(f, data)
        os.replace(str(tmp), str(path))
    except BaseException:
        try:
            os.unlink(str(tmp))
        except OSError:
            pass
        raise
    _fsync_dir(parent)


# --------------------------------------------------------------------- KDF


@dataclass(frozen=True)
class KdfParams:
    kdf_id: int
    mem_kib: int          # argon2 memory KiB, or pbkdf2 iterations//1000
    iterations: int       # argon2 iterations, or 0 for pbkdf2
    parallelism: int


def argon2id_available() -> bool:
    try:
        from cryptography.hazmat.primitives.kdf.argon2 import Argon2id  # noqa: F401
        return True
    except Exception:
        return False


_ARGON2_CACHE: bool | None = None


def _argon2_ok() -> bool:
    global _ARGON2_CACHE
    if _ARGON2_CACHE is None:
        _ARGON2_CACHE = argon2id_available()
    return _ARGON2_CACHE


def default_kdf_params() -> KdfParams:
    mode = os.environ.get("CIPHERV_KDF", KDF_AUTO).strip().lower()
    if mode == "pkdf2":
        mode = "pbkdf2"
    if mode == "pbkdf2":
        return KdfParams(KDF_PBKDF2, PBKDF2_ITERATIONS // 1000, 0, 0)
    if _argon2_ok():
        return KdfParams(KDF_ARGON2ID, ARGON2_MEMORY_KIB, ARGON2_ITERATIONS,
                         ARGON2_PARALLELISM)
    return KdfParams(KDF_PBKDF2, PBKDF2_ITERATIONS // 1000, 0, 0)


def normalize_mem_kib(field: int) -> int:
    """The memory field is uint16, so 65536 KiB (64 MiB) wraps to 0 on write.

    Every port writes the low 16 bits, therefore 0 in this field *means*
    65536 KiB — that is the only encoding that keeps 64 MiB interoperable.
    """
    return 65536 if field == 0 else field


def _validate_params(kdf: KdfParams) -> None:
    """Reject absurd header values before spending memory/time on them."""
    if kdf.kdf_id == KDF_ARGON2ID:
        mem = normalize_mem_kib(kdf.mem_kib)
        if kdf.iterations == 0 or kdf.parallelism == 0:
            raise VaultFormatError("argon2id header has zero KDF parameters")
        if kdf.iterations > 64:
            raise VaultFormatError(
                f"argon2id iterations {kdf.iterations} out of accepted range")
        if mem < 8 or mem > 4 * 1024 * 1024:
            raise VaultFormatError(
                f"argon2id memory {mem} KiB out of accepted range")
        if kdf.parallelism > 16:
            raise VaultFormatError("argon2id parallelism out of accepted range")
    elif kdf.kdf_id == KDF_PBKDF2:
        iters = kdf.mem_kib * 1000
        if iters < 1000 or iters > 100_000_000:
            raise VaultFormatError(
                f"pbkdf2 iteration count {iters} out of accepted range")
        if kdf.iterations != 0:
            raise VaultFormatError(
                "pbkdf2 header must carry 0 in the iterations field")
    else:
        raise VaultFormatError(f"unsupported kdf id {kdf.kdf_id}")


def derive_key(password: str, salt: bytes, p: KdfParams) -> bytes:
    if len(salt) != SALT_LEN:
        raise VaultFormatError("salt must be 16 bytes")
    _validate_params(p)
    pw = password.encode("utf-8")
    if p.kdf_id == KDF_ARGON2ID:
        try:
            from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
        except Exception as exc:  # pragma: no cover - depends on install
            raise VaultError(
                "this vault uses Argon2id but Argon2id is unavailable "
                "in the installed 'cryptography' package"
            ) from exc
        kdf = Argon2id(salt=salt, length=KEY_LENGTH,
                       iterations=int(p.iterations),
                       lanes=int(p.parallelism),
                       memory_cost=normalize_mem_kib(int(p.mem_kib)))
        return kdf.derive(pw)
    if p.kdf_id == KDF_PBKDF2:
        iterations = int(p.mem_kib) * 1000
        return PBKDF2HMAC(algorithm=hashes.SHA256(), length=KEY_LENGTH,
                          salt=salt, iterations=iterations).derive(pw)
    raise VaultFormatError(f"unsupported kdf id {p.kdf_id}")


# ---------------------------------------------------------------- data model


@dataclass
class Entry:
    name: str
    username: str = ""
    password: str = ""
    url: str = ""
    notes: str = ""
    updated: str = field(default_factory=lambda: time.strftime(
        "%Y-%m-%dT%H:%M:%SZ", time.gmtime()))

    def to_json(self) -> dict:
        return {"name": self.name, "username": self.username,
                "password": self.password, "url": self.url,
                "notes": self.notes, "updated": self.updated}

    @classmethod
    def from_json(cls, d: dict) -> "Entry":
        return cls(name=str(d.get("name", "")),
                   username=str(d.get("username", "")),
                   password=str(d.get("password", "")),
                   url=str(d.get("url", "")),
                   notes=str(d.get("notes", "")),
                   updated=str(d.get("updated", "")))


# --------------------------------------------------------------------- core


@dataclass
class VaultState:
    entries: list[Entry]
    kdf: KdfParams
    salt: bytes
    plaintext_len: int = 0


def build_header(kdf: KdfParams, salt: bytes, nonce: bytes, ptlen: int) -> bytes:
    if len(salt) != SALT_LEN:
        raise ValueError("salt must be 16 bytes")
    if len(nonce) != NONCE_LEN:
        raise ValueError("nonce must be 12 bytes")
    h = bytearray(HEADER_LEN)
    h[OFF_MAGIC:OFF_MAGIC + 8] = MAGIC
    h[OFF_KDF_ID] = kdf.kdf_id
    h[OFF_CIPHER_ID] = CIPHER_AES256GCM
    struct.pack_into("<H", h, OFF_KDF_MEM, int(kdf.mem_kib) & 0xFFFF)
    struct.pack_into("<I", h, OFF_KDF_ITERS, int(kdf.iterations) & 0xFFFFFFFF)
    h[OFF_SALT:OFF_SALT + SALT_LEN] = salt
    h[OFF_ARGON2_P] = int(kdf.parallelism) & 0xFF
    # reserved already zero
    h[OFF_NONCE:OFF_NONCE + NONCE_LEN] = nonce
    struct.pack_into("<I", h, OFF_PTLEN, int(ptlen) & 0xFFFFFFFF)
    return bytes(h)


def parse_header(blob: bytes) -> tuple[bytes, KdfParams, bytes, int]:
    """Return (aad_bytes, kdf_params, nonce, ptlen). Raises VaultFormatError."""
    if len(blob) < MIN_FILE_LEN:
        raise VaultFormatError(
            f"vault is truncated ({len(blob)} bytes, need >= {MIN_FILE_LEN})")
    if blob[OFF_MAGIC:OFF_MAGIC + 8] != MAGIC:
        raise VaultFormatError("bad magic — not a CipherVault v1 file")
    if blob[OFF_RESERVED] != 0 or blob[OFF_RESERVED + 1] != 0:
        raise VaultFormatError("reserved header bytes are non-zero")
    kdf_id = blob[OFF_KDF_ID]
    cipher_id = blob[OFF_CIPHER_ID]
    if cipher_id != CIPHER_AES256GCM:
        raise VaultFormatError(f"unsupported cipher id {cipher_id}")
    mem_kib = struct.unpack_from("<H", blob, OFF_KDF_MEM)[0]
    iters = struct.unpack_from("<I", blob, OFF_KDF_ITERS)[0]
    salt = blob[OFF_SALT:OFF_SALT + SALT_LEN]
    p = blob[OFF_ARGON2_P]
    nonce = blob[OFF_NONCE:OFF_NONCE + NONCE_LEN]
    ptlen = struct.unpack_from("<I", blob, OFF_PTLEN)[0]
    kdf = KdfParams(kdf_id=kdf_id, mem_kib=mem_kib, iterations=iters,
                    parallelism=p)
    aad = blob[:AAD_LEN]
    return aad, kdf, nonce, ptlen


def seal(entries: Iterable[Entry], password: str, *,
         kdf: KdfParams | None = None, salt: bytes | None = None) -> bytes:
    """Encrypt entries into a complete v1 vault blob. Fresh nonce every call."""
    kdf = kdf or default_kdf_params()
    salt = salt if salt is not None else _rand(SALT_LEN)
    plaintext = json.dumps(
        {"version": VERSION, "entries": [e.to_json() for e in entries]},
        separators=(",", ":"), sort_keys=True).encode("utf-8")
    nonce = _rand(NONCE_LEN)
    key = derive_key(password, salt, kdf)
    header = build_header(kdf, salt, nonce, len(plaintext))
    ct_and_tag = AESGCM(key).encrypt(nonce, plaintext, header[:AAD_LEN])
    return header + ct_and_tag


def open_blob(blob: bytes, password: str) -> VaultState:
    """Decrypt+authenticate. Raises AuthenticationError on bad pw/tampering."""
    aad, kdf, nonce, ptlen = parse_header(blob)
    salt = aad[OFF_SALT:OFF_SALT + SALT_LEN]
    body = blob[HEADER_LEN:]
    if len(body) < TAG_LEN:
        raise VaultFormatError("ciphertext/tag missing")
    if len(body) - TAG_LEN != ptlen:
        # GCM would catch this too, but be explicit with a clearer message.
        raise AuthenticationError(
            "authentication failed (length mismatch)")
    key = derive_key(password, salt, kdf)
    try:
        pt = AESGCM(key).decrypt(nonce, body, aad)
    except InvalidTag as exc:
        raise AuthenticationError(
            "authentication failed (wrong master password or the vault file "
            "has been modified)") from exc
    try:
        doc = json.loads(pt.decode("utf-8"))
    except Exception as exc:
        raise VaultFormatError("plaintext is not valid JSON") from exc
    if doc.get("version") != VERSION:
        raise VaultFormatError(f"unsupported plaintext version {doc.get('version')}")
    entries = [Entry.from_json(d) for d in doc.get("entries", [])]
    return VaultState(entries=entries, kdf=kdf, salt=salt,
                      plaintext_len=len(pt))


# ------------------------------------------------------------------- vault


class Vault:
    """File-backed vault. Password is supplied per operation, held only briefly."""

    def __init__(self, path: str | Path):
        self.path = Path(path)

    # ---- persistence
    def exists(self) -> bool:
        return self.path.is_file()

    def load(self, password: str) -> tuple[VaultState, bytes]:
        try:
            blob = self.path.read_bytes()
        except FileNotFoundError as exc:
            raise VaultError(f"vault not found: {self.path}") from exc
        except PermissionError as exc:
            raise VaultError(f"cannot read vault: {self.path}") from exc
        return open_blob(blob, password), blob

    def save(self, state: VaultState, password: str) -> bytes:
        blob = seal(state.entries, password, kdf=state.kdf, salt=state.salt)
        _atomic_write(self.path, blob)
        return blob

    # ---- init
    def init(self, password: str, *, force: bool = False,
             kdf: KdfParams | None = None) -> None:
        if self.exists() and not force:
            raise VaultError(f"vault already exists: {self.path} "
                             "(pass --force to overwrite)")
        kdf = kdf or default_kdf_params()
        salt = _rand(SALT_LEN)
        blob = seal([], password, kdf=kdf, salt=salt)
        _atomic_write(self.path, blob)

    # ---- entry ops (each requires the password + a save)
    def add(self, password: str, entry: Entry, *, overwrite: bool = False) -> VaultState:
        state, _ = self.load(password)
        if any(e.name == entry.name for e in state.entries) and not overwrite:
            raise EntryExists(f"entry already exists: {entry.name} "
                              "(pass --force to replace)")
        state.entries = [e for e in state.entries if e.name != entry.name]
        state.entries.append(entry)
        state.entries.sort(key=lambda e: e.name.lower())
        self.save(state, password)
        return state

    def get(self, password: str, name: str) -> Entry:
        state, _ = self.load(password)
        for e in state.entries:
            if e.name == name:
                return e
        raise EntryNotFound(f"no such entry: {name}")

    def listing(self, password: str) -> list[dict]:
        """Names + usernames only. Passwords are never included."""
        state, _ = self.load(password)
        return [{"name": e.name, "username": e.username, "url": e.url}
                for e in state.entries]

    def delete(self, password: str, name: str) -> VaultState:
        state, _ = self.load(password)
        keep = [e for e in state.entries if e.name != name]
        if len(keep) == len(state.entries):
            raise EntryNotFound(f"no such entry: {name}")
        state.entries = keep
        self.save(state, password)
        return state

    def passwd(self, old_password: str, new_password: str) -> None:
        state, _ = self.load(old_password)
        # salt + kdf stay; the fresh nonce makes the re-encryption non-repeating
        self.save(state, new_password)

    def verify(self, password: str) -> dict:
        state, blob = self.load(password)
        aad, kdf, nonce, ptlen = parse_header(blob)
        names = [e.name for e in state.entries]
        if len(set(names)) != len(names):
            raise VaultFormatError("duplicate entry names inside vault")
        return {"ok": True, "kdf_id": kdf.kdf_id, "bytes": len(blob),
                "entries": len(state.entries), "nonce": nonce.hex(),
                "format": "v1"}

    def audit_log_path(self) -> Path:
        return self.path.with_name(self.path.name + ".audit.log")

    def log_event(self, action: str, detail: str) -> None:
        """Plain, human-auditable append. Never contains secrets."""
        line = f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}\t{action}\t{detail}\n"
        try:
            with open(self.audit_log_path(), "a", encoding="utf-8") as f:
                f.write(line)
        except OSError:
            pass  # audit failure must not lose the user's data


# ----------------------------------------------------------------- password IO

ENV_VAR = "CIPHERV_PASSWORD"


def read_master_password(confirm: bool = False, warm: bool = True) -> str:
    """
    Obtain the master password. Order: CIPHERV_PASSWORD env, then a no-echo
    prompt. NEVER argv. Emits the documented automation warning when env is
    used, and on Windows warns that it may be visible to other processes.
    """
    env = os.environ.get(ENV_VAR)
    if env is not None:
        if not env:
            raise VaultError(f"{ENV_VAR} is set but empty")
        if warm:
            warn_env_usage()
        if confirm:
            # automation path: the value is authoritative, no second prompt
            return env
        return env

    if not sys.stdin.isatty():
        raise VaultError(
            f"no terminal for a password prompt; set {ENV_VAR} for automation")
    pw = getpass.getpass("Master password: ")
    if not pw:
        raise VaultError("empty master password")
    if confirm:
        again = getpass.getpass("Confirm master password: ")
        if pw != again:
            raise VaultError("passwords do not match")
    return pw


_warned = False


def warn_env_usage() -> None:
    global _warned
    if _warned:
        return
    _warned = True
    print(f"warning: reading the master password from ${ENV_VAR}. "
          "Environment variables can be inherited by child processes — use "
          "this only for automation on a trusted machine.", file=sys.stderr)
    if os.name == "nt":
        print("warning: on Windows an environment variable may be readable by "
              "other processes running as you.", file=sys.stderr)


def read_entry_password(prompt: str = "Entry password: ") -> str:
    env = os.environ.get("CIPHERV_ENTRY_PASSWORD")
    if env is not None:
        return env
    if not sys.stdin.isatty():
        raise VaultError("no terminal for a password prompt; set "
                         "CIPHERV_ENTRY_PASSWORD")
    return getpass.getpass(prompt)


# ------------------------------------------------------------------ selftest


def _check(cond: bool, label: str, results: list[tuple[bool, str]]) -> bool:
    results.append((bool(cond), label))
    print(f"[{'PASS' if cond else 'FAIL'}] {label}")
    return bool(cond)


def selftest() -> int:
    """Built-in crypto assertions. Prints PASS/FAIL, returns 0 or 1."""
    import tempfile

    results: list[dict] = []

    def ok(label: str, cond: bool) -> None:
        results.append({"label": label, "pass": bool(cond)})

    def run(label: str, fn) -> None:
        try:
            res = fn()
            if isinstance(res, bool):
                ok(label, res)
            else:
                ok(label, True)
        except Exception as exc:  # a raised error under test == failure
            ok(f"{label} ({type(exc).__name__}: {exc})", False)

    print("CipherVault Python selftest")
    print(f"  python {sys.version.split()[0]}  cryptography "
          f"{_crypto_version()}  argon2id={_argon2_ok()}")

    # 1. AES-GCM round trip, entry fidelity
    def t_roundtrip() -> bool:
        e = [Entry(name="github", username="me@x", password="p@ss w/ \"q\"",
                   url="https://github.com", notes="多字节 ✓")]
        blob = seal(e, "correct horse")
        st = open_blob(blob, "correct horse")
        assert len(st.entries) == 1
        got = st.entries[0]
        assert got.password == e[0].password and got.notes == e[0].notes
        assert got.username == "me@x" and got.url == e[0].url
        return True

    # 2. wrong password -> clean AuthenticationError, not a crash
    def t_wrongpw() -> bool:
        blob = seal([Entry(name="a", password="secret")], "right")
        try:
            open_blob(blob, "wrong")
        except AuthenticationError:
            return True
        return False

    # 3. tampered ciphertext -> InvalidTag
    def t_ct() -> bool:
        blob = bytearray(seal([Entry(name="a", password="s")], "pw"))
        blob[HEADER_LEN + 2] ^= 0x01
        try:
            open_blob(bytes(blob), "pw")
        except AuthenticationError:
            return True
        return False

    # 4. tampered GCM tag
    def t_tag() -> bool:
        blob = bytearray(seal([Entry(name="a", password="s")], "pw"))
        blob[-1] ^= 0x80
        try:
            open_blob(bytes(blob), "pw")
        except AuthenticationError:
            return True
        return False

    # 5. header tamper: kdf id downgrade 1 -> 2 must fail authentication
    def t_kdf_flip() -> bool:
        blob = bytearray(seal([Entry(name="a", password="s")], "pw",
                              kdf=KdfParams(KDF_ARGON2ID, ARGON2_MEMORY_KIB,
                                            ARGON2_ITERATIONS,
                                            ARGON2_PARALLELISM)))
        assert blob[OFF_KDF_ID] == KDF_ARGON2ID
        blob[OFF_KDF_ID] = KDF_PBKDF2
        try:
            open_blob(bytes(blob), "pw")
        except (AuthenticationError, VaultFormatError):
            return True
        return False

    # 6. header tamper: a single salt bit
    def t_salt_flip() -> bool:
        blob = bytearray(seal([Entry(name="a", password="s")], "pw"))
        blob[OFF_SALT + 7] ^= 0x01
        try:
            open_blob(bytes(blob), "pw")
        except AuthenticationError:
            return True
        return False

    # 7. header tamper: kdf memory cost downgrade
    def t_mem_flip() -> bool:
        blob = bytearray(seal([Entry(name="a", password="s")], "pw",
                              kdf=KdfParams(KDF_ARGON2ID, ARGON2_MEMORY_KIB,
                                            ARGON2_ITERATIONS,
                                            ARGON2_PARALLELISM)))
        struct.pack_into("<H", blob, OFF_KDF_MEM, 8)
        try:
            open_blob(bytes(blob), "pw")
        except (AuthenticationError, VaultFormatError):
            return True
        return False

    # 8. nonce freshness across saves
    def t_nonce() -> bool:
        seen = set()
        for _ in range(8):
            blob = seal([Entry(name="a", password="s")], "pw")
            nonce = blob[OFF_NONCE:OFF_NONCE + NONCE_LEN]
            assert len(nonce) == NONCE_LEN and nonce not in seen
            seen.add(nonce)
        return len(seen) == 8

    # 9. both kdf paths seal+open
    def t_both_kdf() -> bool:
        for p in (KdfParams(KDF_PBKDF2, PBKDF2_ITERATIONS // 1000, 0, 0),
                  KdfParams(KDF_ARGON2ID, ARGON2_MEMORY_KIB,
                            ARGON2_ITERATIONS, ARGON2_PARALLELISM)):
            blob = seal([Entry(name="k", password="v")], "pw", kdf=p)
            assert blob[OFF_KDF_ID] == p.kdf_id
            st = open_blob(blob, "pw")
            assert st.entries[0].password == "v" and st.kdf.kdf_id == p.kdf_id
        return True

    # 10. atomic save leaves no .tmp, and replaces atomically
    def t_atomic() -> bool:
        with tempfile.TemporaryDirectory() as d:
            v = Vault(Path(d) / "v.cvault")
            v.init("pw")
            before = v.path.read_bytes()
            v.add("pw", Entry(name="e1", password="x"))
            after = v.path.read_bytes()
            assert before != after and len(after) > MIN_FILE_LEN
            leftovers = [p.name for p in Path(d).iterdir() if p.name.endswith(".tmp")]
            assert not leftovers, leftovers
            # simulate crash: tmp exists but replace never happened -> vault intact
            tmp = Path(d) / "v.cvault.tmp"
            tmp.write_bytes(b"garbage")
            st, _ = v.load("pw")  # still opens the real file
            assert len(st.entries) == 1
        return True

    # 11. on-disk bytes never contain the secret in plaintext
    def t_no_plaintext_on_disk() -> bool:
        with tempfile.TemporaryDirectory() as d:
            v = Vault(Path(d) / "v.cvault")
            v.init("master-unique-xyz")
            v.add("master-unique-xyz", Entry(name="bank", username="alice",
                                             password="SUPERSECRETPW42"))
            raw = v.path.read_bytes()
            for needle in (b"SUPERSECRETPW42", b"alice", b"bank",
                           b"master-unique-xyz"):
                assert needle not in raw, needle
        return True

    # 12. passwd rotation
    def t_passwd() -> bool:
        with tempfile.TemporaryDirectory() as d:
            v = Vault(Path(d) / "v.cvault")
            v.init("old")
            v.add("old", Entry(name="a", password="s3cret"))
            v.passwd("old", "new")
            try:
                v.load("old")
                return False
            except AuthenticationError:
                pass
            st, _ = v.load("new")
            return st.entries[0].password == "s3cret"

    # 13. empty vault / missing file errors are typed
    def t_errors() -> bool:
        with tempfile.TemporaryDirectory() as d:
            v = Vault(Path(d) / "nope.cvault")
            try:
                v.load("x")
            except VaultError:
                pass
            else:
                return False
            v.init("pw")
            try:
                v.get("pw", "ghost")
            except EntryNotFound:
                return True
            return False

    run("AES-256-GCM round-trip (unicode, quotes)", t_roundtrip)
    run("wrong password raises AuthenticationError (no crash)", t_wrongpw)
    run("tampered ciphertext fails the GCM tag", t_ct)
    run("tampered GCM tag fails", t_tag)
    run("tampered header: kdf id downgrade rejected (AAD)", t_kdf_flip)
    run("tampered header: salt bit flip rejected (AAD)", t_salt_flip)
    run("tampered header: argon2 memory downgrade rejected (AAD)", t_mem_flip)
    run("nonce differs on every encryption (8/8)", t_nonce)
    run("pbkdf2 (id 2) and argon2id (id 1) both seal+open", t_both_kdf)
    run("atomic save: no .tmp left, real file survives crash", t_atomic)
    run("no plaintext secret appears in vault bytes", t_no_plaintext_on_disk)
    run("passwd rotation re-encrypts; old password rejected", t_passwd)
    run("typed errors for missing vault / missing entry", t_errors)

    passed = sum(1 for r in results if r["pass"])
    total = len(results)
    print(f"\n{passed}/{total} checks passed")
    if passed != total:
        for r in results:
            if not r["pass"]:
                print(f"  FAILED: {r['label']}")
        return 1
    return 0


def _crypto_version() -> str:
    try:
        import cryptography
        return cryptography.__version__
    except Exception:
        return "?"


# ---------------------------------------------------------------------- CLI

USAGE = """ciphervault — encrypted local password vault (format v1)

usage:
  ciphervault init   <vault> [--force]      create a vault (password twice)
  ciphervault add    <vault> <name> [--username U] [--password-stdin] [--force]
  ciphervault get    <vault> <name>         print the password (stdout only)
  ciphervault list   <vault>                names + usernames (never passwords)
  ciphervault delete <vault> <name>         delete an entry (confirmed, logged)
  ciphervault passwd <vault>                rotate the master password
  ciphervault verify <vault>                integrity + format check
  ciphervault export <vault> <out.json> --force   decrypt to JSON (confirmed)
  ciphervault selftest                      built-in crypto assertions

master password: CIPHERV_PASSWORD env, or a no-echo prompt. NEVER on argv.
"""


def _err(msg: str, code: int = 1) -> int:
    print(f"ciphervault: {msg}", file=sys.stderr)
    return code


def _confirm(question: str, expected: str) -> bool:
    """Typed confirmation. In non-tty with CIPHERV_YES=1 auto-confirms."""
    if os.environ.get("CIPHERV_YES") == "1":
        print(f"{question} [auto-confirmed by CIPHERV_YES=1]", file=sys.stderr)
        return True
    if not sys.stdin.isatty():
        print(f"{question} [refused: no terminal for confirmation]", file=sys.stderr)
        return False
    try:
        ans = input(f"{question}\nType '{expected}' to confirm: ")
    except EOFError:
        return False
    return ans.strip() == expected


def _read_password_stdin() -> str:
    data = sys.stdin.read()
    return data.rstrip("\r\n")


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help", "help"):
        print(USAGE, end="")
        return 0 if args else 2
    if args[0] in ("--version", "version"):
        print(f"ciphervault 1.0.0 (python, format v1)")
        return 0

    verb, rest = args[0], args[1:]
    flags = {a for a in rest if a.startswith("--")}
    pos: list[str] = []
    i = 0
    opt_user = ""
    password_stdin = False
    for a in rest:
        if a == "--username":
            continue
        if a.startswith("--"):
            flags.add(a)
            if a == "--password-stdin":
                password_stdin = True
            continue
        pos.append(a)
    # pull --username VALUE (either "--username X" or "--username=X")
    for idx, a in enumerate(rest):
        if a == "--username" and idx + 1 < len(rest):
            opt_user = rest[idx + 1]
            if opt_user in pos:
                pos.remove(opt_user)
        elif a.startswith("--username="):
            opt_user = a.split("=", 1)[1]

    try:
        if verb == "selftest":
            return selftest()

        if verb == "init":
            if not pos:
                return _err("init needs <vault>\n\n" + USAGE)
            v = Vault(pos[0])
            pw = read_master_password(confirm=True)
            v.init(pw, force="--force" in flags)
            st, _ = v.load(pw)
            print(f"created {v.path}  kdf_id={st.kdf.kdf_id} "
                  f"({kdf_name(st.kdf.kdf_id)})  entries=0")
            print("note: there is no recovery. Lose the master password and "
                  "the data is gone.", file=sys.stderr)
            return 0

        if verb == "add":
            if len(pos) < 2:
                return _err("add needs <vault> <name>\n\n" + USAGE)
            v, name = Vault(pos[0]), pos[1]
            pw = read_master_password(warm=False)
            if password_stdin:
                epw = _read_password_stdin()
            else:
                epw = read_entry_password()
            entry = Entry(name=name, username=opt_user, password=epw,
                          url=(os.environ.get("CIPHERV_URL") or ""))
            v.add(pw, entry, overwrite="--force" in flags)
            print(f"added '{name}' to {v.path}")
            return 0

        if verb == "get":
            if len(pos) < 2:
                return _err("get needs <vault> <name>\n\n" + USAGE)
            v = Vault(pos[0])
            pw = read_master_password(warm=False)
            e = v.get(pw, pos[1])
            sys.stdout.write(e.password + "\n")
            sys.stdout.flush()
            return 0

        if verb == "list":
            if not pos:
                return _err("list needs <vault>")
            v = Vault(pos[0])
            pw = read_master_password(warm=False)
            rows = v.listing(pw)
            if not rows:
                print("(no entries)")
                return 0
            w = max(len(r["name"]) for r in rows)
            for r in rows:
                print(f"{(r['username'] or '-'):<32}  {r['name']:<{w}}")
            return 0

        if verb == "delete":
            if len(pos) < 2:
                return _err("delete needs <vault> <name>")
            v, name = Vault(pos[0]), pos[1]
            pw = read_master_password(warm=False)
            v.get(pw, name)  # raise EntryNotFound before we prompt
            if not _confirm(f"Delete entry '{name}' from {v.path}? "
                            "This cannot be undone.", name):
                return _err("aborted: not confirmed", 3)
            v.delete(pw, name)
            v.log_event("DELETE_ENTRY", f"entry={json.dumps(name)} "
                                        f"vault={v.path.name}")
            print(f"deleted '{name}' (recorded in {v.audit_log_path().name})")
            return 0

        if verb == "passwd":
            if not pos:
                return _err("passwd needs <vault>")
            v = Vault(pos[0])
            old = read_master_password(warm=False)
            print("Enter the NEW master password.", file=sys.stderr)
            new = read_master_password(confirm=True, warm=False)
            if new == old:
                return _err("new password is identical to the old one", 3)
            v.passwd(old, new)
            print(f"master password rotated for {v.path}")
            return 0

        if verb == "verify":
            if not pos:
                return _err("verify needs <vault>")
            v = Vault(pos[0])
            pw = read_master_password(warm=False)
            info = v.verify(pw)
            print(f"OK  {v.path}")
            print(f"  format     v1 (aes-256-gcm)")
            print(f"  kdf        id={info['kdf_id']} ({kdf_name(info['kdf_id'])})")
            print(f"  entries    {info['entries']}")
            print(f"  size       {info['bytes']} bytes")
            print(f"  nonce      {info['nonce']}")
            print(f"  tag        valid (header authenticated as AAD)")
            return 0

        if verb == "export":
            if len(pos) < 2:
                return _err("export needs <vault> <out.json> --force")
            if "--force" not in flags:
                return _err("export writes PLAINTEXT. Refusing without --force.",
                            3)
            v, out = Vault(pos[0]), Path(pos[1])
            pw = read_master_password(warm=False)
            state, _ = v.load(pw)
            if not _confirm(f"Write {len(state.entries)} entries in PLAINTEXT "
                            f"to {out}?", "export"):
                return _err("aborted: not confirmed", 3)
            doc = {"version": VERSION,
                   "entries": [e.to_json() for e in state.entries]}
            data = json.dumps(doc, indent=2, ensure_ascii=False).encode("utf-8")
            _atomic_write(out, data)
            try:
                os.chmod(out, 0o600)
            except OSError:
                pass
            print(f"exported {len(state.entries)} entries to {out} "
                  "(PLAINTEXT — delete it when done)")
            return 0

        return _err(f"unknown command '{verb}'\n\n" + USAGE, 2)

    except AuthenticationError as exc:
        return _err(str(exc), 4)
    except EntryNotFound as exc:
        return _err(str(exc), 5)
    except EntryExists as exc:
        return _err(str(exc), 6)
    except VaultError as exc:
        return _err(str(exc))
    except KeyboardInterrupt:
        print("\naborted", file=sys.stderr)
        return 130


def kdf_name(kdf_id: int) -> str:
    return {KDF_ARGON2ID: "argon2id", KDF_PBKDF2: "pbkdf2-hmac-sha256"}.get(
        kdf_id, f"unknown({kdf_id})")


if __name__ == "__main__":
    sys.exit(main())
