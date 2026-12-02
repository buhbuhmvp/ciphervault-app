# CipherVault — cryptographic specification

Five native implementations: **Ruby, Rails, Python, C++, Rust**. Same vault format, same
crypto, cross-verifiable. No implementation wraps another.

Design rule throughout: **the format is the contract, and it is versioned.** A vault written by
the Rust build must open in the Ruby build. If that is not true, the "ports" are five unrelated
programs wearing the same name.

---

## 1. Explicitly out of scope — and why

| Not implemented | Reason |
|---|---|
| **Self-deletion / "delete the files undetected"** | A credential store that scrubs evidence of its own use cannot be audited. The mechanism (hidden self-erase, log scrubbing, trace removal) is identical whether the target is a vault or someone else's machine, so it is not built in any port. Deletion here is **explicit and logged**. |
| Autofill into other apps | Requires injecting into other processes' input — a keylogger-shaped capability. Not needed for a vault to be useful. |
| Cloud sync / telemetry | A vault that phones home is not a vault. Local files only. |
| "Recovery" backdoor | Any bypass is the vulnerability. Forgotten master password = data is gone. That is the correct behaviour, and it is stated in the UI. |

## 2. Cryptography

| Element | Choice | Rationale |
|---|---|---|
| KDF | **Argon2id** — memory 64 MiB, iterations 3, parallelism 1, 32-byte output | Memory-hard; resists GPU/ASIC cracking that defeats PBKDF2. Where a port cannot link Argon2, it falls back to **PBKDF2-HMAC-SHA256 at 600,000 iterations** and records which KDF was used *in the header*, so both open correctly. |
| Encryption | **AES-256-GCM** | AEAD: confidentiality + integrity in one primitive. Not CBC — unauthenticated CBC is how padding-oracle bugs happen. |
| Nonce | 12 random bytes per encryption, from a CSPRNG | Never reused; a nonce collision under the same key is fatal for GCM. |
| Salt | 16 random bytes per vault | Different vaults never share a derived key. |
| Integrity | GCM tag (16 bytes) over header + ciphertext | **The header is authenticated as AAD**, so an attacker cannot downgrade the KDF params or swap the salt without the tag failing. |
| Password handling | Key derived from password only; password never stored, never logged | |
| Randomness | OS CSPRNG only (`/dev/urandom`, `CryptGenRandom`, `getrandom`, Ruby `SecureRandom`, Python `secrets`, Rust `getrandom`) | Never `rand()`/`random()`/`Math.random()` for anything cryptographic. |

## 3. Vault file format v1

Binary, little-endian, versioned:

```
offset  size  field
0       8     magic "CIPHERV1"
8       1     kdf id       (1 = argon2id, 2 = pbkdf2-hmac-sha256)
9       1     cipher id    (1 = aes-256-gcm)
10      2     kdf param: memory KiB (argon2) or iterations/1000 (pbkdf2)
12      4     kdf iterations (argon2) or 0 (pbkdf2)
16      16    salt
32      1     argon2 parallelism
33      2     reserved (0)
35      12    nonce
47      4     plaintext length
51      N     ciphertext
51+N    16    GCM tag
```

**AAD** = bytes 0..47 (everything before the nonce's ciphertext, including the nonce and the
length). Any tampering with KDF parameters, salt, or length fails authentication before decryption.

Plaintext inside the ciphertext is JSON: `{"version":1,"entries":[...]}`.

**Secrets are never written unencrypted to disk.** `save` writes to `<path>.tmp`, `fsync`s, then
atomically `rename`s over the target — so an interrupted write cannot leave a truncated vault
(power loss mid-write is a real way to lose a password database).

## 4. Threat model — stated plainly

**Protects against:** someone who obtains the vault file without the master password; tampering
with the file (GCM tag catches it); offline cracking (Argon2id makes it expensive); accidental
plaintext leakage (nothing is written decrypted).

**Does NOT protect against:** malware already running on an unlocked machine (keyloggers capture
the master password — no vault can stop this); memory inspection while unlocked; weak master
passwords (Argon2id raises the cost, it does not fix a guessable password); a compromised OS.

These limits are documented in the app, not hidden.

## 5. CLI contract (identical in all five)

```
cvault init <vault>                  create a vault (prompts for master password twice)
cvault add <vault> <name>            add an entry (password prompted, never in argv)
cvault get <vault> <name>            print the password for one entry
cvault list <vault>                  names + usernames, NEVER passwords
cvault delete <vault> <name>         remove an entry (explicit, logged, requires confirmation)
cvault passwd <vault>                rotate the master password (re-encrypts the whole vault)
cvault verify <vault>                integrity check: tag validates, format parses
cvault export <vault> <out.json>     decrypt to JSON — requires --force and a typed confirmation
cvault selftest                      built-in crypto assertions, PASS/FAIL, exit 0/1
```

**Master passwords are never accepted as command-line arguments** — argv is visible to every
process on the machine via the process list. They are read from a no-echo prompt, or from
`CIPHERV_PASSWORD` for automation with a documented warning.

**`get` prints to stdout only.** No clipboard daemon, no logging.

## 6. Rails contract

The Rails app exposes the Ruby implementation over HTTP, bound to **127.0.0.1 only**:

- `POST /vaults` — create (master password in the request body, never in a URL)
- `GET /vaults/:id/entries` — names/usernames only, **never passwords**
- `PATCH /vaults/:id/entries/:name` — update
- `POST /vaults/:id/unlock` — session-scoped unlock, short TTL, key held in memory only
- `DELETE /vaults/:id/entries/:name` — explicit delete, recorded in an audit log

Requirements the tests must prove: loopback-only binding, no password in any log line, no
password in any response body except an explicit authenticated `reveal` action, session expires.

## 7. Deployment — `install` (all five)

Each port ships an installer script that: installs to a per-user location
(`%LOCALAPPDATA%\CipherVault` / `~/.local/share/ciphervault`), puts the launcher on PATH, writes
a config file with restrictive permissions, and prints an uninstall command. No admin rights
required, no system-wide mutation.

## 8. Verification the suite must satisfy

Per port: AES-GCM round-trip; wrong password fails cleanly (not a crash); tampered ciphertext
fails the tag; tampered header (KDF downgrade attempt) fails; nonce is fresh per write; argon2id
vs pbkdf2 both open; atomic save survives a simulated crash; `list` never prints a password;
export requires explicit confirmation.

Cross-port: a vault created by one port opens in **all** others (same password → same JSON
plaintext), and the reverse. This is the test that proves "five ports", not "five programs".
