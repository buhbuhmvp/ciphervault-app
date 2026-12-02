# CipherVault — Rust port

AES-256-GCM + Argon2id password vault implementing vault format v1 from `../SPEC.md`.

```
cargo build --release                      # dynamic CRT
RUSTFLAGS='-C target-feature=+crt-static' cargo build --release   # standalone exe (what dist/ holds)
./install.sh                               # per-user install, no admin
```

## Modules

| File | Contents |
|---|---|
| `src/format.rs` | 51-byte v1 header encode/decode, offsets and validation, AAD = bytes 0..47 |
| `src/crypto.rs` | Argon2id (RustCrypto `argon2`), AES-256-GCM (`aes-gcm`), PBKDF2-HMAC-SHA256 600k fallback, key zeroization |
| `src/store.rs` | atomic save (`.tmp` → `fsync` → `rename`), audit log |
| `src/cli.rs` | the SPEC §5 verbs |
| `src/selftest.rs` | 35 crypto/format assertions, exits 0/1 |

## Crypto

- Argon2id — m = 65535 KiB, t = 3, p = 1, 32-byte output (see limitation below on memory)
- AES-256-GCM, 12-byte nonce from `getrandom` on every save, 16-byte salt per vault
- Header bytes 0..47 are the AAD, so KDF params / salt / nonce / length are authenticated
- PBKDF2-HMAC-SHA256 600 000 iterations when `init --kdf=pbkdf2` is used

## Security posture

- Master and entry passwords: no-echo prompt, or `CIPHERV_PASSWORD` / `CIPHERV_NEW_PASSWORD` /
  `CIPHERV_ENTRY_PASSWORD` for automation (a warning is printed). **Never argv** — commands that
  receive extra positional arguments refuse rather than ignore them.
- `get` prints to stdout only. `list` prints names and usernames only.
- Deletes require confirmation and are appended to `<vault>.audit.log` (or `CIPHERV_AUDIT_LOG`).
- `export` requires `--force` plus a typed `EXPORT` confirmation when interactive.
- Not implemented, by design: self-deletion, log scrubbing, trace removal, anti-forensics,
  autofill, cloud sync, recovery backdoor.

## Known limitation: Argon2 memory vs the spec's 16-bit field

SPEC §2 asks for 64 MiB (65536 KiB); SPEC §3 stores memory in a **u16** at offset 10, which
cannot hold 65536. Writing it truncated (`0`) is ambiguous and is not even a legal Argon2 value,
and a header that means something different in another port defeats the point of a shared format.
This port therefore writes **65535 KiB (63.999 MiB)** and reads whatever the header says.
`selftest` prints the actual value so this is never hidden.

See `../SPEC.md` §1 for what is out of scope.
