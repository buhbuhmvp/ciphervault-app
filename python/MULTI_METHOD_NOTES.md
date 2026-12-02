# Multi-method unlock / lockout / audit / destroy — integration note

Files in this directory (all new; `ciphervault.py` was NOT modified):

| file | role |
|---|---|
| `keyrings.py` | key-slot container, password / PIN / TOTP / biometric slots, RFC 6238 |
| `lockout.py` | persistent failure counter + exponential delay + `next_allowed_at` |
| `audit.py` | hash-chained append-only log with `verify()` |
| `keyvault.py` | ties the three together; owns the `CIVKEYR1` container + `destroy` |
| `cvault.py` | CLI front-end for the new verbs (delegates old verbs to `ciphervault.py`) |
| `test_keyrings.py`, `test_lockout.py`, `test_audit.py`, `test_destroy.py` | suites |
| `run_all.py` | runs every suite; exit 0 only if all pass |

Run: `python run_all.py` (needs `cryptography`; Argon2id used when present).

## What the base port must know

1. **Nothing in `ciphervault.py` changed.** `keyrings.py` imports it for
   `argon2id_available()`, and `keyvault.py` uses `base.build_header()` /
   `base.KdfParams` so the v1 field offsets stay in one place.
2. **The wrapper format is new** (`CIVKEYR1` magic, see `keyrings.py` docstring).
   A `CIPHERV1` file is not openable by `keyvault.py`, and vice versa. Inside the
   wrapper the payload keeps the v1 header layout, but is encrypted with the
   random **data key**, not the master password. That is what lets 4 independent
   methods open the same content.
3. **`destroy` is the only deletion path.** It lives in `keyvault.MultiVault.destroy`,
   not in `ciphervault.py`. `delete <entry>` from the base port is unaffected.
   The test suite asserts statically that `lockout.py` / `keyrings.py` /
   `audit.py` contain no unlink/truncate calls, and that `keyvault.py` has exactly
   two: the one in `destroy` (after the password + `DESTROY` gate) and the
   `.tmp` cleanup inside `_atomic_write`.
4. **Audit log naming**: `<vault>.audit` (hash-chained, JSONL). The base port
   also writes a plain `<vault>.audit.log`; they are separate and neither is
   stripped by this code.
5. **Known base-port bug found while integrating (not fixed here, not mine to
   change)**: `ciphervault.selftest()` fails 10/13 on this machine because
   `build_header` packs Argon2 memory (65536 KiB) into a `uint16` with
   `& 0xFFFF`, which yields 0 — `cryptography` then raises
   `ValueError: memory_cost must be an integer >= 8 * lanes`. `keyrings.py` /
   `keyvault.py` never read that field (KDF params live in the keyring JSON), so
   the new code is unaffected, but the base port's own selftest needs the SPEC
   field widened (or the memory expressed as `65536 // 1024 = 64` with a unit
   multiplier).

## Wire-level slot record

```json
{"method":"pin","method_id":2,"slot_id":"pin","salt":"<32 hex>",
 "kdf":{"kdf_id":1,"mem_kib":65536,"iterations":6,"parallelism":1},
 "nonce":"<24 hex>","wrapped_key":"<64 hex>","tag":"<32 hex>"}
```

Slot AAD = canonical JSON of `{v, m, id, salt, kdf[4], src}`; changing any of
those makes the slot's GCM tag fail (tested: relabel, salt/wrap swap, KDF
downgrade, wrapped-key bit flip).

## Lockout storage

`lockout = {failures, next_allowed_at, last_failure_at}` lives in the container
JSON, i.e. next to the slots and outside the payload ciphertext, so a failed
attempt can be persisted without the data key. It is rewritten atomically
(`.tmp` + `os.replace`) **before** the error is returned, which is what makes it
survive a restart (tested with a real child process). Delay:
`min(2^(n-1), 300)` seconds; success resets to zero.
