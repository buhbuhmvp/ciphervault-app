# CipherVault — Ruby port: key-slot unlock, lockout, audit chain, destroy

Everything here is **additive**. `lib/ciphervault.rb` still owns format v1; these
files sit beside it and are reached through `lib/ciphervault/features.rb`.

## Integration (what another agent needs to know)

- `bin/cvault` gained **one** dispatch block and three rescue clauses. Nothing
  else in it changed; `selftest` is 15/15.
- New verbs live in `bin/cvault-features.rb`: `keyring-init`, `add-method`,
  `list-methods`, `remove-method`, `unlock`, `destroy`, `audit-verify`,
  `totp-test`.
- `lib/ciphervault.rb` gained three tiny additions used by the features:
  `CipherVault::LockedError` + `CipherVault::DestroyRefused`, and
  `CipherVault.aad_length` (single source of truth for the AAD prefix — feature
  code calls it instead of hardcoding `AAD_LEN`).

## Two vault kinds

| | plain v1 vault | keyring vault |
|---|---|---|
| created by | `cvault init` | `cvault keyring-init` |
| files | `<vault>` | `<vault>` + `<vault>.slots` |
| key | Argon2id(password) | random 32-byte data key, wrapped per method |
| unlock | password only | password / PIN / TOTP / biometric (any one) |

The plain path is untouched, so cross-port compatibility for SPEC-conformant
vaults is unaffected.

## Why a sidecar, and what it costs

Slots must be readable **before** any secret is presented, otherwise "PIN alone
unlocks" is impossible. They therefore live in `<vault>.slots`, MAC'd with a key
stored in that same file (integrity vs. corruption, not vs. an attacker with
write access). Losing the sidecar = losing the data key. Stated in the CLI.

## Lockout (replaces auto-wipe — auto-wipe is not implemented anywhere)

`failures` and `next_allowed_at` persist in the sidecar. Delay after the *n*th
consecutive failure is `min(2^(n-1), 300)` seconds. A blocked attempt does **not**
increment. A correct unlock resets to zero. Vault data files are never modified
on failure (asserted in the tests).

## Audit chain

`<vault>.audit.jsonl`, one JSON entry per line, `hash = SHA256(prev_hash ||
entry_json)`, genesis `prev` = 32 zero bytes. `audit-verify` recomputes the whole
chain and names the first bad line. Tamper-*detecting*, not tamper-proof.

## Destroy

Requires: master password **and** `DESTROY` typed **and** `--confirm-path` naming
the exact resolved absolute path. Refuses directories, symlinks, globs, multi-path
invocations and non-`CIPHERV1` files. Overwrites with `SecureRandom` bytes,
fsyncs, renames, unlinks; the audit log is kept (and gets the final entries).

`--confirm-path` exists because the Windows C runtime expands globs in ARGV
itself: with exactly one match, `destroy *.cv` reaches Ruby as a real path, so a
pattern check alone would not save you.

## TOTP — read this before trusting it

RFC 6238 SHA-1, 30 s, 6 digits, ±1 step, replay-guarded. Verified against all six
RFC vectors (8- and 6-digit). **But** the seed has to be readable before unlock,
so it is stored in the sidecar: anyone with the sidecar can mint codes. A TOTP
slot is a convenience / shoulder-surfing guard, **strictly weaker than a
password slot**. The CLI prints this when the slot is created.

## Biometric

No Windows Hello from stock Ruby (WinRT `UserConsentVerifier` needs a packaged
app identity or a C++/WinRT projection). `--external-cmd` runs a verifier you
supply and uses its stdout as the slot secret. Not faked.
