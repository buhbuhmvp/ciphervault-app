# 🔐 CipherVault — encrypted vaults that self-destruct on brute force

**AES-256-GCM + PBKDF2-SHA256 (150,000 rounds)** file & folder locking for **Windows**,
plus **Android / iOS / Mac** through the same app in Chrome/Safari (PWA).

The honest architecture: apps can't own whole-drive locking (that's BitLocker /
FileVault territory), so CipherVault locks what an app *can* own — your files and
folders — inside encrypted `.cvault` containers. On the wipe trigger it destroys
**your chosen targets** (the vault and/or paths you explicitly added). Nothing is
ever deleted silently, and system paths are never touched.

## What you get
- **Seal** files & folders → one `.cvault` (encrypted, tamper-evident AES-GCM)
- **Unlock with**: PIN (4-12 digits) · password · **Windows Hello / Touch ID**
  (biometric via WebAuthn, plus a recovery PIN/password for other devices)
- **Anti-brute-force per vault**: pick 3/5/7/10 attempts → after the last wrong try the
  vault **shreds itself** (1-7 overwrite passes, your choice) and deletes
- **Optional extra wipe targets**: folders/files you add are shredded too when the
  trigger fires — nothing else ever is
- Attempt counter lives in the vault header, so it follows the vault file around.
  (Honest note: the counter is app-level deterrence — a determined attacker with the
  file could edit it; the crypto itself is the real wall, and it holds.)

## Windows (done & verified)
- `electron/release/CipherVault-win32-x64/CipherVault.exe`
- Verified: `CipherVault.exe --selftest` → exit 0 (`pin_open=1`, `wrong_rejected=1`,
  content round-trip OK). Core suite `test_vault.js` → 9/9.
- Needs the **server address?** No server at all — vaults are standalone files.

## Android / iOS / Mac / any browser
Same app (this folder's `index.html`) works in **Chrome/Edge** (full File System
Access: multi-file + folder sealing, save picker) and Safari. Install as a PWA
(Add to Home Screen). Android Chrome is the recommended phone path.
- `cordova_app/` contains the Cordova shell (for plugin-based storage later).
  Plain-WebView APKs can't save files, so a stock APK would be a bad experience —
  use the Chrome PWA on phones instead (honest).
- Sealing single files works everywhere with the built-in file picker fallback.

## Quick start (Windows)
1. Run the exe → **New vault** tab
2. **＋ Add files** (or **＋ Add folder**) → name your vault
3. Security: tick **PIN** and/or **Password**; tick **Biometric** to register
   Windows Hello (keep a PIN/password too!)
4. Set **attempts** (how many wrong tries before destruction) and **overwrite passes**
5. Optional: add extra paths to shred on trigger (default: vault only)
6. **Create & save** → keep the `.cvault` file anywhere
7. To open later: **My vaults** → the file → unlock (PIN/password or 👆 biometric) →
   **Unlock & extract** to a folder
8. Wrong credential? The vault counts down attempts. Reach zero → it shreds itself
   (and any targets you configured), then shows you the destruction report.

## Tests
    node test_vault.js        # 9/9: multi-credential wraps, wrong-pass rejection, destruct
    CipherVault.exe --selftest  # packaged end-to-end: seal → open → wrong-pass reject

## Layout
    CipherVault/
    ├─ index.html, css/, js/vaultcore.js (crypto+format), js/app.js (UI)
    ├─ electron/  → Windows exe (main.js: localhost server + FS bridge + shred; preload.js)
    ├─ cordova_app/ (Cordova shell for plugin builds) and PWA for phones
    └─ test_vault.js

*Crypto: PBKDF2-SHA256 150k iterations, AES-256-GCM per entry, random nonces, master-key
design (each credential unwraps the master — swap/add credentials without re-encrypting).
Made for protecting your own data, not for harming anyone else's.*
