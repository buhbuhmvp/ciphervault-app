#!/usr/bin/env bash
# CipherVault (Rust port) — per-user installer. No admin rights, no system-wide changes.
set -eu

APP="ciphervault"
SRC_DIR="$(cd "$(dirname "$0")" && pwd)"
DEST="${XDG_DATA_HOME:-$HOME/.local/share}/ciphervault"
BIN_DIR="${CV_BIN_DIR:-$HOME/.local/bin}"

say() { printf '  %s\n' "$*"; }

# --- locate a release binary: prebuilt dist copy, else build from source -------------
BIN=""
for cand in "$SRC_DIR/../dist/ciphervault-rust.exe" \
            "$SRC_DIR/dist/ciphervault-rust.exe" \
            "$SRC_DIR/target/release/ciphervault.exe" \
            "$SRC_DIR/target/release/ciphervault"; do
  [ -f "$cand" ] && BIN="$cand" && break
done

if [ -z "$BIN" ]; then
  command -v cargo >/dev/null 2>&1 || {
    echo "error: no prebuilt binary found and cargo is not installed." >&2
    echo "       build with: RUSTFLAGS='-C target-feature=+crt-static' cargo build --release" >&2
    exit 1
  }
  say "building release binary (static CRT)…"
  ( cd "$SRC_DIR" && RUSTFLAGS='-C target-feature=+crt-static' cargo build --release )
  BIN="$SRC_DIR/target/release/ciphervault.exe"
  [ -f "$BIN" ] || BIN="$SRC_DIR/target/release/ciphervault"
fi

EXE_NAME="$APP"
case "$BIN" in *.exe) EXE_NAME="$APP.exe" ;; esac

mkdir -p "$DEST/bin" "$BIN_DIR"
cp "$BIN" "$DEST/bin/$EXE_NAME" || { echo "error: could not copy binary to $DEST/bin" >&2; exit 1; }
chmod 700 "$DEST/bin/$EXE_NAME" || { echo "error: could not chmod $DEST/bin/$EXE_NAME" >&2; exit 1; }
[ -x "$DEST/bin/$EXE_NAME" ] || { echo "error: $DEST/bin/$EXE_NAME is not executable" >&2; exit 1; }

# --- config: restrictive permissions, no secrets in it ------------------------------
CFG="$DEST/config"
[ -f "$CFG" ] || {
  printf '%s\n' \
    "# CipherVault configuration — contains NO secrets." \
    "# Master passwords are never stored. There is no recovery backdoor." \
    "vault_dir=$HOME/.ciphervault" \
    "kdf=argon2id" \
    "audit_log=$HOME/.ciphervault/audit.log" > "$CFG"
}
chmod 600 "$CFG" 2>/dev/null || true

# --- launcher on PATH ---------------------------------------------------------------
LAUNCHER="$BIN_DIR/$APP"
printf '#!/usr/bin/env bash\nexec "%s" "$@"\n' "$DEST/bin/$EXE_NAME" > "$LAUNCHER"
chmod 755 "$LAUNCHER"

# Windows/Git-Bash convenience: also drop a .cmd next to the exe's install dir.
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*)
    WINBIN="$(cygpath -w "$DEST/bin" 2>/dev/null || echo "$DEST/bin")"
    printf '@echo off\r\n"%s\\%s" %%*\r\n' "$WINBIN" "$EXE_NAME" > "$DEST/bin/$APP.cmd"
    ;;
esac

say "installed: $DEST/bin/$EXE_NAME"
say "launcher:  $LAUNCHER"
say "config:    $CFG (mode 600, no secrets)"

case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *) say ""
     say "NOTE: $BIN_DIR is not on your PATH. Add it with:"
     say "  export PATH=\"$BIN_DIR:\$PATH\"   # in ~/.bashrc or ~/.profile"
     ;;
esac

if "$DEST/bin/$EXE_NAME" selftest >/dev/null 2>&1; then
  say "selftest:  PASS"
else
  echo "error: the installed binary failed its selftest — installation is incomplete" >&2
  exit 1
fi

cat <<EOF

Uninstall:
  rm -f "$BIN_DIR/$APP" && rm -rf "$DEST"

Your vaults are NOT deleted by the uninstaller — vault files are never hidden anywhere
else. Remove them explicitly if you want them gone.
EOF
