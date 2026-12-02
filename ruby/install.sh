#!/usr/bin/env bash
# CipherVault (Ruby port) — per-user installer.
#
#   ./install.sh            install to ~/.local/share/ciphervault and link 'cvault'
#   ./install.sh --uninstall
#   PREFIX=/some/dir ./install.sh
#   BINDIR=~/bin ./install.sh
#
# No admin rights, no system-wide mutation:
#   * installs under $PREFIX (default ~/.local/share/ciphervault)
#   * puts ONE launcher on PATH ($BINDIR, default ~/.local/bin)
#   * writes a config file with 0600 permissions
#   * prints the uninstall command
#
# Requirements: ruby >= 3.0 with openssl; the 'argon2' gem for Argon2id
# (falls back to PBKDF2-HMAC-SHA256 600k if absent — recorded in the vault).

set -euo pipefail

APP_NAME="ciphervault"
DEFAULT_PREFIX="${XDG_DATA_HOME:-$HOME/.local/share}/$APP_NAME"
PREFIX="${PREFIX:-$DEFAULT_PREFIX}"
BINDIR="${BINDIR:-$HOME/.local/bin}"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAUNCHER="$BINDIR/cvault"
UNINSTALL_HINT="rm -rf \"$PREFIX\" \"$LAUNCHER\"   # plus: remove \"$BINDIR\" from PATH if you added it"

die() { printf 'install: error: %s\n' "$*" >&2; exit 1; }
say() { printf '%s\n' "$*"; }

uninstall() {
  say "Uninstalling CipherVault (Ruby) from $PREFIX"
  if [ -f "$LAUNCHER" ] && grep -q "ciphervault" "$LAUNCHER" 2>/dev/null; then
    rm -f "$LAUNCHER"
    say "  removed launcher $LAUNCHER"
  elif [ -e "$LAUNCHER" ]; then
    say "  left $LAUNCHER alone (not a cvault launcher)"
  fi
  if [ -d "$PREFIX" ]; then
    rm -rf "$PREFIX"
    say "  removed $PREFIX"
  fi
  say "Done. Your vault files and their .audit.jsonl logs were NOT touched."
  say "(They live wherever you created them; cvault never deletes data on uninstall.)"
}

if [ "${1:-}" = "--uninstall" ] || [ "${1:-}" = "uninstall" ]; then
  uninstall
  exit 0
fi

# ------------------------------------------------------------------ checks
for f in bin/cvault bin/cvault-features.rb lib/ciphervault.rb lib/ciphervault/features.rb; do
  [ -e "$SRC_DIR/$f" ] || die "missing $f next to install.sh (run this from the ruby/ directory)"
done

# Pick a Ruby that is >= 3.0 AND can load the argon2 gem. Prefer one that has
# argon2 (Argon2id is the SPEC's primary KDF; PBKDF2 is only the fallback).
ruby_ok() {
  "$1" -e 'v = RUBY_VERSION.split(".").map(&:to_i); exit((v <=> [3,0,0]) >= 0 ? 0 : 1)' 2>/dev/null
}
ruby_has_argon2() { "$1" -e 'require "argon2"' 2>/dev/null; }

RB=""
FALLBACK_RB=""
while IFS= read -r cand; do
  [ -n "$cand" ] || continue
  [ -x "$cand" ] || continue
  ruby_ok "$cand" || continue
  if ruby_has_argon2 "$cand"; then RB="$cand"; break; fi
  [ -n "$FALLBACK_RB" ] || FALLBACK_RB="$cand"
done <<CANDS
$(command -v ruby 2>/dev/null || true)
$(command -v -a ruby 2>/dev/null | sort -u || true)
C:/Ruby34-x64/bin/ruby
CANDS

if [ -z "$RB" ]; then RB="$FALLBACK_RB"; fi
[ -n "$RB" ] || die "no ruby >= 3.0 found. Install Ruby 3.x (no admin needed: scoop, rbenv, rubyinstaller per-user)."
RUBY_VERSION="$("$RB" -e 'print RUBY_VERSION')"
if ! ruby_has_argon2 "$RB"; then
  say "WARNING: $RB cannot load the 'argon2' gem."
  say "         Vaults will use the PBKDF2-HMAC-SHA256 600k fallback."
  say "         For Argon2id:  gem install argon2   (or pick another ruby)"
fi
"$RB" -e 'require "openssl"; OpenSSL::Cipher.new("aes-256-gcm")' \
  || die "this ruby's OpenSSL lacks aes-256-gcm"

ARGON=0
if "$RB" -e 'require "argon2"' 2>/dev/null; then ARGON=1; fi

say "Installing CipherVault (Ruby) $RUBY_VERSION"
say "  ruby:   $RB ($RUBY_VERSION)"
say "  argon2: $([ "$ARGON" = 1 ] && echo 'gem present (Argon2id available)' || echo 'gem MISSING -> PBKDF2-HMAC-SHA256 600k fallback')"
say "  prefix: $PREFIX"
say "  bin:    $LAUNCHER"

# ------------------------------------------------------------------ copy
mkdir -p "$PREFIX/bin" "$PREFIX/lib/ciphervault" "$PREFIX/share" "$BINDIR"
cp -f "$SRC_DIR/bin/cvault"              "$PREFIX/bin/cvault"
cp -f "$SRC_DIR/bin/cvault-features.rb"  "$PREFIX/bin/cvault-features.rb"
cp -f "$SRC_DIR/lib/ciphervault.rb"      "$PREFIX/lib/ciphervault.rb"
for f in "$SRC_DIR"/lib/ciphervault/*.rb; do
  [ -e "$f" ] && cp -f "$f" "$PREFIX/lib/ciphervault/"
done
if [ -d "$SRC_DIR/test" ]; then
  mkdir -p "$PREFIX/test"
  cp -f "$SRC_DIR"/test/*.rb "$PREFIX/test/" 2>/dev/null || true
fi
chmod 0755 "$PREFIX/bin/cvault" 2>/dev/null || true
chmod 0700 "$PREFIX" 2>/dev/null || true

# ------------------------------------------------------------------ config
CONF="$PREFIX/ciphervault.conf"
umask 077
{
  echo "# CipherVault (Ruby) user config — written by install.sh"
  echo "prefix=$PREFIX"
  echo "installed=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "ruby=$RB"
  echo "argon2=$ARGON"
  echo "# Default vault path. cvault always takes the vault path explicitly;"
  echo "# this is a convenience used by wrapper scripts, not a hidden default."
  echo "default_vault=$PREFIX/share/default.cv"
  echo "# Reminder: a keyring vault is TWO files (<vault> and <vault>.slots)."
} > "$CONF"
chmod 0600 "$CONF" 2>/dev/null || true

# ------------------------------------------------------------------ launcher
cat > "$LAUNCHER.tmp" <<LAUNCH
#!/usr/bin/env bash
# ciphervault-launcher: cvault launcher installed by CipherVault install.sh
exec "$RB" "$PREFIX/bin/cvault" "\$@"
LAUNCH
chmod 0755 "$LAUNCHER.tmp"
mv -f "$LAUNCHER.tmp" "$LAUNCHER"

# ------------------------------------------------------------------ self-test
say ""
if "$LAUNCHER" selftest >/dev/null 2>&1; then
  say "Self-test: PASS"
else
  say "Self-test: FAILED — run '$LAUNCHER selftest' to see which check failed."
  say "The install is in place; nothing was rolled back. Fix ruby/argon2 and re-run."
fi

# ------------------------------------------------------------------ PATH
case ":$PATH:" in
  *":$BINDIR:"*) ;;
  *)
    say ""
    say "NOTE: $BINDIR is not on your PATH. Add one line to your shell profile:"
    say "  export PATH=\"$BINDIR:\$PATH\""
    ;;
esac

say ""
say "Installed. Try: cvault totp-test   (RFC 6238 vectors) or: cvault selftest"
say "Keyring vaults:  cvault keyring-init ~/vault.cv --pin"
say ""
say "Uninstall with:"
say "  $SRC_DIR/install.sh --uninstall"
say "  (or by hand: $UNINSTALL_HINT)"
