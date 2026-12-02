#!/usr/bin/env bash
# CipherVault — C++ port build.
#   ./build.sh            build dist/ciphervault-cpp.exe
#   ./build.sh --clean    remove artifacts first
#
# Notes learned the hard way:
#  * PATH must point at mingw64 + msys /usr/bin FIRST, or cc1plus.exe exits silently (status 1).
#  * g++ is a native program: pass F:/... paths, never /f/... MSYS paths, or it can't find files.
#  * -static pulls libcrypto.a, which needs ws2_32/crypt32/advapi32/userenv for its Windows bits.
set -euo pipefail

export PATH=/c/msys64/mingw64/bin:/c/msys64/usr/bin:$PATH
# g++ writes temps to %TEMP%; if that is unset it falls back to C:\Windows and fails.
export TMPDIR="${TMPDIR:-/c/msys64/tmp}"
export TEMP="C:/msys64/tmp"
export TMP="C:/msys64/tmp"
mkdir -p /c/msys64/tmp 2>/dev/null || true

SRC_DIR="F:/Projects/CipherVault/cpp"
DIST_DIR="F:/Projects/CipherVault/dist"
OUT="$DIST_DIR/ciphervault-cpp.exe"
CXX=/c/msys64/mingw64/bin/g++.exe

if [ "${1:-}" = "--clean" ]; then
  rm -f "$OUT"
  echo "cleaned $OUT"
fi

mkdir -p "$DIST_DIR"

SOURCES=(
  "$SRC_DIR/crypto.cpp"
  "$SRC_DIR/vault.cpp"
  "$SRC_DIR/cli.cpp"
  "$SRC_DIR/cli_selftest.cpp"
  "$SRC_DIR/main.cpp"
)

for f in "${SOURCES[@]}"; do
  [ -f "$f" ] || { echo "build.sh: missing source $f" >&2; exit 1; }
done

ARGON_FLAGS=()
if [ -f /c/msys64/mingw64/include/argon2.h ] && \
   ls /c/msys64/mingw64/lib/libargon2.* >/dev/null 2>&1; then
  echo "build.sh: libargon2 found -> argon2id enabled (kdf id 1)"
  ARGON_FLAGS=(-DCV_HAVE_ARGON2 -largon2)
else
  echo "build.sh: libargon2 NOT found -> PBKDF2-HMAC-SHA256/600000 only (kdf id 2)"
fi

echo "build.sh: compiling with $($CXX --version | head -1)"
set -x
"$CXX" -std=c++17 -O2 -Wall -Wextra \
  -I"C:/msys64/mingw64/include" \
  "${ARGON_FLAGS[@]}" \
  "${SOURCES[@]}" \
  -o "$OUT" \
  -L"C:/msys64/mingw64/lib" \
  -static -static-libgcc -static-libstdc++ \
  -lcrypto -lcrypt32 -ladvapi32 -luserenv -lws2_32
set +x

echo
echo "built: $OUT"
ls -l "$OUT"
echo
echo "--- DLL dependencies (everything must be Windows core) ---"
objdump -p "$OUT" | grep -i "DLL Name" | sed 's/^\s*/  /'
