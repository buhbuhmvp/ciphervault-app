#!/usr/bin/env bash
# CipherVault — build whatever toolchains are present. Each host reads../project.json.
set -u
cd "$(dirname "$0")"
export PATH="/c/msys64/mingw64/bin:$PATH"
ok=0; fail=0

say() { printf '  %-8s %s\n' "$1" "$2"; }

# Bare `python` on this box is MSYS's, which has no PyQt5; prefer miniconda.
PYBIN="C:/Users/voodo/miniconda3/python.exe"
[ -x "$PYBIN" ] || PYBIN="$(command -v python || true)"
if [ -n "$PYBIN" ]; then
  if "$PYBIN" -B python/app.py --selftest >/dev/null 2>&1; then
    say python "ready (PyQt5, manifest read)"; ok=$((ok+1))
  else say python "FAILED"; fail=$((fail+1)); fi
fi

if command -v g++ >/dev/null 2>&1; then
  if g++ -O2 -municode -o cpp/app.exe cpp/main.cpp -lgdi32 -luser32 \
        -static -static-libgcc -static-libstdc++ 2>/dev/null; then
    say cpp "built cpp/app.exe"; ok=$((ok+1))
  else say cpp "BUILD FAILED"; fail=$((fail+1)); fi
fi

if command -v "C:/Ruby34-x64/bin/ruby.exe" >/dev/null 2>&1; then
  "C:/Ruby34-x64/bin/ruby.exe" ruby/app.rb --selftest >/dev/null 2>&1 \
    && say ruby "ready (Tk, manifest read)" || say ruby "FAILED"
fi

if command -v rustc >/dev/null 2>&1; then
  if rustc -O rust/main.rs -o rust/app.exe 2>/dev/null; then
    say rust "built rust/app.exe"; ok=$((ok+1))
  else say rust "BUILD FAILED"; fail=$((fail+1)); fi
fi

if command -v javac >/dev/null 2>&1; then
  if ( cd java && javac -d . App.java ) 2>/dev/null; then
    say java "built java/App.class"; ok=$((ok+1))
  else say java "BUILD FAILED"; fail=$((fail+1)); fi
fi

CSC="/c/Windows/Microsoft.NET/Framework64/v4.0.30319/csc.exe"
if [ -f "$CSC" ]; then
  if ( cd cs && "$CSC" /nologo /target:exe /out:app.exe /r:System.Windows.Forms.dll /r:System.Drawing.dll Program.cs ) >/dev/null 2>&1; then
    say csharp "built cs/app.exe"; ok=$((ok+1))
  else say csharp "BUILD FAILED"; fail=$((fail+1)); fi
fi

if [ -f "C:/Ruby34-x64/bin/ruby.exe" ]; then
  if "C:/Ruby34-x64/bin/ruby.exe" rails/bin/selftest.rb >/dev/null 2>&1; then
    say rails "ready (rails 8.1, manifest read)"; ok=$((ok+1))
  else say rails "BOOT FAILED"; fail=$((fail+1)); fi
fi

echo
echo "  built $ok · failed $fail"
exit $((fail > 0 ? 1 : 0))
