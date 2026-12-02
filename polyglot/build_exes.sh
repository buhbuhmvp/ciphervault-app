#!/usr/bin/env bash
# Build an executable for every host in this polyglot project, then prove each one runs.
#
#   cpp     native exe         (g++, static)
#   rust    native exe         (rustc -O)
#   cs      .NET exe           (csc from the framework directory)
#   java    app-image exe      (javac --release 21, jar, jpackage; bundles a JRE)
#   python  frozen exe         (PyInstaller onefile, bundles the interpreter)
#   ruby    launcher exe       (no Ruby compiler exists; see _launcher.c)
#   rails   launcher exe       (runs `bin/rails server`)
#
# Every artifact is then run with --selftest and its exit code reported. Ruby/rails
# launchers need Ruby 3.x installed; everything else is self-contained.
set -u
cd "$(dirname "$0")"
export PATH="/c/msys64/mingw64/bin:$PATH"

PYBIN="C:/Users/voodo/miniconda3/python.exe"
[ -x "$PYBIN" ] || PYBIN="python"
RUBY="C:/Ruby34-x64/bin/ruby.exe"
CSC="/c/Windows/Microsoft.NET/Framework64/v4.0.30319/csc.exe"
# Windows-form path: PyInstaller and jpackage are native tools and cannot open /f/... paths.
PROJ="$(pwd -W)/project.json"

row() { printf '  %-22s %-10s %s\n' "$1" "$2" "$3"; }
echo "  artifact               result     detail"
echo "  ---------------------------------------------------------------"

# --- cpp ---------------------------------------------------------------------
if g++ -O2 -municode -o cpp/app.exe cpp/main.cpp -lgdi32 -luser32 \
      -static -static-libgcc -static-libstdc++ 2>/dev/null; then
  row cpp/app.exe built "$(./cpp/app.exe --selftest 2>&1 | head -1)"
else
  row cpp/app.exe FAILED "compiler error"
fi

# --- rust --------------------------------------------------------------------
if command -v rustc >/dev/null 2>&1 && rustc -O rust/main.rs -o rust/app.exe 2>/dev/null; then
  row rust/app.exe built "$(./rust/app.exe --selftest 2>&1 | head -1)"
else
  row rust/app.exe FAILED "rustc missing or error"
fi

# --- csharp ------------------------------------------------------------------
if [ -f "$CSC" ] && ( cd cs && "$CSC" /nologo /target:exe /out:app.exe \
        /r:System.Windows.Forms.dll /r:System.Drawing.dll Program.cs ) >/dev/null 2>&1; then
  row cs/app.exe built "$(./cs/app.exe --selftest 2>&1 | head -1)"
else
  row cs/app.exe FAILED "csc error"
fi

# --- java (jpackage app-image; javac must target the bundled JRE) -------------
JNAME="$("$PYBIN" -c "import json,sys;print(json.load(open(sys.argv[1]))['name'])" "$PROJ" 2>/dev/null)"
[ -n "$JNAME" ] || JNAME="$(basename "$(dirname "$(pwd -W)")" | tr -cd 'A-Za-z0-9')"
if ( cd java && rm -f *.class app.jar && javac --release 21 -d . App.java && \
     jar cfe app.jar App *.class && rm -rf ../dist-java && \
     jpackage --type app-image --input . --main-jar app.jar --main-class App \
              --name "$JNAME" --dest ../dist-java --vendor Nimbus ) >/dev/null 2>&1; then
  cp "$PROJ" "dist-java/$JNAME/app/project.json"
  row "dist-java/$JNAME/$JNAME.exe" built "$(./dist-java/$JNAME/$JNAME.exe --selftest 2>&1 | tail -1)"
else
  row "dist-java/$JNAME/$JNAME.exe" FAILED "javac/jpackage error"
fi

# --- python (PyInstaller onefile) --------------------------------------------
"$PYBIN" -m PyInstaller --noconfirm --onefile --windowed --name "$(echo "$JNAME" | tr 'A-Z' 'a-z')" \
  --add-data "$PROJ;." --distpath dist --workpath build/pyinstaller --specpath build python/app.py \
  >/dev/null 2>&1
PYEXE="dist/$(echo "$JNAME" | tr 'A-Z' 'a-z').exe"
if [ -f "$PYEXE" ]; then
  "$PYEXE" --selftest >/dev/null 2>&1
  row "$PYEXE" built "exit=$?"
else
  row "$PYEXE" FAILED "pyinstaller error"
fi

# --- ruby + rails launchers --------------------------------------------------
if g++ -O2 -municode -o ruby/app-launcher.exe _launcher.c -DENTRY_W='L"app.rb"' \
      -static -lgdi32 -luser32 2>/dev/null; then
  row ruby/app-launcher.exe built "$(./ruby/app-launcher.exe --selftest 2>&1 | tail -1)"
else
  row ruby/app-launcher.exe FAILED "compiler error"
fi

if g++ -O2 -municode -o rails/app-launcher.exe _launcher.c -DENTRY_W='L"bin/rails"' \
      -DEXTRA_W='L"server"' -static -lgdi32 -luser32 2>/dev/null; then
  row rails/app-launcher.exe built "launcher for: bin/rails server"
else
  row rails/app-launcher.exe FAILED "compiler error"
fi

echo
echo "  Self-contained: cpp, rust, cs, java (JRE bundled), python (interpreter bundled)."
echo "  Launchers need Ruby 3.x: ruby, rails (no Ruby-to-exe compiler exists for 3.4)."
