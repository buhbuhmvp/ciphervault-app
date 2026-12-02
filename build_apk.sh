#!/usr/bin/env bash
# Build the CipherVault APK with the duress-wipe plugin.
set -e
set -o pipefail

export JAVA_HOME="C:/Program Files/Java/jdk-21"
export ANDROID_HOME="C:/Users/voodo/AppData/Local/Android/Sdk"
export ANDROID_SDK_ROOT="C:/Users/voodo/AppData/Local/Android/Sdk"
export PATH="/c/Users/voodo/AppData/Local/Gradle812/gradle-8.12/bin:/c/Users/voodo/AppData/Roaming/npm:$PATH"
unset PYTHONHOME
export PYTHONPATH=""
export MSYS_NO_PATHCONV=1

SRC="/f/Projects/CipherVault"
CA="$SRC/cordova_app"

echo "==> syncing current web assets into cordova www"
rm -rf "$CA/www/css" "$CA/www/js"
cp -f "$SRC/index.html" "$CA/www/index.html"
cp -r "$SRC/css" "$CA/www/css"
cp -r "$SRC/js"  "$CA/www/js"
rm -f "$CA/www/css/"*.orig "$CA/www/js/"*.orig
[ -f "$CA/www/js/themes.js" ] && echo "    themes.js  OK" || echo "    themes.js  MISSING"
[ -f "$CA/www/js/vaultcore.js" ] && echo "    vaultcore  OK" || echo "    vaultcore  MISSING"

echo "==> installing duress plugin (idempotent)"
cd "$CA"
cordova plugin remove cv-duress-plugin >/dev/null 2>&1 || true
cordova plugin add "F:/Projects/CipherVault/cv-duress-plugin" 2>&1 | tail -4
cordova plugin list 2>/dev/null | sed 's/^/    /'

echo "==> prepare"
rm -rf "$CA/platforms/android/app/src/main/assets/www"
cordova prepare android 2>&1 | tail -3

echo "==> plugin landed in the platform?"
find "$CA/platforms/android/app/src/main/java" -path "*ciphervault*" -name "*.java" 2>/dev/null | sed 's/^/    /'
[ -f "$CA/platforms/android/app/src/main/res/xml/device_admin.xml" ] \
  && echo "    device_admin.xml OK" || { echo "    device_admin.xml MISSING"; exit 1; }
grep -c "MANAGE_EXTERNAL_STORAGE" "$CA/platforms/android/app/src/main/AndroidManifest.xml" 2>/dev/null | sed 's/^/    manifest MANAGE_EXTERNAL_STORAGE: /'
grep -c "CVDeviceAdminReceiver" "$CA/platforms/android/app/src/main/AndroidManifest.xml" 2>/dev/null | sed 's/^/    manifest receiver: /'

echo "==> gradle assembleDebug"
cd "$CA/platforms/android"
APK="$CA/platforms/android/app/build/outputs/apk/debug/app-debug.apk"
rm -f "$APK"
set +e
gradle assembleDebug 2>&1 | sed -n '/What went wrong/,/^BUILD/p' | head -18
set -e
if [ ! -f "$APK" ]; then echo "!! BUILD FAILED — no APK"; exit 1; fi

mkdir -p "$SRC/apk"
cp -f "$APK" "$SRC/apk/CipherVault-duress.apk"
echo "==> SUCCESS $(ls -la "$SRC/apk/CipherVault-duress.apk" | awk '{printf "%.2f MB", $5/1048576}')"
