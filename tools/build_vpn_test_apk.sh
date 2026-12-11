#!/usr/bin/env bash
# Build a debug APK containing only the VPN module (Java + prebuilt forwarder).
#
# Why this exists: the full application is a python-for-android build that needs
# a Linux host with Buildozer/p4a/NDK.  The VPN module itself does not: it is
# Java compiled by javac plus `libhev-socks5-tunnel.so`, and every tool needed to
# package it (aapt2, d8, zipalign, apksigner) ships in the Android SDK
# build-tools.  This script produces an installable debug APK on Windows.
#
#   bash tools/build_vpn_test_apk.sh
#
# Prerequisites (verified by the script, with an actionable message if missing):
#   * Android SDK with build-tools and one platform (android.jar)
#   * a JDK (Android Studio's bundled JBR is used when present)
#   * android/libs/hev-htproxy.jar and android/libs/<abi>/libhev-socks5-tunnel.so
#     -> python tools/fetch_vpn_forwarder.py --android
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$LOCALAPPDATA/Android/Sdk}}"
BUILD_TOOLS="${SDK}/build-tools/$(ls "${SDK}/build-tools" | sort | tail -1)"
PLATFORM_JAR="$(ls -d "${SDK}/platforms"/android-*/android.jar | sort | tail -1)"
JAVAC="${JAVAC:-/c/Program Files/Android/Android Studio/jbr/bin/javac.exe}"
KEYTOOL="${KEYTOOL:-/c/Program Files/Android/Android Studio/jbr/bin/keytool.exe}"
# d8/apksigner are .bat wrappers that need a JDK; Android Studio ships one.
JBR_DIR="C:/Program Files/Android/Android Studio/jbr"
if [ -z "${JAVA_HOME:-}" ] && [ -d "${JBR_DIR}" ]; then
    export JAVA_HOME="${JBR_DIR}"
fi

OUT="${ROOT}/android/build/vpn-test"
LIBJAR="${ROOT}/android/libs/hev-htproxy.jar"
SRC_MODULE="${ROOT}/android/native/java"
SRC_APP="${ROOT}/android/native/testapp/java"
MANIFEST="${ROOT}/android/native/testapp/AndroidManifest.xml"
APK="${ROOT}/android/build/cfpicker-vpn-test-debug.apk"

say() { printf '%s\n' "$*"; }
fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

[ -d "${BUILD_TOOLS}" ] || fail "build-tools not found in ${SDK}"
[ -f "${PLATFORM_JAR}" ] || fail "android.jar not found in ${SDK}/platforms"
[ -x "${JAVAC}" ] || javac -version >/dev/null 2>&1 || fail "no javac (set JAVAC=/path/to/javac)"
if [ ! -x "${JAVAC}" ]; then JAVAC="javac"; fi

ABI="arm64-v8a"
SO="${ROOT}/android/libs/${ABI}/libhev-socks5-tunnel.so"
[ -f "${LIBJAR}" ] || fail "missing ${LIBJAR} (python tools/fetch_vpn_forwarder.py --android)"
[ -f "${SO}" ] || fail "missing ${SO} (python tools/fetch_vpn_forwarder.py --android)"

rm -rf "${OUT}"
mkdir -p "${OUT}/classes" "${OUT}/dex" "${ROOT}/android/build"

# The project path contains a space ("Cloudflare Picker"), so every javac step
# runs from the project root with relative source paths and a ';' classpath
# separator (Java's Windows separator). This is what makes the build work from a
# path with spaces instead of failing on argument splitting.
cd "${ROOT}"
CP="${PLATFORM_JAR};${LIBJAR}"

say "== javac (module + test activity) =="
find android/native/java android/native/testapp/java -name '*.java' > "${OUT}/sources.txt"
"${JAVAC}" -source 17 -target 17 -Xlint:-options \
    -classpath "${CP}" \
    -d "${OUT}/classes" \
    @"${OUT}/sources.txt"
# Relative paths only: an @argfile is read by the JVM itself, so MSYS path
# conversion does not apply to it (/c/... would become \c\...).
find android/build/vpn-test/classes -name '*.class' > "${OUT}/classes.txt"
say "   classes: $(wc -l < "${OUT}/classes.txt")"

# hev-htproxy.jar must be dexed into the APK: CfTunForwarder reaches
# hev.htproxy.TProxyService reflectively, so a missing class only shows up on a
# device as "hev.htproxy.TProxyService is not packaged".
say "== d8 =="
"${BUILD_TOOLS}/d8.bat" --min-api 26 --lib "${PLATFORM_JAR}" --output "${OUT}/dex" \
    @"${OUT}/classes.txt" "${LIBJAR}"
ls -la "${OUT}/dex"

say "== aapt2 link =="
"${BUILD_TOOLS}/aapt2.exe" link -o "${OUT}/base.apk" -I "${PLATFORM_JAR}" \
    --manifest "${MANIFEST}" --min-sdk-version 26 --target-sdk-version 34

say "== package dex + native library =="
cp "${OUT}/base.apk" "${OUT}/unsigned.apk"
PYTHON="${PYTHON:-${ROOT}/.venv/Scripts/python.exe}"
[ -x "${PYTHON}" ] || PYTHON="python"
# No `zip` in Git Bash: Python's zipfile appends entries to the APK in place.
"${PYTHON}" - <<'PY'
import pathlib, zipfile

out = pathlib.Path("android/build/vpn-test")
apk = out / "unsigned.apk"
# Every fetched ABI is packaged: an arm64 phone needs arm64-v8a, while an
# x86_64 emulator (if a hypervisor ever exists here) needs x86_64.
so_files = sorted(pathlib.Path("android/libs").glob("*/libhev-socks5-tunnel.so"))
# The Xray engine ships as a native library (libxray.so): with targetSdk >= 29
# Android refuses to exec a binary from the app's writable data dir, so the
# on-device datapath test runs it from the read-only native lib dir instead.
engine = pathlib.Path("132/cf-auto-picker/bin/xray")
with zipfile.ZipFile(apk, "a", zipfile.ZIP_DEFLATED) as archive:
    archive.write(out / "dex" / "classes.dex", "classes.dex")
    for so in so_files:
        archive.write(so, f"lib/{so.parent.name}/{so.name}")
    if engine.is_file():
        archive.write(engine, "lib/arm64-v8a/libxray.so")
    names = archive.namelist()
print("  entries:", [name for name in names if name == "classes.dex" or name.endswith(".so")])
PY

say "== zipalign + sign =="
KS="${HOME}/.android/debug.keystore"
if [ ! -f "${KS}" ]; then
    "${KEYTOOL}" -genkeypair -v -keystore "${KS}" -storepass android -keypass android \
        -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 10000 \
        -dname "CN=Android Debug,O=Android,C=US" >/dev/null
fi
"${BUILD_TOOLS}/zipalign.exe" -f 4 "${OUT}/unsigned.apk" "${OUT}/aligned.apk"
"${BUILD_TOOLS}/apksigner.bat" sign --ks "${KS}" --ks-pass pass:android \
    --key-pass pass:android --out "${APK}" "${OUT}/aligned.apk"
"${BUILD_TOOLS}/apksigner.bat" verify --print-certs "${APK}" | head -5

say "== result =="
say "APK: ${APK} ($(du -h "${APK}" | cut -f1))"
"${BUILD_TOOLS}/aapt.exe" dump badging "${APK}" | head -6
say ""
say "Install on a device (needs a phone, not an emulator without hypervisor):"
say "  adb install -r '${APK}'"
say "  adb shell am start -n com.dontpanicma.cloudflarepicker.vpntest/.VpnTestActivity"
say "The activity needs a reachable SOCKS5 engine on 127.0.0.1:1080 with Xray"
say "running (the Python app starts it); otherwise the data-plane probe fails"
say "honestly with data_plane_failed."
