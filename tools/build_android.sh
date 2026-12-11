#!/usr/bin/env bash
# Build an Android APK with Buildozer. Requires Linux/WSL, JDK 17 and SDK/NDK.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ANDROID="$ROOT/android"
BUILD="$ANDROID/_build"

if ! command -v buildozer >/dev/null 2>&1; then
  echo "buildozer не найден: pip install buildozer (в Linux/WSL)" >&2
  exit 1
fi

rm -rf "$BUILD"
mkdir -p "$BUILD"
cp -r "$ROOT/engine" "$BUILD/engine"
cp "$ANDROID/main.py" "$BUILD/main.py"
cp "$ANDROID/buildozer.spec" "$BUILD/buildozer.spec"

if [ ! -d "$ANDROID/assets/xray" ]; then
  echo "ВНИМАНИЕ: android/assets/xray отсутствует. Положите туда xray arm64 и SHA256SUMS." >&2
fi

cd "$BUILD"
buildozer android debug
mkdir -p "$ANDROID/bin"
cp bin/*.apk "$ANDROID/bin/"

# The DrunkLeen updater needs the certifi CA bundle inside the APK: Android has
# no OpenSSL system CA store, so a missing bundle means no HTTPS at all.
if command -v unzip >/dev/null 2>&1; then
  for apk in "$ANDROID"/bin/*.apk; do
    if unzip -l "$apk" | grep -q 'certifi/cacert.pem'; then
      echo "CA bundle: OK ($(basename "$apk"))"
    else
      echo "ВНИМАНИЕ: certifi/cacert.pem не найден в $(basename "$apk")" >&2
    fi
    for package in paramiko cryptography; do
      if unzip -l "$apk" | grep -qi "$package"; then
        echo "SSH package: OK ($package)"
      else
        echo "ОШИБКА: $package не найден в $(basename "$apk"); Android SSH будет недоступен" >&2
        exit 1
      fi
    done
  done
else
  echo "unzip не найден: проверьте вручную: unzip -l <apk> | grep certifi/cacert.pem" >&2
fi
echo "APK: $(ls "$ANDROID"/bin/*.apk)"
