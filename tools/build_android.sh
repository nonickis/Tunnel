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
echo "APK: $(ls "$ANDROID"/bin/*.apk)"
