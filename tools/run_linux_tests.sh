#!/usr/bin/env bash
# Linux test entry point: full suite plus the real POSIX flock tests.
#
#   tools/run_linux_tests.sh              # full pytest, then real flock
#   tools/run_linux_tests.sh --posix-only # real flock only (CI step)
#
# The POSIX run must not silently skip: a skip means the real OS lock was never
# exercised, so the script exits non-zero instead of reporting a green build.
set -euo pipefail
cd "$(dirname "$0")/.."

# Use the active interpreter by default; CI and Termux both provide ``python``.
PYTHON="${PYTHON:-python}"
mode="${1:-all}"
if [ "$mode" = "all" ]; then
  "$PYTHON" -m pytest -o addopts="" -q
fi

set +e
output="$("$PYTHON" -m pytest -o addopts="" -q -rs tests/test_posix_flock_linux.py 2>&1)"
status=$?
set -e
printf '%s\n' "$output"

if [ "$status" -ne 0 ]; then
  exit "$status"
fi
if printf '%s\n' "$output" | grep -Eq '[0-9]+ skipped'; then
  echo "error: the real POSIX flock tests were skipped; this host has no flock" >&2
  exit 1
fi
if ! printf '%s\n' "$output" | grep -Eq '[0-9]+ passed'; then
  echo "error: the real POSIX flock tests did not report a pass" >&2
  exit 1
fi
echo "real POSIX flock tests passed"
