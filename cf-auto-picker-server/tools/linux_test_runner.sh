#!/bin/sh
# linux_test_runner.sh — reproduce the package checks on a real POSIX host.
#
#   sh tools/linux_test_runner.sh --posix       # Python 3.12, real POSIX, no systemd
#   sudo sh tools/linux_test_runner.sh --systemd # additionally a real systemd install
#   sudo sh tools/linux_test_runner.sh --all
#   sh tools/linux_test_runner.sh --self-test   # checks the runner itself, no root
#
# --posix needs Linux (or any POSIX with a working venv), Python >= 3.10
# (3.12 by default) and network access for pip.  It builds a fresh virtualenv in
# a temporary directory and runs the package suite there: install, re-install,
# port conflict, contract over real HTTP, backup/restore roundtrip, update,
# schema downgrade refusal and uninstall, each in its own temporary prefix with
# its own SQLite file.  systemd and the system account are skipped explicitly
# inside those tests (CFP_SKIP_SYSTEMD=1, CFP_NO_ROOT=1) — they are NOT proof of
# a real systemd installation.
#
# --systemd is separate and only runs when this process is root and PID 1 is
# systemd; otherwise it reports SKIPPED and never pretends to have run.
set -eu

SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
PACKAGE="$(cd "$SELF_DIR/.." && pwd)"
REPO="$(cd "$PACKAGE/.." && pwd)"

MODE=posix
STRICT=0
PYTHON_BIN="${PYTHON:-python3.12}"
USE_VENV=1
PORT="${CFP_TEST_PORT:-18010}"
SYSTEM_USER="${CFP_TEST_USER:-cfpicker-test}"

usage() {
    cat <<'EOF'
usage: linux_test_runner.sh [--posix|--systemd|--all|--self-test] [options]

  --posix        package suite in a fresh virtualenv (default)
  --systemd      real install/update/backup/restore/uninstall through systemd
  --all          --posix then --systemd
  --self-test    validate the runner and the shell scripts, no root, no Linux
  --strict       treat SKIPPED results as failures
  --no-venv      use the current interpreter instead of a fresh virtualenv
  --python=PATH  interpreter for --posix (default python3.12)
EOF
}

say() { printf '%s\n' "==> $*"; }
ok() { printf 'PASS: %s\n' "$*"; }
skip() { printf 'SKIPPED: %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

for arg in "$@"; do
    case "$arg" in
        --posix) MODE=posix ;;
        --systemd) MODE=systemd ;;
        --all) MODE=all ;;
        --self-test) MODE=selftest ;;
        --strict) STRICT=1 ;;
        --no-venv) USE_VENV=0 ;;
        --python=*) PYTHON_BIN="${arg#--python=}" ;;
        -h|--help) usage; exit 0 ;;
        *) echo "error: unknown argument: $arg" >&2; usage >&2; exit 64 ;;
    esac
done

is_linux() { [ "$(uname -s)" = Linux ]; }

systemd_is_pid1() {
    [ -d /run/systemd/system ] || return 1
    command -v systemctl >/dev/null 2>&1 || return 1
    [ "$(ps -p 1 -o comm= 2>/dev/null || true)" = systemd ]
}

need_skip() {
    if [ "$STRICT" = 1 ]; then
        fail "$1"
    fi
    skip "$1"
    exit 0
}

check_scripts() {
    for script in "$PACKAGE/install.sh" "$PACKAGE/update.sh" "$PACKAGE/backup.sh" \
                  "$PACKAGE/restore.sh" "$PACKAGE/uninstall.sh" \
                  "$PACKAGE/installer/lib.sh" "$PACKAGE/tools/audit-export.sh" \
                  "$PACKAGE/tools/linux_test_runner.sh" "$SELF_DIR/e2e_local.py"; do
        if [ ! -f "$script" ]; then
            fail "missing file: $script"
        fi
    done
    for script in "$PACKAGE"/*.sh "$PACKAGE/installer/lib.sh" "$PACKAGE/tools"/*.sh; do
        sh -n "$script" || fail "syntax error in $script"
    done
    ok "all shell scripts pass 'sh -n'"
}

run_posix() {
    say "POSIX suite (no systemd, no root)"
    is_linux || fail "--posix needs a real Linux host (got $(uname -s)); use a Linux VPS or VM"
    command -v "$PYTHON_BIN" >/dev/null 2>&1 || fail "$PYTHON_BIN not found (install python3.12 or pass --python=)"
    "$PYTHON_BIN" - <<'PY' || fail "Python 3.10 or newer is required"
import sys
raise SystemExit(0 if sys.version_info >= (3, 10) else 1)
PY
    say "interpreter: $("$PYTHON_BIN" -c 'import sys; print(sys.version.split()[0])') on $(uname -s) $(uname -m)"

    WORK="$(mktemp -d "${TMPDIR:-/tmp}/cfp-linux-XXXXXX")"
    trap 'rm -rf "$WORK"' EXIT INT TERM
    say "temporary prefix: $WORK"

    RUNNER="$PYTHON_BIN"
    if [ "$USE_VENV" = 1 ]; then
        say "creating a fresh virtualenv"
        "$PYTHON_BIN" -m venv "$WORK/venv" || fail "python3 -m venv failed (install python3-venv)"
        "$WORK/venv/bin/python" -m pip install --quiet --upgrade pip || fail "pip upgrade failed"
        # requirements-dev.txt = runtime + pytest + httpx; the test client lives
        # there so a fresh venv can run the suite (a new starlette requires
        # httpx2 instead, which is installed separately when it exists)
        "$WORK/venv/bin/python" -m pip install --quiet -r "$PACKAGE/requirements-dev.txt" \
            || fail "dependency installation failed (network access is required)"
        "$WORK/venv/bin/python" -m pip install --quiet httpx2 >/dev/null 2>&1 || true
        "$WORK/venv/bin/python" - <<'PY' || fail "no HTTP test client (httpx or httpx2) is installed"
import importlib.util
raise SystemExit(0 if (importlib.util.find_spec("httpx2") or importlib.util.find_spec("httpx")) else 1)
PY
        RUNNER="$WORK/venv/bin/python"
    else
        "$RUNNER" -c 'import fastapi, pytest, uvicorn' \
            || fail "the selected interpreter lacks fastapi/uvicorn/pytest"
    fi

    say "package suite: install, re-install, contract, backup/restore, update, uninstall"
    ( cd "$REPO" && "$RUNNER" -m pytest "$PACKAGE/tests" -o addopts="" -q -rs ) \
        || fail "package tests failed"
    ok "package suite passed (installer lifecycle uses real scripts and a real SQLite file)"

    say "audit export self-test (allowlist, secret stop, checksums, repeatability)"
    "$RUNNER" "$SELF_DIR/audit_export.py" --self-test || fail "audit export self-test failed"
    ok "audit export self-test passed"

    say "HTTP cycle against a real uvicorn on loopback with a temporary database"
    ( cd "$REPO" && "$RUNNER" "$SELF_DIR/e2e_local.py" ) || fail "e2e_local failed"
    ok "end-to-end client cycle passed"

    printf 'POSIX: PASS (no systemd, no root, real POSIX, real SQLite)\n'
}

run_systemd() {
    say "systemd integration (real unit, real service)"
    [ "$(id -u)" -eq 0 ] || need_skip "systemd integration needs root; run with sudo"
    systemd_is_pid1 || need_skip "PID 1 is not systemd on this host"

    command -v "$PYTHON_BIN" >/dev/null 2>&1 || PYTHON_BIN=python3
    command -v "$PYTHON_BIN" >/dev/null 2>&1 || fail "python3 not found"

    WORK="$(mktemp -d "${TMPDIR:-/tmp}/cfp-systemd-XXXXXX")"
    trap 'systemctl disable --now cf-auto-picker.service >/dev/null 2>&1 || true; rm -rf "$WORK"' EXIT INT TERM

    export CFP_APP_DIR="$WORK/opt/cf-auto-picker"
    export CFP_DATA_DIR="$WORK/var/lib/cf-auto-picker"
    export CFP_CONFIG_DIR="$WORK/etc/cf-auto-picker"
    export CFP_UNIT_DIR=/etc/systemd/system
    export CFP_BIND_HOST=127.0.0.1
    export CFP_BIND_PORT="$PORT"
    export CFP_SNI=example.test
    export CFP_PUBLIC_BASE_URL="http://127.0.0.1:$PORT"
    export CFP_SYSTEM_USER="$SYSTEM_USER"
    export CFP_PYTHON="$PYTHON_BIN"

    say "1/6 install"
    sh "$PACKAGE/install.sh" || fail "install.sh failed"
    systemctl is-active --quiet cf-auto-picker.service || fail "service is not active"
    curl -fsS --max-time 5 "http://127.0.0.1:$PORT/health" >/dev/null \
        || fail "/health did not answer"
    ok "service active, /health ok"

    say "2/6 owners and modes"
    [ "$(stat -c '%U:%G %a' "$CFP_CONFIG_DIR/cf-auto-picker.env")" = "root:$SYSTEM_USER 600" ] \
        || fail "env file ownership/mode is wrong: $(stat -c '%U:%G %a' "$CFP_CONFIG_DIR/cf-auto-picker.env")"
    [ "$(stat -c '%U:%G' "$CFP_APP_DIR")" = "root:root" ] || fail "app dir is not root:root"
    [ "$(stat -c '%U:%G' "$CFP_DATA_DIR")" = "$SYSTEM_USER:$SYSTEM_USER" ] \
        || fail "data dir is not $SYSTEM_USER:$SYSTEM_USER"
    ok "config root:$SYSTEM_USER 600, app root:root, data $SYSTEM_USER"

    say "3/6 re-install keeps configuration and data"
    sh "$PACKAGE/install.sh" >/dev/null || fail "second install.sh failed"
    ( cd "$CFP_APP_DIR" && PYTHONPATH="$CFP_APP_DIR" "$CFP_APP_DIR/venv/bin/python" \
        -m app.cli create-invite ) >/dev/null || fail "create-invite failed"
    ( cd "$CFP_APP_DIR" && PYTHONPATH="$CFP_APP_DIR" "$CFP_APP_DIR/venv/bin/python" \
        -m app.cli list-devices ) >/dev/null || fail "list-devices failed"
    ok "re-install kept configuration and database"

    say "4/6 backup and verified restore into a directory"
    BACKUP="$(sh "$PACKAGE/backup.sh" | tail -n 1)"
    [ -f "$BACKUP" ] || fail "backup.sh did not produce an archive"
    sh "$PACKAGE/restore.sh" --from "$BACKUP" --check-only | grep -q "manifest ok" \
        || fail "restore --check-only did not verify the archive"
    sh "$PACKAGE/restore.sh" --from "$BACKUP" --to "$WORK/restored" >/dev/null \
        || fail "restore into a directory failed"
    [ -f "$WORK/restored/data.sqlite3" ] || fail "restored database is missing"
    ok "backup verified and restored"

    say "5/6 forced update keeps data"
    CFP_FORCE_UPDATE=1 sh "$PACKAGE/update.sh" || fail "update.sh failed"
    systemctl is-active --quiet cf-auto-picker.service || fail "service stopped after update"
    ( cd "$CFP_APP_DIR" && PYTHONPATH="$CFP_APP_DIR" "$CFP_APP_DIR/venv/bin/python" \
        -m app.cli list-devices ) | grep -q "total:" || fail "data lost after update"
    ok "update kept the database and the service"

    say "6/6 uninstall removes the unit and keeps data"
    sh "$PACKAGE/uninstall.sh" >/dev/null || fail "uninstall.sh failed"
    systemctl is-active --quiet cf-auto-picker.service && fail "service still active"
    [ -f "$CFP_DATA_DIR/data.sqlite3" ] || fail "uninstall without --purge deleted data"
    sh "$PACKAGE/uninstall.sh" --purge --yes >/dev/null || fail "uninstall --purge failed"
    [ ! -d "$CFP_DATA_DIR" ] || fail "--purge did not remove the data directory"
    ok "uninstall kept then purged data as documented"

    printf 'SYSTEMD: PASS (real unit, real service, real files)\n'
}

run_selftest() {
    say "runner self-test"
    check_scripts
    TMP="$(mktemp -d "${TMPDIR:-/tmp}/cfp-runner-XXXXXX")" || fail "mktemp failed"
    [ -d "$TMP" ] || fail "temporary directory was not created"
    rm -rf "$TMP"
    if systemd_is_pid1; then
        say "systemd detected as PID 1"
    else
        say "systemd not detected as PID 1 (the --systemd stage would report SKIPPED)"
    fi
    "$PYTHON_BIN" -c 'import sys; print("python:", sys.version.split()[0])' 2>/dev/null \
        || say "python3.12 not on PATH (only --posix needs it)"
    ok "self-test passed"
    printf 'SELFTEST OK\n'
}

case "$MODE" in
    selftest) run_selftest ;;
    posix) run_posix ;;
    systemd) run_systemd ;;
    all) run_posix; run_systemd ;;
esac
