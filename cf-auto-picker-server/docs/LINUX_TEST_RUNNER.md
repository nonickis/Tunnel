# Linux test runner

`tools/linux_test_runner.sh` runs the package checks on a real POSIX host. It
splits what an unprivileged process can prove from what only a real systemd
installation can prove, and it never labels a skipped stage as a pass.

## Stages

| Command | Needs | What actually runs | What it proves |
| --- | --- | --- | --- |
| `sh tools/linux_test_runner.sh --posix` | Linux, Python ≥ 3.10 (3.12 by default), network for pip | fresh virtualenv in a temporary directory; `pytest cf-auto-picker-server/tests`; `audit_export.py --self-test`; `e2e_local.py` | install, re-install, port conflict, the client contract over real HTTP, backup/restore roundtrip, update, schema-downgrade refusal, uninstall — all with real scripts and a real SQLite file. **systemd and the system user are skipped explicitly** (`CFP_SKIP_SYSTEMD=1`, `CFP_NO_ROOT=1`). |
| `sudo sh tools/linux_test_runner.sh --systemd` | root **and** PID 1 is systemd | real `install.sh`, real unit, real service, `/health`, owners and modes, re-install, backup, verified restore, forced update, uninstall with and without `--purge` | a real systemd installation, restart and uninstall. If PID 1 is not systemd, the stage prints `SKIPPED: PID 1 is not systemd on this host` and exits 0 unless `--strict` is given. |
| `sh tools/linux_test_runner.sh --all` | root + systemd | both | both, reported separately |
| `sh tools/linux_test_runner.sh --self-test` | any host with a shell | `sh -n` over every script, temporary-directory and systemd-detection checks | the runner and the shell scripts are syntactically sound; **not** an installation test |

Options: `--no-venv` (use the current interpreter, CI), `--python=PATH`,
`--strict` (a skipped stage is a failure), `--help`.

## Isolation

Every stage uses `mktemp -d` for its prefix:

* `--posix` installs into `<tmp>/opt/cf-auto-picker`, `<tmp>/var/lib/...`,
  `<tmp>/etc/...` and its own SQLite file, then deletes the prefix on exit;
* `--systemd` uses a temporary prefix too, but the unit, the system user and the
  systemd state are real. It removes the unit and purges the test prefix at the
  end, and refuses to touch an existing `/opt/cf-auto-picker` installation
  because all paths come from `CFP_*` overrides.

Nothing in either stage touches a production instance: the runner never uses
`/opt/cf-auto-picker`, `/var/lib/cf-auto-picker` or `/etc/cf-auto-picker`
without a `CFP_*` override, and uses the dedicated user `cfpicker-test` and port
18010 (`CFP_TEST_PORT`, `CFP_TEST_USER`).

## Reading the output

* `PASS:` lines are checks that really ran;
* `SKIPPED:` lines state exactly what did not run and why — that is not a pass;
* `POSIX: PASS` and `SYSTEMD: PASS` are printed only after the corresponding
  stage completed.

## Results

Execution results belong to a specific host and date, not to this document.
The runner was **only** run in `--self-test` mode while the package was being
prepared on Windows (`SELFTEST OK`, all scripts pass `sh -n`). No Linux host,
systemd installation or VPS was available, so `--posix` and `--systemd` have not
been executed yet and must not be reported as passing.

CI (`server-package` job) runs `--posix --no-venv` on `ubuntu-latest` with
Python 3.12; the systemd stage stays manual because GitHub runners do not offer
a usable systemd as PID 1.
