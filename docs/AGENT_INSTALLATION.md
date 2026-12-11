# Auto-Picker agent: install, upgrade, rollback

The agent is a standalone, stdlib-only HTTP service in `agent/`. It is not a
remote shell: its API exposes fixed status, 3x-ui read-only, Auto-Picker
read-only, backup and operation endpoints. The application reaches it through
the SSH `direct-tcpip` channel; the service listens on `127.0.0.1` by default.

## Package

`engine/cfpicker/servers/agent_package.py` builds a deterministic gzip archive
from `agent/` (Python sources only, no `__pycache__`) and records a SHA-256. The
archive contains `agent/` plus an `AGENT_VERSION` marker. The installer downloads
the archive only through the SSH engine, verifies its SHA-256 on the remote side,
then extracts it under `/opt/cloudflare-picker-agent/app`.

## Installation stages

1. Inspect the host through the existing SSH engine (OS, arch, disk, systemd,
   Python, install root). No host key is accepted automatically.
2. Upload the archive and verify SHA-256. A mismatch stops before extraction.
3. Create the dedicated `cfp-agent` system user and `/opt/...` install tree.
4. Install the archive and create the config directory
   `/etc/cloudflare-picker-agent` (mode 0750, root:cfp-agent).
5. Generate a per-server bearer token locally; only the PBKDF2-SHA256 hash is
   written into `config.json` (mode 0640). The plaintext token is encrypted into
   the application-side per-server credential file and is never written to the
   server registry, exports, operations or logs.
6. Install `cloudflare-picker-agent.service`, enable it and start it.
7. Check `GET http://127.0.0.1:8765/health` and an authenticated
   `GET /api/v1/system`. Failure is reported and the service is not registered as
   online.

Repeated install without `force` returns the existing running state. A failed
install can be resumed safely; it never duplicates the systemd unit or overwrites
an existing credential. It never edits 3x-ui, Xray or an existing Auto-Picker.

## Upgrade and rollback

Upgrade keeps the previous install tree in `<install_dir>.previous`, installs the
verified archive, restarts the unit and performs the health/auth checks. If any
step fails, it stops the new unit, restores the previous tree and configuration,
restarts it and records the failure. An explicit rollback follows the same path.
Uninstall removes only the agent unit and its install/config/data paths; it does
not remove 3x-ui, Xray, the existing Auto-Picker, client data or other units.

## Runtime configuration

`/etc/cloudflare-picker-agent/config.json` contains the bind address (loopback by
default), port, server ID, token hash, data directory and optional read-only
credential file paths. To connect the agent to an existing 3x-ui API, place the
3x-ui API token in `/etc/cloudflare-picker-agent/xui.token`, readable by the
`cfp-agent` group. Auto-Picker admin credentials are not copied by the installer;
configure an existing local Auto-Picker admin token through the same protected
directory (`AUTOPICKER_ADMIN_TOKEN` in the unit environment or a protected
token file) when that integration is enabled.

The installer sets `ProtectHome=true`, so it deliberately does not rely on files
under `/home`. Do not store plaintext tokens in the config file or in command
arguments.

## What was verified here

The archive build, checksum verification, idempotent installer command plan,
upgrade/rollback plan, health/auth failure handling and mock SSH lifecycle are
covered by tests. A real systemd installation requires a disposable Linux host
with systemd; none was available on this Windows machine, so no production or
test-VPS installation is claimed. The Desktop action is labelled **Install real**
and the application reports the actual stage failure if the host lacks systemd or
Python.

## Linux compatibility layer (№21.12.2)

Установка на Ubuntu 22.04/24.04 и Debian 12/13 проходит через единый слой
`engine/cfpicker/servers/os_capabilities.py` (см. `docs/LINUX_COMPATIBILITY.md`).

* До изменений: структурный разбор `/etc/os-release`, архитектура, рабочий
  systemd (`systemctl list-units`), python3 >= 3.9, apt, root/sudo, свободное
  место. Неподдерживаемая цель отклоняется с причиной.
* Зависимости: `dpkg-query` определяет отсутствующие пакеты
  (`python3`, `python3-venv`, `tar`, `curl`, `ca-certificates`);
  `apt-get install -y --no-install-recommends` ставит только их.
  `apt-get update` — только при неудачной установке, без upgrade/dist-upgrade.
* Архив проверяется до загрузки (`validate_agent_archive`: абсолютные пути,
  `..`, symlink/hardlink, посторонние файлы, лимиты), после загрузки —
  SHA-256 и повторный листинг `tar -tzf` на сервере.
* Успех подтверждается `systemctl is-active`, `/health` и авторизованным
  `/api/v1/system`; при провале собираются `systemctl status` и
  `journalctl -n 20`. При смене версии unit и config перезаписываются,
  `previous_version` сохраняется в шаге `config`.
* Повторный запуск идемпотентен: существующий config не перезаписывается,
  если версия не изменилась; после аварийного завершения установка
  продолжается без дублей сервиса/конфига.

## Ownership (№21.12.7)

An installation belongs to the physical VPS, not to a server card. The agent
uses one fixed unit, one `config.json`, one data directory and one loopback
port, so a host supports exactly one installation. The owner is recorded on the
host in `/etc/cloudflare-picker-agent/owner.json` (`schema_version`, `server_id`,
`server_name`, `endpoint`, `service_name`, `config_path`, `install_dir`, `port`,
`claimed_at`; mode 0640, root) and is read over SSH before a token is generated.

* the owner card may install, repair, upgrade, roll back and uninstall;
* any other card — including an explicit duplicate profile of the same endpoint —
  gets `AgentOwnershipError` and leaves token, config and marker untouched;
* `ServerService.install_real_agent(..., takeover=True)` is the only way to move
  the installation to another card; it is never implied by a retry;
* uninstall removes the marker, so the next install can claim the host.

`AgentInstaller` runs an `ownership` step before its first write and writes the
marker after the config. Because the marker lives on the host, the rule survives
a deleted local registry, a reinstall or a different desktop.

## Exit codes and systemd

`python -m agent.main` has exactly two failure classes:

| exit | meaning | examples |
| --- | --- | --- |
| 2 | configuration error (`AgentConfigError`) | invalid JSON, missing file, wrong field type, out-of-range value, malformed token hash |
| 1 | runtime error | server could not be created; the serving thread raised |
| 0 | clean shutdown (SIGTERM/SIGINT) | unit stop |

The unit uses `Restart=on-failure` with `RestartPreventExitStatus=2`: a corrupt
config leaves the unit `failed` instead of a restart loop, and a fixed config
starts normally with a plain `systemctl restart`.

## Component adapters

`engine/cfpicker/servers/components.py` exposes one thin contract over the
existing `AgentClient` and the persisted `agent_snapshot.json` (no second state
store): `discover`, `inspect`, `health`, `status`, `diagnostics`, plus
`ComponentStatus` with `installed`, `running`, `health`, `version`, `last_check`,
`last_success`, `last_error`, `operation_state`, `capabilities`, `configuration`
and `error_kind`. Mutation capabilities are declared only where implemented —
currently only for the agent (`install`, `restart`, `repair`, `update`,
`rollback`, `uninstall`); 3x-ui and Auto-Picker are read-only.

Unknown facts stay `None`/`"unknown"`; they are never reported as `STOPPED` or
`NOT_INSTALLED`. A live probe decides `health`, while `last_success` comes from
the normal dashboard refresh. Failures are typed (`authentication`, `network`,
`permission`, `unsupported`, `configuration`, `service`, `timeout`, `internal`)
and diagnostics pass through redaction for tokens, passwords, Bearer headers and
PBKDF2 hashes.
