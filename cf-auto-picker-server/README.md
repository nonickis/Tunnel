# CF Auto-Picker Server

Standalone, portable Cloudflare Auto-Picker backend for any Linux VPS. It is
the production service from the owner's server, extracted into an installable
package: same API, same database model, same pool and subscription rules,
without any dependency on a particular host, domain, UUID or token.

The product is one of three independent components that may share a VPS:

| Component | Responsibility |
| --- | --- |
| **CF Auto-Picker Server** (this package) | API, devices, registration, tokens, SQLite, history, active pools, subscriptions, diagnostics |
| **Termux client** (on the phone) | downloads Cloudflare ranges, scans, Xray, XHTTP/WS checks, uploads results |
| **Multi-VPS Admin Agent** (separate project) | system info, services, monitoring, VPS administration |

They never call each other's internals; the server has no scanner, no proxy and
no shell endpoint.

---

## Requirements

* Linux with systemd (Ubuntu 20.04+/Debian 11+, Fedora 36+, RHEL/Rocky 9+,
  Arch, Alpine with OpenRC is unsupported for the unit).
* Python **3.10+** with `venv` (`python3-venv` on Debian/Ubuntu).
* `tar`, and `curl` for the health check (a Python fallback exists).
* 1 CPU core, 256 MB RAM, ~150 MB disk (virtualenv dominates).
* x86_64 or aarch64; other architectures work but are untested.
* An Xray/3x-ui inbound already serving XHTTP (443) and WS (2053) for the
  Cloudflare-fronted hostname — this package does **not** install Xray.

## Install

```bash
tar -xzf cf-auto-picker-server-1.0.4.tar.gz
cd cf-auto-picker-server
sudo ./install.sh
```

The installer detects the distribution and architecture, checks dependencies
and privileges, creates the dedicated system user `cfpicker`, the application
directory `/opt/cf-auto-picker`, the data directory `/var/lib/cf-auto-picker`
and the configuration `/etc/cf-auto-picker/cf-auto-picker.env` (mode 600),
generates the token pepper and admin token, builds a virtualenv, installs
dependencies, creates and migrates the SQLite database, installs and starts
`cf-auto-picker.service`, and verifies `/health`.

It never opens a public port and never touches other services. Re-running it is
safe: existing configuration and data are kept (`--force-config` regenerates
the secrets and keeps a backup of the old file).

After installing, set your own values and restart:

```bash
sudo $EDITOR /etc/cf-auto-picker/cf-auto-picker.env   # CFP_SNI, CFP_PUBLIC_BASE_URL, ports
sudo systemctl restart cf-auto-picker
```

Environment overrides for the installer: `CFP_APP_DIR`, `CFP_DATA_DIR`,
`CFP_CONFIG_DIR`, `CFP_UNIT_DIR`, `CFP_BIND_HOST`, `CFP_BIND_PORT`, `CFP_SNI`,
`CFP_PUBLIC_BASE_URL`, `CFP_SYSTEM_USER`, `CFP_PYTHON`.

## Publish the API

Keep `CFP_BIND_HOST=127.0.0.1` and expose only the client endpoints:

* nginx: `config/nginx.example.conf`
* Cloudflare Tunnel: `config/cloudflared-ingress.example.yml`

The admin API (`/api/admin/*`) is intentionally not routed by either example.

## Registration and first device

```bash
cd /opt/cf-auto-picker/app
sudo -u cfpicker env PYTHONPATH=/opt/cf-auto-picker/app \
  /opt/cf-auto-picker/venv/bin/python -m app.cli create-invite
```

The invite code (`cfi_…`) is printed once and can be used exactly once. The
scanner posts it to `/api/register` and receives its own API token, subscription
token and VLESS UUID.

## API

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| GET | `/health` | – | liveness |
| GET | `/api/version` | – | server/schema version |
| POST | `/api/register` | invite code | create a device, return credentials |
| POST | `/api/scan` | `Bearer <scan token>` | upload verified nodes |
| GET | `/sub/{token}` | path token | personal base64 VLESS subscription |
| GET | `/api/me`, `/api/pool` | `Bearer <scan token>` | self-diagnostics |
| GET | `/api/admin/version` | `X-Admin-Token` | server/schema/admin versions |
| GET | `/api/admin/devices` | `X-Admin-Token` | device list with counts |
| GET | `/api/admin/devices/{id}` | `X-Admin-Token` | one device |
| GET | `/api/admin/devices/{id}/pool` | `X-Admin-Token` | active pool |
| GET | `/api/admin/devices/{id}/history` | `X-Admin-Token` | bounded history |
| GET | `/api/admin/invites` | `X-Admin-Token` | invite bookkeeping |
| POST | `/api/admin/invite` | `X-Admin-Token` | create an invite |

The admin API has its own token, is disabled unless `CFP_ADMIN_TOKEN` is set,
returns no secret and is scoped per `device_id`; see `docs/ADMIN_API.md`. The
Termux client API and the admin API never share an authentication scheme.

`POST /api/register` accepts both the production body
`{"invite": "…", "label": "Pixel", "uuid": "…"}` (the UUID is required,
validated, kept for the subscription and returned as `uuid`) and the package's
own `{"invite_code": "…", "device_name": "…"}` (the UUID is minted). Invitation
failures answer `403`, a duplicate UUID `409` — the statuses production used.

`POST /api/scan` accepts both the legacy `{"results": [...]}` array (items with
`transport`, `ip`, `latency_ms`, `e2e_ok`) and the newer
`{"api_version", "device_name", "scanned_at", "nodes": [...]}` envelope. A
legacy item is only pooled when `e2e_ok` is exactly `true`; the envelope lists
confirmed nodes, so an absent flag there means verified. The response keeps the
production fields `status`, `device_id`, `updated`, `preserved_previous`,
`received` and adds `accepted`, `rejected`, `duplicates`, `node_count`.

Pool rules (the running production server's): every scan rebuilds **each**
transport's pool from the last `CFP_NODE_TTL_HOURS` (24) hours of history — the
newest row per address, verified addresses only, the fastest `CFP_POOL_SIZE`
written into slots 1..n. Both transports keep separate pools and separate
history, and a blocked/unknown address simply leaves the pool on the next scan.

## Update

```bash
tar -xzf cf-auto-picker-server-1.0.4.tar.gz
cd cf-auto-picker-server
sudo ./update.sh
```

The updater compares versions, takes a backup, refuses to run against a database
schema newer than the package, copies the new code, installs dependencies,
migrates, restarts and health-checks. On failure it restores the previous
application files and reports the backup path. `CFP_FORCE_UPDATE=1` reinstalls
the same version.

## Backup and restore

```bash
sudo ./backup.sh                     # -> /var/lib/cf-auto-picker/backups/*.tar.gz + .sha256
sudo ./restore.sh --from <archive> --check-only    # verify only
sudo ./restore.sh --from <archive> [--to <dir>]    # test restore into a directory
sudo ./restore.sh --from <archive> --force         # real restore over production
```

A backup contains the database (SQLite backup API, integrity-checked), the
configuration file, `VERSION`, and a `manifest.json` with app version, schema
version, timestamp and per-file SHA256. Archives are mode 600 and kept 14 deep
(`CFP_BACKUP_KEEP`). Nothing is printed except file names, sizes and digests.

Restore verifies the archive checksum and every manifest digest, runs
`PRAGMA integrity_check`, and defaults to a temporary directory so a test
restore can never overwrite production data.

## Uninstall

```bash
sudo ./uninstall.sh            # stops the service, removes app + unit, keeps data
sudo ./uninstall.sh --purge -y # also deletes data and configuration
```

## CLI

```bash
cd /opt/cf-auto-picker/app
PYTHONPATH=/opt/cf-auto-picker/app /opt/cf-auto-picker/venv/bin/python -m app.cli doctor
```

`doctor` prints a JSON report (paths, schema version and target, bind address,
loopback flag, SNI, transports, pool size, admin availability, device count) and
exits non-zero when the installation is incomplete.

## Configuration reference

All values are documented in `.env.example`. The ones that usually change:
`CFP_SNI`, `CFP_PUBLIC_BASE_URL`, `CFP_XHTTP_PORT/PATH`, `CFP_WS_PORT/PATH`,
`CFP_POOL_SIZE`, `CFP_NODE_TTL_HOURS`, `CFP_BIND_HOST/PORT`.

Secrets: `CFP_TOKEN_PEPPER` (token hashing salt — losing it invalidates every
device token) and `CFP_ADMIN_TOKEN` (admin API). Both are generated by the
installer. They never appear in source, logs or the release archive.

## Security properties

* Tokens are random, prefixed (`cfc_`, `cfs_`, `cfi_`) and stored only as
  HMAC-SHA256 digests; a database leak does not yield usable credentials.
* Loopback bind by default; a non-loopback address is refused unless
  `CFP_ALLOW_PUBLIC_BIND=1` is set deliberately.
* Dedicated system user, `NoNewPrivileges`, `ProtectSystem=strict`,
  `PrivateTmp`, `UMask=0077`, write access limited to the application dir.
* No endpoint executes commands; there is no shell, exec or spawn route.
* Device isolation: every node, history row and subscription is scoped by
  `device_id`; a token only resolves its own device.
* Request logging is off; error logs contain the exception type, not bodies.

## Tests

```bash
# from the repository root, with the shared virtualenv
python -m pytest cf-auto-picker-server/tests -q
```

* `test_api.py` — registration, invites, tokens, isolation, pools, history,
  subscriptions, idempotency, error handling.
* `test_contract.py` — the exact Termux client payload/response and the
  byte-identical VLESS URI layout of the production server.
* `test_security.py` — no production identifiers, no command execution, loopback
  default, hashed tokens, no secrets in logs or the environment example.
* `test_pool_policy.py` — the full pool matrix: empty/full pool, 0…pool_size…
  more nodes, duplicate addresses, both transports, e2e failures, legacy and
  envelope payloads, configured `pool_size`.
* `test_admin_api.py` — admin authentication, no secret in any response,
  per-device scoping, bounded history, invite bookkeeping, bounds, empty
  database and read-only `GET`s.
* `test_audit_export.py` — the audit export: allowlist, secret stop, no write to
  the source tree, repeatable runs.
* `test_installer.py` — real install, re-run, port conflict, serving the
  contract from the installed tree, backup/restore roundtrip, update, schema
  downgrade refusal, uninstall (POSIX only).
* `test_cli.py` — `migrate`, `create-invite`, `list-devices`, `doctor`.

Tools:

```bash
python cf-auto-picker-server/tools/e2e_local.py        # whole client cycle over real HTTP
python cf-auto-picker-server/tools/compare_source.py --self-check
python cf-auto-picker-server/tools/audit_export.py --self-test   # no root needed
sh cf-auto-picker-server/tools/audit-export.sh         # on the VPS, as root
sh cf-auto-picker-server/tools/linux_test_runner.sh --posix      # real Linux host
sudo sh cf-auto-picker-server/tools/linux_test_runner.sh --systemd
```

Documentation: `docs/AUDIT_EXPORT.md` (how to export the live source and what
the tool refuses to copy), `docs/SOURCE_COMPARISON.md` (function map and every
difference), `docs/ADMIN_API.md`, `docs/TERMUX_TEST_PROFILE.md`,
`docs/LINUX_TEST_RUNNER.md` (POSIX vs real systemd, and what was not run).

The tests ship with the repository, not inside the installer archive (they pin
the owner's hostname as a compatibility fixture).

## Release archive

```bash
python cf-auto-picker-server/tools/build_release.py
# dist/cf-auto-picker-server-1.0.4.tar.gz + .sha256 + RELEASE.txt
```

The archive excludes `source-snapshot/` (the extracted production source kept
for reference), caches, databases and any `.env` file.

## Compatibility

The server speaks the API the existing Termux client already uses: same paths,
same Bearer scheme, same JSON keys, same acceptance rules, same subscription
format and error bodies. `tests/test_contract.py` pins this.

## Manual checks still required

* A real `install.sh` run on a clean Linux VPS with systemd (the automated test
  skips systemd and the system account explicitly);
  `sh tools/linux_test_runner.sh --systemd` is the prepared command, it has not
  been executed yet.
* A real Cloudflare Tunnel/reverse-proxy path and a real Android upload.
* A restore into production is intentionally not automated in tests.
