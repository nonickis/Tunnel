# Changelog

## 1.0.4 — 2026-12-05

Compatibility release, built on the first audit export of the **running**
server (`20261205T033917Z`, `app.py` 17 023 B, SHA-256
`992df39c8192cfff585179802c201a22125b1642594df271250a4ebc5a891ab4`). Everything
below is a difference that was read in that file; the full table with its
classification is in `docs/SOURCE_COMPARISON.md`. 1.0.0…1.0.3 stay in `dist/`
unchanged.

The client contract is **not** changed for an existing Termux installation: the
requests it already sends are accepted with production's own rules, and its
existing credentials keep working on a database copied from the VPS.

* **Fixed — pool algorithm.** The live server rebuilds **both** pools on every
  scan from the last 24 hours of `scan_history`: it takes the newest row of each
  address, keeps the verified ones, ranks them by latency and writes the fastest
  `pool_size` into slots 1..n. The package still implemented the older snapshot
  rule ("replace only when five new verified nodes arrive, from this payload"),
  so a client's subscription could stay frozen where production would refresh
  it. The production query is now used verbatim (`POOL_SQL`), `CFP_NODE_TTL_HOURS`
  defaults to 24 and is validated.
* **Fixed — registration contract.** `POST /api/register` now accepts the
  production fields `{invite, label, uuid}`: the client-supplied UUID is required
  and validated (`400 A valid existing UUID is required`), kept (lower-cased) and
  returned as `uuid`; a UUID that is already registered is `409 UUID already
  registered` and the invitation stays usable. Invitation failures answer `403`
  (`Invitation invalid or already used`, `Invitation expired`) as production did,
  and the label rules (str, strip, 2…40) are enforced. The package's own
  `{invite_code, device_name}` shape is still accepted.
* **Fixed — scan request/response.** A body without a `results` array is `400`
  (`Expected results array (max 2000)`) instead of an empty success; a legacy
  result enters a pool only when `e2e_ok` is literally `true` (production's rule —
  a missing or string flag no longer counts as verified); the answer always
  carries `device_id`, `updated` for **both** transports and
  `preserved_previous: {}`.
* **Fixed — blocked devices.** The token lookup filters `active = 1`, as
  production did, so a blocked device is `401` on scan and `404` on the
  subscription instead of a `403` that revealed the token existed.
* **Fixed — adopting a production database.** Tokens were only looked up as
  HMAC(pepper, token) while the live server stored plain `sha256(token)`, so a
  copied `data.sqlite3` would have invalidated every existing device and every
  invitation made by `create_invite.py`. Both digests are accepted now and the
  weak one is replaced in place on first use (same token, nothing for the client
  to notice). A pre-multi-device database is also upgraded: its `active_nodes` /
  `scan_history` are renamed to `*_legacy` and their rows adopted to the oldest
  registered device, exactly like the production `init_db` did; rows are never
  dropped (without any device they stay in `*_legacy`).
* **Fixed — `restore.sh` path traversal.** Restore can run as root, so archive
  members are validated before extraction: absolute paths, `..`, drive letters,
  links/devices, oversized members and archives with more than 1000 members are
  refused, and nothing is written outside the target.
* **Fixed — concurrent idempotent retry.** `scan_uploads` is written with
  `INSERT OR IGNORE`, so two threads retrying the same `Idempotency-Key` can no
  longer turn a good upload into a `500`.
* `agent/autopicker.py` (Multi-VPS adapter): a transport failure is no longer
  cached as "legacy". Only `404` on `/api/admin/version` selects the legacy
  contract; `401/403/429/5xx` prove the route exists. An unreachable VPS is
  reported as unavailable (`error_kind: network`) with `contract: None`, and the
  next request probes again instead of talking to the wrong routes.
* Tests: `tests/test_production_compat.py` (19 tests — registration, digests,
  scan body/gate, response shape, slot names, legacy database adoption),
  `tests/test_concurrency.py` (6 devices in parallel, retried upload, write-lock
  wait, restart), `tests/test_backup_robustness.py` (manifest/archive agreement,
  tampered digest, missing manifest, traversal member, corrupt database,
  read-only backup directory), `tests/test_multivps_admin.py` (two independent
  VPSes, isolation, one VPS down, every status code), and the rewritten
  `tests/test_pool_policy.py` that pins the production algorithm.
* `docs/SOURCE_COMPARISON.md` is replaced by the verified comparison against the
  real export, including the 30 classified differences.

## 1.0.3 — 2026-12-04

Audit tooling and admin-contract release. **No client API change**; 1.0.0, 1.0.1
and 1.0.2 stay in `dist/` unchanged. `admin/autopicker.py` (the Multi-VPS Admin
App adapter) is outside this package and is changed in the same commit; the
server itself still serves exactly the same client contract.

* `tools/compare_source.py --production <export.tar.gz>`: full archive mode. It
  validates the archive structure (one top directory, only allowlisted paths, no
  symlink/hardlink/device members, size limits), verifies every `SHA256SUMS`
  entry and that no file is unlisted, checks `MANIFEST.txt` (fingerprint, stamp,
  file count) and only then unpacks into a temporary directory. A refused
  archive is never compared, and neither the archive nor the project is written.
  `--json`/`--markdown` produce the machine and human reports; both list names,
  counts and hashes only, never source text, so a secret in a production file
  cannot leak through a report.
* `tests/test_compare_source.py`: end-to-end archive comparison, checksum
  tamper, symlink member, unexpected path, missing manifest, count mismatch,
  unlisted file, two top directories, a missing production route.
* Audit export: a hardlinked candidate is refused (`ln .env app.py` can no
  longer alias a file outside the tree under an allowlisted name), an existing
  `-wal`/`-shm` is reported in the manifest note instead of silently ignored, a
  free-space preflight runs before anything is created, and a write failure ends
  with exit `6` and a message instead of a traceback.
* Audit export secret scan: quoted keys (`"password": "…"`, `"access_token":`)
  are detected, and a PEM certificate is reported as a warning (a public
  certificate is not a secret, its neighbouring key would be).
* `admin/autopicker.py`: the adapter now speaks both admin contracts. Only a
  `404` on `/api/admin/version` selects the legacy `/admin/api/{overview,users,
  nodes,scans}` build; a `401`/`503` proves the route exists. The package
  contract (`/api/admin/version|devices|devices/{id}|…/pool|…/history`) is
  normalised into the same device/pool/history shapes, so the Admin App works
  against `cf-auto-picker-server` without touching the legacy path.
* `tests/test_autopicker_contract.py`: both contracts, 401/503/404 mapping, a
  server without any admin API is not guessed compatible, no token in the
  snapshot, bounded history requests, plain-HTTP-outside-loopback refused.
* **Fixed (installer, found by the first real Linux run):**
  * `installer/lib.sh` derived `SRC_DIR` from `$0`, which inside a sourced file
    is the *caller's* path, so `copy_app` looked for `../app` above the package
    and every install failed with `cp: cannot stat`. It now uses the caller's
    `SELF_DIR` (the package root).
  * `install.sh` treated `health: skipped` (the `CFP_SKIP_SYSTEMD=1` case) as a
    failure and exited `1` after a successful install. Only `FAILED` is fatal now.
  * `systemd/cf-auto-picker.service.in` used `WorkingDirectory=__APP_DIR__/app`
    with `-m app.cli`, but `app` is a package with relative imports, so the
    service could never start (`No module named 'app'`). It is `__APP_DIR__` now;
    the same wrong working directory was fixed in `migrate_db`, in the update
    path, in `tools/linux_test_runner.sh` and in the commands `install.sh` prints.
  * `ensure_venv` swallowed a virtualenv without pip (`|| true`); it now tries
    `ensurepip` and then fails with a clear message instead of `No module named pip`.
  * `backup.sh` created `data.sqlite3.raw`, listed it in the manifest and deleted
    it before packing, so **every backup was rejected by its own restore**
    (`missing file from manifest: data.sqlite3.raw`). The fallback copy now uses
    the archive's own file name, so manifest and archive always agree.
* `requirements-dev.txt` (runtime + pytest + httpx): a fresh virtualenv now has
  an HTTP test client; the runner also installs `httpx2` when the newer starlette
  requires it (`TestClient` refused to import without it on Ubuntu 24.04).

## 1.0.2 — 2026-12-04

Audit-export hardening and Linux validation. **No client API change**; 1.0.0 and
1.0.1 stay in `dist/` unchanged. Compatibility with the running production file
is still unproven — the audit export has to be run by the administrator first.

* **Fixed (safety defect in a shipped tool):** `tools/audit-export.sh` copied
  top-level `*.json`/`*.txt`/`*.yml`/`*.yaml` files by a name denylist and
  performed no secret scan. A `tokens.json` or a `*.yaml` holding an API key
  would have been exported. It is now a thin root wrapper around
  `tools/audit_export.py`, which exports only an explicit allowlist, scans every
  candidate first and stops on credential material after printing `file:line`
  only, never the value.
* Audit export: source directory fingerprinted before/after (an interrupted or
  changed export exits `5`), symlinks never followed, DDL read with
  `mode=ro&immutable=1` so SQLite cannot create `-wal`/`-shm` beside the live
  database, previous exports never overwritten, `MANIFEST.txt` with the source
  fingerprint and `SECRET_SCAN.txt` without values.
* `tools/audit_export.py --self-test`: allowlist, secret stop, UUID warning,
  symlinks, checksums and repeatability, verifiable without root.
* `tests/test_audit_export.py`: scanner rules, allowlist, no write to the source
  tree, wrapper contains no `chmod`/`chown`/`mv`/`rm`.
* `tools/linux_test_runner.sh`: real POSIX stage (fresh virtualenv, real SQLite,
  installer lifecycle, HTTP cycle) and a separate real-systemd stage that
  reports `SKIPPED` instead of faking a systemd run.
* `tests/test_admin_api.py`: a query-string token is rejected, the empty
  database answers with empty collections, `limit`/`offset` bounds, and every
  admin `GET` (including a `400` and a `401`) leaves the database byte-identical.
* Documentation: `docs/AUDIT_EXPORT.md` rewritten as the administrator
  instruction, `docs/LINUX_TEST_RUNNER.md`, status banner and classification
  rubric in `docs/SOURCE_COMPARISON.md`.

## 1.0.1 — 2026-12-04

Source-fidelity and administration release. 1.0.0 stays in `dist/` unchanged.

* **Fixed (real defect):** `POST /api/scan` rejected a node whose optional
  `port` did not match the configured transport port. Production ignores that
  field, so a scanner profile with a custom port would have lost nodes.
* **Fixed:** a node name in the subscription now comes from the stored slot
  (production behaviour) with the positional index only as a fallback.
* **Fixed:** `Expires: 0` restored on `GET /sub/{token}` next to
  `Cache-Control`/`Pragma`, matching what clients already cache against.
* `duplicates` in the scan response is now a real count of repeated
  `(transport, ip)` pairs in one payload instead of a constant `0`.
* Administrative API (off unless `CFP_ADMIN_TOKEN` is set): `/api/admin/version`,
  `…/devices/{id}`, `…/devices/{id}/pool`, `…/devices/{id}/history`,
  `/api/admin/invites`. Separate header, constant-time compare, no secret in
  any response, every read scoped by `device_id`.
* `tests/test_pool_policy.py`: the complete pool matrix, including duplicates and
  the empty-pool rule.
* `tests/test_admin_api.py`: authentication, no-leak and isolation checks.
* `tools/e2e_local.py`: the whole client cycle over real HTTP against a fresh
  instance; `tools/compare_source.py`; `tools/audit-export.sh`.
* Documentation: `docs/AUDIT_EXPORT.md`, `docs/SOURCE_COMPARISON.md`,
  `docs/ADMIN_API.md`, `docs/TERMUX_TEST_PROFILE.md`.
* CI `server-package` now also runs the source self-check and the HTTP cycle.

## 1.0.0 — 2026-12-04

First standalone release, extracted from the owner's production instance.

* Multi-device API: one device = one VLESS UUID + one scan token + one
  subscription token, all stored as HMAC-SHA256 digests.
* One-time invite registration (`POST /api/register`).
* Scan upload (`POST /api/scan`) accepts the legacy `results` array and the
  newer `nodes` envelope; the response is a superset of both.
* Pool rules preserved from production: replace a transport pool only with
  `pool_size` verified nodes, otherwise keep the previous pool.
* Personal subscription (`GET /sub/{token}`) built from the device's own pool;
  `503` while a transport has no verified node.
* Configuration entirely from environment variables; no domain, IP, UUID or
  token in the source.
* Installer, update, backup, restore, uninstall scripts; systemd hardening;
  loopback-only listener; separate system user.
* CLI: `migrate`, `create-invite`, `list-devices`, `doctor`, `serve`.

### Compatibility notes

* `POST /api/scan` keeps the production acceptance rules: global IPv4 only,
  `0 < latency_ms <= 120000`, transports `xhttp`/`ws`, at most 2000 items.
* Response fields `status`, `updated`, `preserved_previous` and `received` are
  retained; `accepted`, `rejected`, `duplicates` and `node_count` are added.
* `GET /sub/{token}` returns base64-encoded VLESS URIs with `no-store` headers
  and the same URI layout (ports, paths, `extra` value, node names).
