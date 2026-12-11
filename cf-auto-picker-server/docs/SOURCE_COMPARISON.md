# Production source vs this package — verified comparison

**Input:** the audit export `20261205T033917Z` (archive SHA-256
`50cebb2792fcf6a2c8905bd710754aa7e2740aa2573024bd57e899d5900022d9`, 6 718 B),
copied from the VPS by its administrator. The archive was verified before use
(`gzip -t`, `SHA256SUMS` for all five files, `MANIFEST.txt` count/fingerprint,
no unlisted file, no symlink/hardlink/device member), and it was unpacked only in
a temporary directory.

| Production file | bytes | SHA-256 |
| --- | --- | --- |
| `app-dir/app.py` | 17 023 | `992df39c8192cfff585179802c201a22125b1642594df271250a4ebc5a891ab4` |
| `app-dir/create_invite.py` | 2 023 | `b64d50bea5b511930698ced0052a45e1c977e641486098faa4cc1b4dccf2843e` |
| `app-dir/cloudflare_ipv4.txt` | 230 | `f02c6d83bc01ab0ae8577160e036d700c7455359bce054df884e5d7d9e4e9e7b` |
| `schema/schema.sql` | 1 463 | `bd188836fb6b006eacc0d2556654da4527bb7a8528ab99a91bc2557bdae47704` |
| `systemd/cf-auto-picker.service` | 503 | `a7dbadbdc22fffd44832cef0fccd03cceaf87b2b69c60dfc268f2199d5b8d331` |

**It is the running server, not the 28 November snapshot:** the export came from
`/opt/cf-auto-picker` at 2026-12-05T03:39Z, its `app.py` is 17 023 B (the same
size and mtime that `cfagent` observed on the live host on 2026-12-01), the
manifest skips exactly the files the live directory holds (`.env`,
`data.sqlite3`, the `app.py.bak-20261128…` and `app.py.before_24h_20261201…`
backups), its `schema.sql` is the six-object multi-device schema the live
database answers to, and its systemd unit is the one `systemctl status` shows.
The old snapshot is 8 122 B and single-device.

Machine report: `docs/reports/compare-20261205.json` and `.md`
(`tools/compare_source.py --production cf-auto-picker-audit/20261205T033917Z.tar.gz`).

## Function map

| production | this package |
| --- | --- |
| `load_env` | `app/config.py` → `Settings.from_env` (`CFP_*`, systemd `EnvironmentFile`) |
| `token_hash` | `app/security.py` → `hash_token` (HMAC with a pepper) **plus** `legacy_token_hash` / `token_hashes` for production digests |
| `db` | `app/db.py` → `Database.connect` / `Database.tx` (WAL, `busy_timeout`, `BEGIN IMMEDIATE`) |
| `table_exists`, `init_db` | `app/db.py` → `Database.migrate` + `migrations/*.sql` (+ `_rename_legacy_tables` / `_adopt_legacy_rows` for the pre-multi-device tables) |
| `now` | `app/security.py` → `utcnow` |
| `find_device_by_token` | `app/api_public.py` → `device_by_token` |
| `health` | `app/api_public.py` → `health` |
| `register_device` | `app/api_public.py` → `register` |
| `receive_scan` | `app/api_public.py` → `scan` |
| `make_uri` | `app/subscription.py` → `make_uri` + `specs` |
| `subscription` | `app/api_public.py` → `subscription` |

## Differences, classified

Class **A** = confirmed incompatibility (a request the live server answers
differently in a way a client can observe). Class **B** = safe difference (no
client-observable change). Class **C** = ambiguous, needs more evidence. Class
**D** = unknown, cannot be decided from this data.

| # | Area | Production | This package (before 1.0.4) | Class | Action |
| --- | --- | --- | --- | --- | --- |
| 1 | `POST /api/register` fields | `{invite, label, uuid}`; `uuid` **required** | `{invite_code, device_name}`; UUID always minted | **A** | fixed: both shapes accepted, `uuid` kept when sent |
| 2 | register response | `status, device_id, label, uuid, api_token, subscription_url` | no `uuid`, no `label` | **A** | fixed: production keys added (superset) |
| 3 | invite failures | `403` (invalid / used / expired) | `400` / `409` | **A** | fixed: `403` with the production details |
| 4 | duplicate UUID | `409 UUID already registered`, invite stays usable | not checked | **A** | fixed + regression test |
| 5 | label rules | str, strip, 2…40 → else `400` | any string, truncated to 64 | **A** | fixed for the `label` field |
| 6 | scan body | `results` must be a list, else `400` | `{}` accepted as an empty scan | **A** | fixed: dict without `results`/`nodes` → `400` |
| 7 | `e2e_ok` gate | `item["e2e_ok"] is True` | a legacy item without the flag counted as verified | **A** | fixed: only literal `true` pools a node |
| 8 | **pool algorithm** | every scan rebuilds both pools from the last **24 h** of history: newest row per address, `e2e_ok = 1`, fastest 5 | replaced a pool only when ≥5 new verified nodes arrived, from the current payload only | **A** | fixed: the production query is used verbatim (`POOL_SQL`), TTL default 24 h |
| 9 | scan response | always `device_id` + `updated` with **both** transports + `preserved_previous: {}` | no `device_id`, partial `updated` | **A** | fixed |
| 10 | blocked / inactive device | filtered by `active = 1` in the token lookup → scan `401`, sub `404` | `403` (revealed that the token exists) | **A** | fixed |
| 11 | token storage | plain `sha256(token)` | HMAC(pepper, token) only | **A** (migration) | fixed: both digests accepted, the weak one replaced on first use |
| 12 | invites made by `create_invite.py` | plain `sha256` | HMAC only | **A** (migration) | fixed: accepted, see above |
| 13 | pre-multi-device tables | renamed to `*_legacy` and adopted to `pixel1` | `CREATE TABLE IF NOT EXISTS` left them and inserts failed | **A** (upgrade path) | fixed: renamed, rows adopted to the oldest device, nothing dropped |
| 14 | `/health` | `{"status":"ok"}` | same plus `server`/`schema_version`, and `degraded` on a broken DB | **B** | kept (additive; `status` stays `ok` when the DB answers) |
| 15 | `/api/version`, `/api/me`, `/api/pool`, `/api/admin/*` | `404` | implemented, admin behind `X-Admin-Token` | **B** | kept; the client never calls them |
| 16 | scan payload `nodes` envelope | `400` (unknown shape) | accepted | **B** | kept for the pipeline client; `results` behaves exactly as production |
| 17 | latency fallbacks | `latency_ms` only | also `e2e_latency_ms` / `tls_latency_ms` | **B** | kept (only for a node the client already marked verified) |
| 18 | `duplicates`, `accepted`, `rejected`, `node_count` | absent | present | **B** | kept (extra keys) |
| 19 | `Idempotency-Key` replay | absent | stored response replayed | **B** | kept (`INSERT OR IGNORE`, so a concurrent retry cannot 500) |
| 20 | duplicate `(transport, ip)` in one payload | both rows written to history; the **newest** row decides | same (now proven) | — | pinned by a test including the "slower copy wins" quirk |
| 21 | `port` in a result | ignored | ignored | — | preserved (fixed in 1.0.1) |
| 22 | subscription readiness | `503` unless both transports have a node | same | — | preserved |
| 23 | subscription headers | `Cache-Control`, `Pragma`, `Expires: 0` | same | — | preserved |
| 24 | URI layout (`443`/`2053`, paths, `alpn`, `extra`, `CF-XHTTP-%02d`) | literals | configurable, defaults identical, byte-identical test | — | preserved |
| 25 | node name | stored `slot` | stored `slot` | — | preserved + test |
| 26 | `/openapi.json`, `/docs` | `404` | `404` | — | preserved |
| 27 | scan transaction | one implicit transaction per request | one `BEGIN IMMEDIATE` per request | **C** | no client-visible difference found; concurrent behaviour is tested locally |
| 28 | `receive_scan` when the DB is busy | `timeout=30`, no `busy_timeout` pragma | `timeout=15` + `busy_timeout=15 s` + WAL | **C** | the package waits instead of failing; no production measurement exists |
| 29 | history retention | no pruning | no pruning | — | same |
| 30 | `VLESS_UUID` / `API_TOKEN` / `SUB_TOKEN` env | one static triple | per-device credentials | **B** | the intended multitenancy change; the live device keeps working through its existing digests |

Nothing above is class **D**: every production function is mapped and was read.

## What was *not* proven

* A live request against the production process (production is read-only for this
  task; only the source was compared).
* A real Android/Termux end-to-end run (`docs/TERMUX_TEST_PROFILE.md` describes
  the procedure; the contract tests replay the client's exact requests).
* The systemd stage on a root-enabled host.
* Behaviour under the production load: the local concurrency test is a
  correctness test, not a benchmark.

## How to re-run

```sh
python tools/compare_source.py \
  --production cf-auto-picker-audit/20261205T033917Z.tar.gz \
  --json docs/reports/compare-20261205.json \
  --markdown docs/reports/compare-20261205.md
python -m pytest tests -q            # in this directory
```

The report lists names, counts and hashes only — never source text — so a secret
that happened to be in a production file cannot leak through it.
