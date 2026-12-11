# Production source audit export

Goal: obtain the **current** `/opt/cf-auto-picker/app.py` (17 023 bytes, mode
`0600 root:root`) without weakening permissions, without touching production and
without copying secrets. `cfagent` cannot read that file and has no `sudo`; that
is not worked around.

Status today: the extraction has **not** been performed. The export tooling is
ready and hardened; the administrator command below is the next step. The
comparison in `SOURCE_COMPARISON.md` still refers to the 28 November snapshot
and is therefore **not** proof of compatibility with the current server.

## 1. What the export does and does not touch

| Touches | Never touches |
| --- | --- |
| creates `/srv/cf-auto-picker-audit/<UTC stamp>/` | `/opt/cf-auto-picker` contents (read-only, fingerprinted before/after) |
| copies allowlisted files with mode `0640` | the SQLite database file (only `CREATE` statements are read) |
| writes `SHA256SUMS`, `MANIFEST.txt`, `SECRET_SCAN.txt` | `.env`, backups, keys, certificates, `__pycache__` |
| builds one `tar.gz` next to the directory | permissions or ownership of any original file |
| grants the `cfagent` group read access to the export only | systemd units, the running service, DNS, firewall |

Implementation: `tools/audit_export.py`, started by the thin root wrapper
`tools/audit-export.sh`. The wrapper only checks privileges and `exec`s Python;
it contains no `chmod`, `chown`, `mv` or `rm`.

The source directory is fingerprinted (type, size, mtime, SHA-256 for files up to
8 MiB) before and after the run. If any top-level entry changed, the export
prints the names and exits `5` — an interrupted or changed export is never
presented as valid.

## 2. Allowlist

Exported:

* `/opt/cf-auto-picker/*.py` (top level; `__init__.py` and caches excluded),
* `requirements.txt`, `cloudflare_ipv4.txt`, `VERSION`, `pyproject.toml`,
* top-level `*.json`, `*.yml`, `*.yaml`, `*.toml` **after** the secret scan,
* `/etc/systemd/system/cf-auto-picker.service`,
* `CREATE` statements of `data.sqlite3` (DDL only, `mode=ro&immutable=1`, so
  SQLite cannot create `-wal`/`-shm` files beside the live database).

Never exported, regardless of the allowlist: `.env`/`.env.*`, `*.pem`, `*.key`,
`*.crt`, `*.p12`, `*.sqlite3`, `*.db`, `-wal`, `-shm`, `*.bak`, `*.orig`,
`*.log`, `*.pyc`, archives, `*.sql`, and any name containing `secret`,
`credential`, `password` or `token`. Symlinks are never followed: a symlink in
the source is listed and skipped. A **hardlinked** file is refused as well
(`nlink > 1`), because `ln .env app.py` would otherwise smuggle a file from
outside the tree in under an allowlisted name; it is listed as
`name (hardlink, nlink>1)`.

Preconditions checked before anything is created: the destination must not
exist, and the target filesystem needs about twice the candidate size plus
16 MiB free, otherwise exit `6`. A write failure (permissions, full disk) also
ends with exit `6` and a message, never a traceback.

When a `-wal`/`-shm` pair sits next to `data.sqlite3` the manifest note says so:
the DDL is read with `immutable=1`, which deliberately cannot touch the live
database but also ignores an uncheckpointed WAL, so the schema in the export can
be one transaction older than the running server.

## 3. Secret handling

Every candidate file is scanned **before** anything is copied.

| Class | Examples | Result |
| --- | --- | --- |
| blocking | private key blocks, `password`/`secret`/`api_key`/`pepper`/`admin_token` assignments with a literal, `token = "…"`, `Bearer <20+>`, JWT, URL with userinfo, `CFP_* = value` lines | export stops, exit `3`, **nothing is copied**; only `file:line` and the rule name are printed |
| warning | UUID literals, long base64/hex blobs, embedded PEM certificate | printed as `file:line`, export continues, recorded in `SECRET_SCAN.txt` |

The scanner never edits or deletes anything and never prints the matched value.
A blocking finding means: read that line yourself. Either it is a fixture value
in a test file (harmless, but the export stays strict) or a real credential that
should move to the configuration file.

A UUID literal in `app.py` is a warning rather than a stop because the current
server may hold a non-credential constant; the administrator sees the line
number and decides. Nothing of that value is written to any report.

## 4. Administrator command (one step)

Transfer **both** files into `/home/cfagent/audit-tools/` over the existing SFTP
access. The wrapper resolves `audit_export.py` relative to its own path, so it
works from any working directory, e.g. `sh /home/cfagent/audit-tools/audit-export.sh`:

```bash
# run on your own machine, from the repository
sftp cfagent@<host>
mkdir /home/cfagent/audit-tools
cd /home/cfagent/audit-tools
put cf-auto-picker-server/tools/audit-export.sh  audit-export.sh
put cf-auto-picker-server/tools/audit_export.py  audit_export.py
bye
```

Verify the transfer before trusting it:

```bash
sha256sum cf-auto-picker-server/tools/audit-export.sh cf-auto-picker-server/tools/audit_export.py
ssh cfagent@<host> 'sha256sum /home/cfagent/audit-tools/*'
```

`audit_export.py --self-test` needs no root and can be run right after the
transfer (`python3 /home/cfagent/audit-tools/audit_export.py --self-test`); it
exercises the allowlist, the secret stop, checksums, repeatability and the
symlink case on the real host.

Then, on the VPS, with administrative rights:

```bash
# 1) preflight: scan only, copy nothing
sudo sh /home/cfagent/audit-export.sh --scan-only

# 2) export (if the preflight reports no blocking finding)
sudo sh /home/cfagent/audit-export.sh
```

The script prints the export directory, the archive path and its SHA-256, the
number of files and `source unchanged: N top-level entries`. It never prints file
contents.

If step 1 stops with `error: potential credentials found`, the output names the
files and lines. That is a decision for the owner — the script deliberately does
not strip them, because editing production source would invalidate the fidelity
comparison.

## 5. Pull the archive

```bash
sftp cfagent@<host>
get /srv/cf-auto-picker-audit/<stamp>.tar.gz ./production-audit.tar.gz
bye
```

No root login, no password, no key for root is requested. Only the export
directory and the archive are readable by `cfagent` (group `cfagent`, mode
`2750`); the default configuration and data remain unchanged.

## 6. Local verification before comparing

```bash
mkdir -p /tmp/audit && tar -xzf production-audit.tar.gz -C /tmp/audit
cd /tmp/audit/<stamp>
sha256sum -c SHA256SUMS          # every exported file must match
cat MANIFEST.txt                 # source fingerprint, file count, notes
cat SECRET_SCAN.txt              # findings without values
ls -R                            # no .env, no *.sqlite3, no keys
```

Keep `MANIFEST.txt`: its `source_fingerprint_sha256` identifies exactly which
production state the comparison was made against.

## 7. Compare against the package

```bash
python cf-auto-picker-server/tools/compare_source.py \
    --production /tmp/audit/<stamp>/app-dir/app.py
```

Output: every production function and where the package implements it, every
production route and whether the package serves it, the production environment
keys, and the reviewed behavioural differences. The command fails (non-zero)
when a production route or a top-level function has no package counterpart.

Then classify each difference before touching code:

* **required compatibility fix** — a request the current client makes that
  production answers differently (only a real export or a captured response can
  prove this);
* **intentional improvement** — same contract, stronger property;
* **acceptable difference** — no observable effect on a client;
* **unknown** — needs a request/response capture or a second export.

Update `SOURCE_COMPARISON.md` with the real file, its SHA-256 and the date. The
28 November snapshot must not be cited as evidence of the current behaviour.

## 8. Repeating an export

Each run uses its own UTC stamp directory; an existing destination is refused
(exit `4`) and previous exports are never modified. `--stamp NAME` selects a
name explicitly (used by the self-test).
