# Multi-VPS management

The multi-VPS layer is independent of the local scanner profile.  A **scanner
profile** selects local scan/source settings; an **active VPS** selects the
remote server namespace used by the servers UI.  Switching one never changes
the other.

## Layout

```
<app data>/servers/
    index.json                 active id + known server ids
    <server_id>/
        server.json            public metadata, never credentials
        credentials.enc        DPAPI on Windows / 0600 file elsewhere
        known_hosts.json       trusted SHA-256 host-key fingerprints
        agent.json             local agent lifecycle metadata
        data/
            settings.json
            clients.json
            subscriptions.json
            pool.json
            backups.json
            health.json
            inspection.json
            scans.jsonl
            operations.jsonl
```

`ServerRegistry` owns the only metadata index.  Every mutation is guarded by a
process lock and written to a temporary file followed by `os.replace`.
`ServerDataRepository` stamps every entry with its `server_id` and refuses to
write an object belonging to another server.

## Isolation contract

There are two independent stores for two VPS.  Client labels may be identical,
but UUIDs, subscription URLs, pools, scans, operation history and credentials
are read and written only through the active server's namespace.  A background
operation carries its own `server_id`; late events are filtered by the UI.
Removing a server is local only: it moves the local namespace to `trash/` and
never connects to the VPS.

## Main API

`cfpicker.servers.service.ServerService` is the shared facade used by Desktop,
Android and tests:

* `add`, `update`, `rename`, `remove`, `set_active`, `active`
* `connect`, `disconnect`, `connection_info`, `fingerprint`
* `inspect`, `last_inspection`
* `install_agent`, `upgrade_agent`, `rollback_agent`, `restart_agent`
* `install_real_agent`, `diagnose`, `refresh_dashboard`, `agent_dashboard`
* `agent_backup`, `agent_restore`, `agent_client`
* `clients`, `subscriptions`, `scans`, `operations`, `history`
* `start_operation`, `cancel_operation`, `wait_operation`

## Import/export

`registry.export_config()` exports server metadata only.  It has no password,
private key, passphrase, known host key, client UUID or subscription URL.
Import refuses documents containing credential fields and gives every imported
server a new local id; credentials must be entered separately.

## What this stage does not do

No automatic VPS purchase, no mass deployment, no public multi-user panel, no
arbitrary remote shell endpoint and no production migration.  The real installer
is available from the **Install real** action; it still requires a reviewed,
checksummed package and a disposable Linux host for acceptance.  The older mock
lifecycle remains available for deterministic UI tests and is not presented as
production evidence.
