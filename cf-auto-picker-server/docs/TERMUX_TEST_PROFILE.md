# Termux client: test profile against a test server

The phone's current installation, its profile and its subscription are **not**
touched by anything here. The cycle is prepared as a separate profile pointing at
a separate server instance.

Already verified without a phone: `tools/e2e_local.py` drives the exact requests
`engine/cfpicker` produces (registration body, `nodes` envelope, headers,
`Idempotency-Key`) over real HTTP against a fresh instance, and
`tests/test_contract.py` pins the same payloads against the API. A real Android
run is still outstanding.

## 1. A test instance

On any machine that is not the production VPS (a spare Linux box, a container,
or the same box in a different directory — all paths are configurable):

```bash
mkdir -p /tmp/cfp-test && cd /tmp/cfp-test
tar -xzf cf-auto-picker-server-1.0.2.tar.gz && cd cf-auto-picker-server
sudo env CFP_APP_DIR=/opt/cfp-test CFP_DATA_DIR=/var/lib/cfp-test \
     CFP_CONFIG_DIR=/etc/cfp-test CFP_UNIT_DIR=/etc/systemd/system ./install.sh
```

Then set, in `/etc/cfp-test/cf-auto-picker.env`:

```ini
CFP_SNI=<test hostname that resolves to the test Xray inbound>
CFP_PUBLIC_BASE_URL=https://<test host>
CFP_BIND_HOST=127.0.0.1
CFP_BIND_PORT=8010
```

and restart `cf-auto-picker` (adjust the unit name if the installer derived a
different one). Production values are irrelevant here: no production UUID, token
or invite is reused.

## 2. A test invite and device

```bash
cd /opt/cfp-test/app
sudo -u cfpicker env PYTHONPATH=/opt/cfp-test/app \
  /opt/cfp-test/venv/bin/python -m app.cli create-invite --ttl-hours 2
```

The scanner redeems it once at `POST /api/register` and stores its own
`cfc_…` token, `cfs_…` subscription token and VLESS UUID. A production client
sends `{invite, label, uuid}` instead of `{invite_code, device_name}` and reads
`uuid` back from the answer; both forms are accepted (see
`docs/SOURCE_COMPARISON.md`).

## 3. A separate client profile

In the phone app create a **new** profile (do not edit the existing one):

* API base: `https://<test host>` (or `http://127.0.0.1:8010` over an SSH
  forward from the phone: `ssh -L 8010:127.0.0.1:8010 cfagent@<test host>`);
* invite code: from step 2;
* transports: the same two transports as the test Xray inbound (443 XHTTP,
  2053 WS) — the client sends its configured `port` only informationally, and
  1.0.1 no longer rejects a node because of it;
* scanning parameters unchanged.

Nothing about the production profile changes: different API base, different
tokens, different directory on the phone if the app keeps one per profile.

## 4. What to check, in order

| Step | Expected |
| --- | --- |
| registration | `200`, credentials stored, `cfc_`/`cfs_` prefixes |
| first scan | `200`, `updated: {"xhttp": n}` (and `ws` when that transport ran) |
| subscription | `200`, base64 of VLESS URIs, names `CF-XHTTP-01…`, `CF-WS-01…` |
| second scan, few nodes | `200`, `updated` lists both transports with the re-ranked pool size; older verified nodes of the last 24 h are still ranked, so the subscription lines may change order |
| history | `GET /api/admin/devices/<id>/history` behind the admin token shows both scans |
| second device | its own invite, its own pool, its own subscription; the first device's pool unchanged |
| blocked device | after `UPDATE devices SET active=0`, `401` on scan and `404` on the subscription (production filtered inactive devices in the token lookup) |

The same sequence is automated as `python cf-auto-picker-server/tools/e2e_local.py`
and is part of the `server-package` CI job.
