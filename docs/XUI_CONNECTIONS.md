# 3x-ui/Xray connection compatibility (№21.12.8)

Application layer that turns the panel's inbound JSON into a lossless,
normalised connection model and reports what a **specific** VPS actually
supports.  Client-profile/subscription generation is still the old fixed
WS/XHTTP generator; №21.12.9 will consume this model.

## What the old architecture did

| Field / capability | Before | Required change | Source of truth |
| --- | --- | --- | --- |
| inbound list | `agent.xui.inbounds()` flattened to id/remark/protocol/port/network/security/client_count | keep a lossless `connection` object per inbound | `GET /panel/api/inbounds/list` |
| protocol | passed through as a string | canonical name + unsupported marker | `id[].protocol` |
| transport | `streamSettings.network` string, `type` fallback | canonical transport + aliases (`raw`→`tcp`, `splithttp`→`xhttp`); unknown ≠ TCP | `streamSettings.network` |
| security | `streamSettings.security` string | `none` / `tls` / `reality`, explicit-vs-default tracked | `streamSettings.security` + `tlsSettings`/`realitySettings` |
| path, host, mode, xPaddingBytes | lost | normalised params, exact values | `xhttpSettings`, `wsSettings`, … |
| serviceName, authority, multiMode | lost | normalised params | `grpcSettings` |
| headerType, seed | lost | normalised params | `tcpSettings`, `kcpSettings` |
| quicSecurity, key | lost | normalised params | `quicSettings` |
| SNI / serverName, ALPN, fingerprint, allowInsecure | lost | normalised params | `tlsSettings`, `realitySettings.settings` |
| REALITY publicKey, shortId, spiderX | lost | normalised params (public only) | `realitySettings.settings`, `shortIds`, `serverNames` |
| privateKey / mldsa65Seed | never read | dropped and declared in `omissions` | `realitySettings` |
| unknown transport/security options | lost | preserved verbatim; URI refuses when it cannot represent them | stream sub-objects |
| inbound extras (`sniffing`, future keys) | lost | preserved and re-serialised | inbound object |
| Xray version | not read | `/panel/api/server/status` → `xray.version` | panel API |
| panel version | only as a loose string | `panelVersion` + version-range capability set | panel API |
| capabilities | one global version range in `agent/xui.py` | per-`server_id` observed protocols/transports/security, cached on disk | inbounds + versions |
| client profiles | `server/app/subscription.py` hardcodes VLESS/TLS/WS/XHTTP | out of scope here; bridge available through the normalised model | settings + pool |

## Model

`agent/connections.py` (stdlib only, shipped in the agent archive):

* `parse_inbound(inbound) -> ConnectionSpec`
* `ConnectionSpec.params` – recognised connection values; a key is present only
  when the source had it, so `""` and “absent” stay different;
* `ConnectionSpec.transport_settings` / `security_settings` – verbatim,
  sanitised sub-objects; unknown keys survive;
* `ConnectionSpec.stream_extra` / `inbound_extra` – unknown stream/inbound keys;
* `omissions` – server-only secrets that were dropped (`realitySettings.privateKey`, …);
* `issues` – typed findings; `supported` is false only for blocking issues;
* `complete` – false when something kept in the model cannot be represented in
  a share URI (sockopt, min TLS version, …);
* `to_stream_settings()` – re-serialises the stream object from the model;
* `round_trip(spec)` – re-parses that output for a semantic equality check;
* `share_uri(spec, client_id, address, …)` – raises `UnsupportedConnection`
  with a reason instead of falling back to TCP/WS;
* `capabilities_from_inbounds(...)` – observed capability report.

## Version-aware capabilities

`XUIAdapter.connection_capabilities()` reads the inbound list and
`/panel/api/server/status` (tolerated when an older panel has no such route) and
returns protocols, transports, securities, combinations, unknown/unsupported
entries, sources, `xray_version`, `panel_version`, `observed_at`.

`ServerService.xui_capabilities(server_id)` stores the report in
`<server dir>/xui_capabilities.json` (TTL 1 hour).  A failed refresh returns the
previous report with `stale=true` and a typed error; a first failure returns
`available=false` with empty capabilities — never “this VPS has no transports”.
The cache is per server directory, so capabilities never leak between cards.

Absence of an observation is not treated as absence of support:
`CapabilityReport.supports()` returns `True` only for an observed combination,
otherwise `None` (unknown).  No version→transport table is asserted, because it
was not verified against real releases.

## Capability matrix

Implemented and tested (fixtures + agent HTTP tests):

* protocols: VLESS, VMess, Trojan, Shadowsocks (URI output);
* transports: TCP/raw, WS, XHTTP/splithttp, gRPC, HTTPUpgrade, mKCP, QUIC;
* security: none, TLS, REALITY (public key/shortId/spiderX/fingerprint/SNI);
* round-trip: every combination above, including unknown extras and absent vs
  empty values.

Detected but not serialised (explicitly marked, never silently downgraded):

* transport `http`, `domainsocket`;
* protocols outside the four above (socks/http/dokodemo-door/wireguard, …);
* `xhttpSettings.extra` (non-empty) and `xhttpSettings.downloadSettings`;
* `sockopt`, TLS min/max version, certificate material: preserved or
  server-side, but cannot be represented in a share URI → `complete=false`.

Not supported: unknown transport/security names, missing transport, REALITY
without `publicKey`, unknown transport options.  `share_uri` raises
`UnsupportedConnection` with the exact reason.

Unknown / not verified: Xray version→feature minima, panels newer than 3.11,
real 3x-ui on the test VMs (not installed there).

## Tests

* `tests/test_xui_connection_model.py` — 28 tests (parse, round-trip, URIs,
  secrecy, unsupported combinations, capabilities).
* `tests/test_xui_capabilities_isolation.py` — 6 tests (agent HTTP surface,
  version reporting, unsupported → `uri_error`, per-server cache/isolation,
  stale-on-failure).
* Existing agent/component contract tests were extended implicitly by the new
  `xui/connections` and `xui/capabilities` routes; `agent_package` includes the
  new module.
