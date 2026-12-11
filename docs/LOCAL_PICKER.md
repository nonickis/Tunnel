# Local-First Picker: results, pools, import, outbox

Слой `engine/cfpicker/local/` работает без VPS, без сети и без серверной
подписки. Он использует существующие `ClientProfile`, `ConnectionSpec`,
`ClientProfileStore` и `ProfileSerializer`; второго сериализатора нет.

## Аудит текущего Picker

`cfpicker.runner.Scanner` уже пишет в рабочий каталог:

| Артефакт | Содержимое |
| --- | --- |
| `stage1.json` | список `Candidate` (IP, prefix, latency, attempts) |
| `stage1_5.json` | `TlsResult` по `(ip, transport)` |
| `stage2.json` | `E2eResult`: `e2e_ok`, `mode`, `http_code`, `trace_complete`, `exit_ip`, `exit_ip_verified`, latency, fingerprint |
| `pool.json` | готовый пул по транспортам, но без полного strict-доказательства |
| `report.json` | агрегат сканирования |
| `android-report.json` | тот же `report`, сохранённый Android UI |

`e2e_ok` из файла не считается доказательством: единственный admission —
`cfpicker.stage2_checkpoint.is_confirmed_pass` (strict mode, HTTP 200, complete
trace, no error, confirmed public/pinned egress). TCP/TLS connect сам по себе не
делает узел рабочим.

## LocalPickerResult

`cfpicker.local.results.LocalPickerResult`:

* `result_id` (стабильный, вычисляется из профиля/времени/IP/транспорта, если
  не задан), `source`, `scanned_at`;
* `ip`, `port`, `transport`, `protocol`, `profile_id`;
* `latencies` (`stage1_ms`, `tcp_ms`, `tls_ms`, `e2e_ms`);
* `stage1`, `stage2` — исходные словари;
* `e2e_ok` — **только** результат strict-проверки, а не входной флаг;
* `exit_ip`, `check_params` (включая fingerprint), `scanner_version`,
  `diagnostics`, `extra` (неизвестные поля сохраняются).

Отсутствующий `e2e_ok` не означает PASS. Заявленный `true`, не прошедший
strict-проверку, попадает в диагностику как `e2e_claim_rejected`.

## LocalNodePool

`LocalPickerStore(root)` (по умолчанию `%LOCALAPPDATA%/CloudflarePicker/
local-picker`, override `CFP_LOCAL_PICKER_DIR`) хранит:

```
manifest.json                  schema_version, миграция
pools/<profile|protocol|transport>.json
history/<...>.jsonl            каждое изменение узла и импорт
results/                       свободное место для диагностических выгрузок
outbox/<server_id>.json        исходящая очередь
backups/
```

`LocalNodePool` создаётся на `(profile_id, protocol, transport)`; одинаковый IP
на XHTTP и WS — разные записи, разные профили не смешиваются.

Узел: `state` (`active`, `quarantined`, `excluded`, `expired`), `rating`,
`latency_ms/tls_latency_ms/e2e_latency_ms`, `exit_ip`, `colo`, `result_id`,
`fingerprint`, `successes/failures/consecutive_failures`,
`last_success_at/last_checked_at/expires_at`, `extra`.

Политика (`PoolPolicy`): `ttl_hours=48`, `quarantine_after=3`,
`retention_days=30`, `max_nodes=0` (без лимита). После третьего подряд провала
узел уходит в карантин и не выбирается; новый strict PASS переводит его обратно
в `active` (recovery). Явные `exclude`/`restore` — отдельные операции.
`LocalPickerStore.prune()` помечает истёкшие узлы и удаляет данные старше
retention по явному вызову.

## Импорт

`LocalPickerImportService` принимает:

* `stage2.json` / список Stage 2 результатов;
* `report.json` или `{"e2e": [...]}`;
* envelope `{"kind":"cfpicker.local-results","results":[...]}` (другое
  устройство);
* одиночный результат;
* `import_scan_directory(path)` — `stage2.json`, иначе `report.json`.

`pool.json` без `stage2` отклоняется (`insufficient_evidence`): пул — это
разрешение, а не доказательство. Каждый элемент получает статус
(`added`, `updated`, `recovered`, `duplicate`, `diagnostic`, `rejected`,
`invalid`) и причину; частичный импорт не прерывает пакет. Неуспешные и
невалидные результаты сохраняются в `history`, но не попадают в рабочий пул.
Импорт не делает сетевых запросов и не запускает конфигурации.

## Локальные профили для VPN Engine

`LocalProfileService`:

* `suitable_nodes(profile_id)` / `best_node(profile_id)`;
* `build(profile_id, node_id)` → `(ClientProfile, ClientIdentity)`;
* `build_uri`, `native_outbound`, `handoff` (секрет нужен движку);
* `chain_link(...)` — metadata-only звено будущей цепочки.

ConnectionSpec переиспользуется без изменений: SNI, Host, path, ALPN, flow,
REALITY publicKey/shortId/spiderX и остальные параметры сохраняются; меняются
только проверенные address/port. Неподдерживаемая комбинация даёт
`LocalProfileError(kind="unsupported_connection")`, а не «похожий» URI.

## Очередь Server Sync

`OutboxQueue(store, server_id)` — отдельный файл на `server_id`. Состояния:
`LOCAL_ONLY`, `PENDING`, `SYNCED`, `FAILED`. Новый результат по умолчанию
`LOCAL_ONLY`; отправка не выполняется. `enable`/`retry` переводят в `PENDING`,
`mark_failed` сохраняет ошибку и делает backoff, `mark_synced` — идемпотентный
ключ. Очередь переживает перезапуск и не зависит от импорта.

## Runner

`cfpicker.local.runner.LocalPickerRunner` — только интерфейс и честные статусы
`available`, `unsupported`, `not_configured`. `WindowsPickerRunner` сообщает
`not_configured`, пока запуск не проведён; `AndroidPickerRunner` на Android
всегда `not_configured` (нужен arm64 Xray из assets, foreground service,
Keystore), вне Android — `unsupported`. `platform_audit()` фиксирует
ограничения; фактический запуск сканера не заявляется.
