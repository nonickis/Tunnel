# Client Profiles, Import/Export & Subscriptions

Единый клиентский слой живёт в `engine/cfpicker/clients/` и устанавливается
вместе с пакетом `cfpicker`, поэтому им пользуются desktop, тесты и сервер
(`/sub/...`). Каноническая модель соединения — `connection.py`; агент получает
её же при сборке архива (шим `agent/connections.py` в репозитории — только для
разработки).

## Слои

| Модуль | Назначение |
| --- | --- |
| `connection.py` | `ConnectionSpec`: нормализованный inbound, capabilities, share URI, round-trip |
| `models.py` | `ClientProfile`, `ClientIdentity`, `ProfileSource`, `ProfileValidation`, sync-состояния |
| `serializer.py` | `ProfileSerializer`: URI, нативный Xray outbound, безопасный экспорт |
| `importer.py` | `ProfileImporter`: URI, подписка/base64, Xray/client JSON, ручной ввод |
| `store.py` | `ClientProfileStore`: CRUD, группы, поиск, backup, миграции, секреты отдельно |
| `sync.py` | адаптеры источников и слияние без потери пользовательских полей |

## ClientProfile

Метаданные (`profile.to_dict()`) не содержат секретов:

* `profile_id`, `name`, `description`;
* `connection` — полный `ConnectionSpec` (protocol/transport/security/params/
  settings/extra);
* `address`, `port`, `flow`;
* `source` — `kind` (`local`, `xui`, `subscription`, `manual`, `picker`),
  `server_id`, `inbound_id`, `subscription_id`, `imported_from`, `imported_at`;
* `validation` — `status` (`ok`/`incomplete`/`unsupported`/`unknown`), `issues`,
  `complete`, `supported`;
* `created_at`, `updated_at`, `sync_state`, `groups`, `tags`;
* `chain` — зарезервировано под прокси-цепочки (`links`, `order`), без реализации;
* `metadata` — например, неизвестные параметры исходного URI.

`ClientIdentity` (`kind`: `uuid`/`password`, значение, `extra.method` для
Shadowsocks) хранится отдельным `secure_store`-контейнером
`<root>/secrets/<profile_id>.enc`. Одно соединение может иметь сколько угодно
независимых identity.

## Сериализация

`ProfileSerializer.from_connection(spec, identity, address=..., port=...)`
строит профиль. `uri()` вызывает общий `share_uri`; `native_outbound()` отдаёт
полный Xray outbound (содержит identity — это секрет); `export()` по умолчанию
секретов не содержит.

Поддерживаются VLESS, VMess, Trojan, Shadowsocks и транспорты TCP/RAW, WS,
XHTTP, gRPC, HTTPUpgrade, mKCP, QUIC; security TLS, REALITY, none. Полнота:

* `ok` — все параметры представимы;
* `incomplete` — URI не может выразить часть параметров (например,
  `downloadSettings`, `sockopt`, неизвестные transport/security options);
  профиль всё равно сериализуется, omissions перечислены, полный native JSON
  сохраняет параметры;
* `unsupported` — protocol/transport/security не поддержан, отсутствует
  REALITY publicKey/адрес/порт/identity; URI не генерируется.

Приватные ключи и серверные настройки никогда не попадают в профиль: они
остаются в `ConnectionSpec.omissions`/`inbound_extra` только как метаданные
inbound, а не как клиентские поля.

## Импорт

* `parse_uri` — VLESS/VMess/Trojan/Shadowsocks share URI (неизвестные query
  сохраняются в `profile.metadata["uri_params"]`);
* `ProfileImporter.import_subscription_text` — plain/base64 подписка;
* `import_subscription_url` — только http(s), таймаут, лимит 2 MiB; ничего не
  запускает;
* `parse_json_document` — Xray client config (`outbounds`), одиночный outbound,
  либо экспорт `cfpicker.client-profile`; неизвестные поля outbound сохраняются;
* `parse_manual` — явные поля.

Батч возвращает `ImportResult`: `items`, `failures[]` с `index/kind/message`,
`duplicates[]` по fingerprint (connection + identity + address + port + flow).
Повторный импорт той же подписки не создаёт дубликатов.

## Локальное хранилище

`ClientProfileStore(root)` (по умолчанию `%LOCALAPPDATA%/CloudflarePicker/
client-profiles` или `~/.local/share/...`; override `CFP_CLIENT_PROFILES_DIR`):

* `save/get/delete/duplicate/update`, `list(search, group, tag, protocol)`;
* `add_to_group/remove_from_group/groups`;
* `import_result`, `export_profile` (секреты только по явному флагу);
* `backup()` — zip с `index.json` и зашифрованными секретами;
  `restore(path, merge=...)`;
* `index.json` содержит `schema_version`; миграция старых списков/версий
  выполняется при открытии и сохраняется обратно.

## Sync и цепочки

`sync_state`: `LOCAL_ONLY`, `PENDING`, `SYNCED`, `FAILED`.
`apply_sync(store, adapter)` сливает источник по fingerprint: обновляет
соединение/источник, но сохраняет пользовательские `name`, `description`,
`groups`, `tags`. `SubscriptionSource` и `LocalPickerSource` — интерфейсы для
будущих Local Picker / Server Sync; фоновая синхронизация не реализована.

`ClientProfile.chain` и независимые identity позволяют позже собрать цепочку
из профилей; VPN Engine и сами цепочки не реализованы.

## Серверные подписки

`server/app/subscription.py` больше не содержит собственный VLESS-сериализатор:
он строит `ConnectionSpec` для xhttp/ws и вызывает `ProfileSerializer`.
Формат ответов `/sub/{token}` и `/sub/{token}/json` сохранён, UUID остаётся
индивидуальным для пользователя, изоляция по пулу и отсутствие origin
проверяются существующими тестами.
