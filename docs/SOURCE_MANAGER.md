# Source Manager — провайдеры, стратегии и поколения

Документ описывает пользовательскую функцию и её внутренний контракт.
Ничего из описанного здесь не требует production VPS, Xray или реального
сканирования.

## 1. Где открыть

- **Windows Desktop:** вкладка **«Источники»** в главном окне.
- **Android:** кнопка **«Источники»** на главном экране (полноэкранный раздел с
  карточками провайдеров).

Оба интерфейса вызывают один и тот же `cfpicker.source_manager.SourceManager`;
собственной бизнес-логики в GUI нет.

## 2. Провайдер

| Поле | Смысл |
|---|---|
| `id` | стабильный идентификатор (`a-z`, `0-9`, `:`, `_`, `-`, до 64 символов) |
| `title` | отображаемое название (`name` в API — псевдоним) |
| `type` | `url` (https), `file` (абсолютный путь), `bundled` (файл поставки) |
| `enabled` | участвует ли провайдер в текущем режиме |
| `priority` | порядок в интерфейсе; меняется кнопками «Выше/Ниже» |
| `ttl_hours` | срок актуальности загруженной копии, > 0 |
| `min_prefixes` | минимум валидных CIDR, ≥ 0 |
| `timeout` | сетевой timeout провайдера, > 0; пусто = общий |

`last_checked_at`, `last_success_at`, `last_prefix_count`, `last_sha256`,
`last_version` и `last_error` **не хранятся в конфигурации**: они читаются из
файлов провайдера и `metadata.json` (единственный авторитетный источник
runtime-состояния). Поэтому они не могут разойтись с реальной копией.

Проверки при сохранении:

- дубликат `id` запрещён;
- `url` — только `https://`, без логина/пароля, пробелов и фрагмента;
- `ttl_hours > 0`, `timeout > 0`;
- `min_prefixes ≥ 0`, `priority ≥ 0`;
- неизвестные поля конфигурации сохраняются, а не удаляются.

Все изменения атомарны: временный файл + `os.replace`; при ошибке записи
старый `sources.json`/профиль остаётся целым. Параллельная внешняя правка
`FileSourceRepository` обнаруживается и не перезаписывается молча.

## 3. Таблица и действия

Таблица показывает Name, Status, Priority, Prefixes, Last success, TTL,
Version, Health. Поддерживаются сортировка по заголовку, поиск по имени/ID/URL,
фильтр «Все / Включённые / Отключённые». Выбранный провайдер сохраняется при
обновлении таблицы.

Кнопки: **Добавить**, **Изменить**, **Удалить** (с подтверждением),
**Вкл/Выкл**, **Выше/Ниже**, **Проверить**, **Обновить сейчас**, **Детали**,
**История**.

Удаление провайдера **не удаляет** его скачанные копии, metadata и историю:
повторное добавление с тем же ID снова увидит старые файлы. Последний
включённый провайдер удалить/отключить нельзя — сначала включите другой.

Форма добавления/редактирования содержит название, ID, тип, URL/путь/bundled,
TTL, минимум CIDR, timeout, приоритет и «включён». Ошибки показываются под
соответствующими полями; при ошибке ничего не записывается.

## 4. Диагностика («Проверить»)

Диагностика **никогда не заменяет рабочую копию** и не публикует generation:
ответ читается в память с ограничением размера и разбирается.

Сетевые этапы выполняются **отдельно** и имеют собственный timeout:

1. формат URL (только https);
2. DNS resolution (в т.ч. список адресов; приватные, loopback, link-local и
   reserved адреса блокируются как SSRF);
3. TCP connect (время соединения);
4. TLS handshake с тем же verifying-контекстом, что у updater (`certifi` в
   APK / платформенное хранилище на desktop) — проверка сертификата и hostname
   не отключается, фиксируются протокол и результат проверки;
5. HTTP-запрос через общий updater (тот же размерный лимит);
6. HTTP status, размер ответа, UTF-8, CIDR, IPv4, /16…/24, уникальность,
   `min_prefixes`, SHA-256 и изменение относительно сохранённой копии.

Результат дополнительно содержит `dns_ok`, `resolved_addresses`,
`dns_time_ms`, `dns_error`, `tcp_ok`, `connect_time_ms`, `tcp_error`,
`tls_ok`, `tls_time_ms`, `tls_protocol`, `certificate_ok`, `tls_error`.

Коды ошибок: `invalid_url`, `dns_error`, `tcp_error`, `tls_error`,
`blocked_address`, `http_error`, `timeout`, `network_error`,
`response_too_large`, `encoding_error`, `no_prefixes`, `too_few_prefixes`,
`missing_local`, `invalid_local`.

При тестовом (инжектированном) HTTP-клиенте реальные DNS/TCP/TLS-пробы не
выполняются и помечаются как «not checked (injected client)» — это не
маскируется под успешную сетевую проверку.

Для реального обновления используйте **«Обновить сейчас»** (один провайдер,
через существующий updater) или обычный скан (весь pipeline).

## 5. Стратегия

- **Single** — используется ровно один выбранный включённый провайдер.
- **Merge** — все включённые провайдеры; union детерминирован, порядок не влияет
  на содержимое.
- **Online** — разрешено обновление из сети (обычное поведение).
- **Offline** — сетевых запросов нет; используются только сохранённые
  проверенные копии. Offline-выбор профиля применяется сканером по умолчанию;
  явный `offline=False` в API/CLI его переопределяет.

Дополнительно:

- **Fallback `auto`** — существующее поведение: active → backup → bundled.
- **Fallback `strict`** — запрещает использовать резервную копию. Если
  провайдер отдал данные из backup/bundled, Stage 1 не запускается, событие
  `source_fallback_refused` называет провайдеров.
- **Partial `allow`** — частичный merge допустим (отказ одного провайдера не
  останавливает остальных).
- **Partial `require_complete`** — при любом отказе Stage 1 не запускается,
  событие `source_partial_refused` перечисляет отказавших.

Политики проверяются **до публикации** generation: fallback — сразу после
разрешения провайдеров, partial — после merge, но до `save_merged_result`.
При отказе active и backup не меняются, per-run snapshot не создаётся,
Stage 1 не запускается, а событие и отчёт называют точную причину. При
успехе generation публикуется атомарно, затем создаётся snapshot и только он
передаётся в Stage 1. Режим никогда не переключается молча.

Порядок транзакции: разрешение источников → загрузка → merge → проверка
полноты → fallback/partial → минимальные требования → SHA-256 и обратный
разбор candidate в памяти → публикация → snapshot → Stage 1.

## 6. Поколения, backup и история

- **Active** — `sources/_merged/active.txt` + `manifest.json`.
- **Backup** — предыдущая согласованная пара (`.prev`).
- **Bundled** — встроенный `drunkleen_ipv4.txt`.

Кнопки **Проверить Active/Backup/Bundled** строго проверяют SHA-256, manifest,
схему и пригодность для Stage 1. **Восстановить Backup/Bundled**:

1. проверяет выбранную копию;
2. сохраняет текущую валидную active-пару в `active.txt.before-restore` /
   `manifest.json.before-restore`;
3. атомарно публикует выбранную копию и повторно проверяет её;
4. при сбое возвращает сохранённую active-пару.

Повреждённая копия не восстанавливается. **Manifest** показывает provenance
(`sources[]`, `errors[]`). **Экспорт поколения** копирует проверенную копию и
manifest в выбранный каталог.

История — JSONL (`<app-data>/sources/history.jsonl` или
`<app-data>/profiles/<id>/sources/history.jsonl`). События: `provider_added`,
`provider_edited`, `provider_enabled`, `provider_disabled`, `provider_deleted`,
`update_started`, `update_succeeded`, `update_failed`, `merge_completed`,
`generation_restored`, `generation_verification_failed`, `generation_exported`,
`config_imported`, `config_exported`. URL/пути/токены вычищаются; полный
SHA-256 сохраняется (это integrity-значение, не секрет), неверный формат
помечается `[invalid-sha256]`. История фильтруется по профилю, провайдеру,
операции, статусу и времени; повреждённая строка пропускается, не уничтожая
журнал; файл переживает перезапуск и обрезается до 1000 записей.

## 7. Профили

Профиль хранит собственную секцию `sources`:

```json
{
  "sources": {
    "config": {"schema_version": 1, "mode": "single", "active_ids": ["x"], "sources": [...]},
    "offline": false,
    "fallback_policy": "auto",
    "partial_policy": "allow"
  },
  "profile_id": "<hex>"
}
```

- Старый профиль без `sources` продолжает использовать глобальный
  `sources.json` и DrunkLeen по умолчанию; миграция не перезаписывает файл.
- После первого сохранения профиль получает `profile_id`; его провайдеры
  хранятся в `<app-data>/profiles/<profile_id>/sources/`, поэтому копии и
  поколения разных профилей не смешиваются.
- `cfpicker.profile_library.ProfileLibrary` создаёт, копирует, переименовывает,
  валидирует, переключает, экспортирует/импортирует и удаляет профили
  (в `trash/`, не безвозвратно), восстанавливает их из корзины и мигрирует
  legacy-профиль без изменения `profile.json`. Копия получает новый
  `profile_id` и не содержит секретов.
- `switch()` сначала валидирует и загружает цель, затем атомарно меняет
  `active` в `index.json`; повреждённый профиль не становится активным, а
  текущий остаётся доступным. Удалить активный профиль без переключения
  нельзя. Метаданные (`created_at`, `updated_at`, `schema_version`) хранятся в
  индексе, а не дублируются в настройках.
- **Windows:** вкладка **«Профили»** — таблица, Create/Duplicate/Rename/
  Switch/Export/Import/Delete/Restore/Details/миграция legacy; активный профиль
  постоянно виден в строке состояния. Переключение перезагружает профиль,
  Source Manager, статистику и историю; при живом сканировании или операции с
  источниками оно отклоняется.
- **Android:** кнопка **«Профили»**, карточки, те же операции и восстановление
  из корзины; переключение при running-скане отклоняется. Файловые операции
  выполняются в worker-потоке; импорт/экспорт используют встроенный
  `FileChooserListView` (без ручного ввода абсолютного пути) и всё равно
  проверяются общей библиотекой. Браузер видит каталоги, доступные приложению;
  Android SAF/MediaStore пока не подключён — это ограничение документировано в
  `android/TEST_PLAN.md`.
- Новый пустой профиль получает собственный default-провайдер (`drunkleen`) и
  собственный store, а не читает общий глобальный `sources.json`. Копия
  профиля копирует и файлы провайдеров, поэтому работает независимо; секреты
  не копируются.
- Импорт конфигурации источников через Source Manager меняет **только текущий
  профиль**; глобальный `sources.json` не затрагивается. Глобальный импорт
  возможен только явным действием с файловым репозиторием.

## 8. Импорт и экспорт

Документ:

```json
{
  "kind": "cfpicker-source-manager",
  "schema_version": 1,
  "exported_at": "2026-01-01T00:00:00+00:00",
  "providers": [{"id": "x", "type": "url", "url": "https://...", "ttl_hours": 24, "...": "..."}],
  "strategy": {"mode": "merge", "active_ids": ["x"]}
}
```

Режимы: **merge** (обновить совпадающие ID, добавить новые) и **replace**
(заменить список). Перед применением показывается предпросмотр
added/updated/removed/unchanged. Импорт валидирует весь документ и пишет
атомарно; при любой ошибке конфигурация не меняется.

Ограничения: ≤ 256 КБ, ≤ 200 провайдеров. Запрещены поля `api_token`,
`subscription_token`, `vless_uuid`, `subscription_url`, `secrets`, `uuid`;
секреты профиля не экспортируются. URL провайдера — данные, а не инструкция:
он только проверяется как https-адрес.

## 9. Разработчику

Модули:

- `engine/cfpicker/source_manager.py` — CRUD, валидация, views, диагностика,
  refresh, импорт/экспорт, репозитории (`FileSourceRepository`,
  `ProfileSourceRepository`).
- `engine/cfpicker/source_diagnostics.py` — 14 проверок, ограниченное чтение.
- `engine/cfpicker/generation_manager.py` — verify/restore/export поколений.
- `engine/cfpicker/source_transfer.py` — схема документа, preview, build.
- `engine/cfpicker/source_history.py` — JSONL-история.
- `engine/cfpicker/profile_library.py` — несколько профилей.
- `engine/cfpicker/source_settings.py` — секция профиля (ленивый импорт, чтобы
  не было цикла `config → registry → stage1 → config`).
- `desktop/sources_panel.py`, `android/main.py` — тонкие UI.

Ключевой API:

```python
manager = SourceManager(ProfileSourceRepository(profile, save_profile), root=root)
manager.list_views(); manager.get_view(id)
manager.add_provider(values); manager.update_provider(id, values)
manager.set_enabled(id, False); manager.delete_provider(id)
manager.reorder([...]); manager.set_mode("merge")
manager.test_provider(id, offline=False)      # не пишет
manager.refresh_provider(id, offline=False)   # пишет через updater
manager.export_document(); manager.preview_import(doc); manager.apply_import(doc)
```

Runner: если `profile.sources.config` задан, используется он и
`<app-data>/profiles/<profile_id>/sources`; иначе — глобальный `sources.json`.
Новые события Runner: `source_fallback_refused`, `source_partial_refused` —
добавлены в `cfpicker.events` и рендерятся обоими GUI.

Тесты: `tests/test_source_manager_core.py`, `test_source_diagnostics.py`,
`test_source_generations.py`, `test_source_transfer.py`,
`test_source_profile_integration.py`, `test_profile_library.py`,
`test_sources_gui.py`.

## 10. Ограничения

- Android-интерфейс не запускался на устройстве/эмуляторе: Kivy в этой среде
  отсутствует. Проверены компиляция и общий core; см. `android/TEST_PLAN.md`.
- Desktop GUI проверен скрытым Tk-окном (без визуального просмотра).
- Реальный POSIX flock и Linux CI не запускались в этой среде.
- DNS/TCP/TLS в диагностике не выполняются отдельными пробами: они
  классифицируются по ошибке HTTPS-запроса.
- `strict`/`require_complete` отказывают уже после публикации generation;
  сканирование не начинается, но partial-файл остаётся в хранилище.
