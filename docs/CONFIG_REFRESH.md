# Pipeline Scanner, ConfigRefreshManager и атомарная ротация

Задание №21.12.11. Слой работает поверх `engine/cfpicker/local/` из №21.12.10 и
не заменяет `LocalPickerResult`, `LocalNodePool`, `LocalPickerImportService`,
`ClientProfile`, `ConnectionSpec`, `ClientProfileStore` или `ProfileSerializer`.

## 1. Что перенесено из `132/cf-auto-picker/picker.py`

Изучен единственный исходный файл (910 строк) плюс `picker-launcher`,
`bootstrap.sh`, `resend_saved.py`. Перенесено:

| Механизм исходника | Перенос |
| --- | --- |
| `stage1_test()`: независимые TLS-пробы 443 (XHTTP) и 2053 (WS), SNI = домен, без HTTP | `TlsStage1Probe` / `tls_probe` |
| Очередь `maxsize = STAGE1_WORKERS * 2`; sentinel-ы только после Stage 1; E2E-воркеры читают очередь сразу | `PipelineScanner` (две ограниченные очереди + sentinel-ы) |
| IP проходит Stage 1 → немедленно уходит в E2E; Stage 1 продолжает список | producer + Stage 1 workers + очередь, `PipelineReport.overlap` |
| `E2E_IP_WORKERS = 3`, два Xray на IP (SOCKS-порты `base`, `base+1`), максимум 6 процессов | `e2e_ip_workers`, `max_xray`, отдельный SOCKS-порт на транспорт |
| `build_xray_config()`: VLESS/TLS, XHTTP `path/mode/xPaddingBytes`, WS `path/host`, ALPN | `build_xray_config`, `XrayE2eVerifier` |
| `run_transport()`: Xray → ожидание SOCKS → `curl --socks5-hostname` → Cloudflare trace → `e2e_ok` | `XrayE2eVerifier.verify` |
| `MAX_PER_PREFIX16`, `IPS_PER_24` | `max_per_prefix16`, `ips_per_24` (+ runtime `max_per_prefix24`) |
| `TARGET_CONFIGS`, остановка при достижении | `target_configs` |
| Xray-конфиг с UUID живёт только на время проверки и удаляется | `tempfile` + `finally`, `0600` |

## 2. Расхождения документации и кода `132/`

1. В задании указано **64 Stage 1 workers**; в коде `STAGE1_WORKERS = 48`.
   Реализация не зашивает ни то, ни другое: `PipelineConfig.stage1_workers`
   (по умолчанию 64) и `PipelineConfig.recommended()` для слабых устройств
   (`min(64, max(4, cpu * 4))`).
2. Заявленный **порог задержки 400 мс** в коде отсутствует: есть только
   `TLS_TIMEOUT = 3.0`. В новом коде добавлен `latency_threshold_ms`
   (по умолчанию `None` — поведение исходника; 400 настраивается явно).
3. «Лимит кандидатов на /24 = 30» в исходнике — это **сэмплирование** 30 хостов
   на /24 в `build_ip_pool`, а не рантайм-лимит. `ips_per_24` воспроизводит
   сэмплирование; `max_per_prefix24` — дополнительный рантайм-лимит (0 = как в
   исходнике).
4. `/16`-лимит в исходнике проверяется дважды (до и после пробы); в новом коде
   один раз — при допуске, под общей блокировкой. Результат тот же, гонки нет.
5. Исходник отправлял результаты на сервер (`upload_results`). Перенос этого
   нет: результаты идут в `LocalPickerResult` → `LocalNodePool` через
   `LocalPickerImportService`; outbox остаётся ручным.

## 3. Pipeline API

```python
scanner = PipelineScanner(
    PipelineConfig.recommended(),
    profile_id=profile.profile_id,
    stage1_probe=TlsStage1Probe(config),
    e2e_verifier=XrayE2eVerifier(config=config, identity=uuid,
                                 xray_path=".../xray", allow_execution=True),
    store=store,
)
report = await scanner.run(ips)          # resume=True + checkpoint_path для продолжения
scanner.pause(); scanner.resume(); scanner.cancel()
scanner.progress()                        # реальные очереди/воркеры/счётчики
report.import_into(LocalPickerImportService(store, profiles))
```

* `progress()` возвращает `stage1_active/peak`, `stage2_active/peak`,
  `xray_active/peak`, `queue_candidates`, `queue_capacity`, PASS/FAIL по
  каждому транспорту и `confirmed/target` — значения берутся из фактических
  счётчиков воркеров и `asyncio.Queue.qsize()`.
* `checkpoint_path` (по умолчанию `<local>/pipeline/<scan_id>.json`) хранит
  завершённые IP, очередь `pending`, подтверждённые и диагностические строки,
  префиксные счётчики. `run(..., resume=True)` возвращает `pending` в очередь и
  не пробует завершённые IP повторно; повторная проверка идемпотентна.
* `XrayE2eVerifier` без `allow_execution=True` бросает
  `PipelineError(kind="execution_not_enabled")` — импорт модуля и создание
  сканера ничего не запускают.

## 4. Строгий PASS и транспорты

Строгий вердикт считается только `cfpicker.stage2_checkpoint.is_confirmed_pass`
внутри `LocalPickerResult.from_dict`. `e2e_ok` из ответа верификатора не
принимается на веру. XHTTP и WS — отдельные элементы очереди и отдельные
записи пула; провал WS не исключает XHTTP. Неподтверждённые строки сохраняются
в `PipelineReport.diagnostics` и в истории, но не попадают в пул.

## 5. ConfigRefreshManager

Файл: `engine/cfpicker/local/config_refresh.py`.

Состояния: `IDLE → SCANNING → PREPARING → VALIDATING → READY_TO_ACTIVATE →
ACTIVATING → COMPLETED`, терминальные `FAILED` и `ROLLBACK`. Переходы
проверяются таблицей; каждая операция имеет `operation_id`, время, режим
(`update` / `full_rotation`), транспорты, старую/новую версию, проверки и
причину отказа. Одновременная ротация одного `(profile, transport)` запрещена
(`RefreshError(kind="rotation_in_progress")`).

Раскладка:

```
refresh/operations/<op>.json
refresh/<pool_key>/active.json      {active, previous, operation_id}
refresh/<pool_key>/versions/vN.json nodes + strict results + checks
staging/<op>/                       staging-пул операции
```

Порядок: strict PASS → staging-пул → версия → проверка каждого поля
`ConnectionSpec` против исходного профиля, `flow`, protocol/transport, identity
(UUID/пароль не копируется и не меняется) → генерация URI и native outbound →
`READY_TO_ACTIVATE` → ingest в рабочий пул → атомарная замена `active.json`
(`os.replace`) → `COMPLETED`. Предыдущая версия остаётся на диске и в пуле
(узлы не удаляются). При любой ошибке валидации/активации указатель не
меняется; `recover()` закрывает прерванные операции как `FAILED(interrupted)` и
откатывает битый указатель на `previous`.

Режимы:

* `update` — берёт узлы активной версии, исключает `failed_node_ids` (или
  результат хука `verify_existing(nodes)`, которым вызывающий проверяет старые
  узлы), добавляет новые PASS; остальные узлы сохраняются;
* `full_rotation` — версия строится только из новых strict PASS;
* частичное обновление — операция на один транспорт; второй профиль/пул не
  затрагивается;
* `rollback(profile_id, transport)` — меняет местами `active`/`previous`.

Ротация полностью локальна и не требует сервера.

## 6. Серверная ротация (изолированная)

Файл: `server/app/pool_rotation.py`, класс `ServerPoolRotator`.

* конструктор отказывается работать, если `environment != "test"` или
  `Settings.environment != "test"` (`PoolRotationError(kind="production_forbidden")`);
* новый пул готовится и проверяется в памяти: strict PASS, дедупликация,
  достаточность `min_nodes`, изоляция по `user_id` и транспорту;
* подписка будущего пула генерируется существующими `build_subscription` /
  `ProfileSerializer` **до** изменения строк; ошибка генерации ничего не меняет;
* активация — одна транзакция `Database.tx()`: `repo.upsert_node` для новых,
  `status='expired'` для старых (строки не удаляются);
* `users.vless_uuid` и `user_tokens` не пишутся: UUID, API- и subscription-токены
  не меняются, старый URL подписки продолжает отдавать активный пул;
* версии (`pool-rotations/<user>/<transport>.json`) содержат baseline `v0`
  (пул до первой ротации) и снимок предыдущего пула → `rollback()` восстанавливает
  его и для первого обновления;
* при провале одного транспорта обновляется только второй (`state="partial"`).

## 7. Тесты

`tests/test_pipeline_scanner.py` (20): перекрытие Stage1/E2E, Stage 1 во время
E2E, лимит Stage 1, лимит Xray, backpressure, отмена с checkpoint, resume без
повторов, независимость транспортов, strict PASS, диагностика, дедупликация и
префиксы, пауза/возобновление, настраиваемый порог задержки, замер pipeline
против последовательного исполнения, `recommended()`, импорт в пул, IP-пул,
ошибка Stage 1, параметры Xray-конфига, обязательный верификатор.

`tests/test_config_refresh.py` (22): локальная ротация и rollback, сохранение
`ConnectionSpec`/UUID (секреты не попадают в файлы версий), недостаток PASS,
только strict PASS, update-режим, частичная ротация, конфликт, ошибка
активации, авария до активации + `recover`, битый указатель, rollback без
версии, локальная ротация без сервера, массовая блокировка (локально), серверная
ротация с сохранением UUID/токенов/старого URL, недостаток PASS, частичная
ротация, ошибка активации, rollback, изоляция устройств, ошибка генерации
подписки, пустой strict-набор, запрет production, общий сценарий массовой
блокировки.

Замер на контролируемых фикстурах (10 IP, по 2 транспорта, `sleep 20 мс` на
пробу и на проверку): pipeline **0.245 с** против последовательного **0.937 с**
(3.83×), `overlap=True`, 20 подтверждённых строк.

## 8. Android / платформа

Проверено на машине разработчика: Android SDK
(`%LOCALAPPDATA%/Android/Sdk`, build-tools 36.0.0, platform-tools 37.0.3),
ADB работает, AVD `Medium_Phone_API_37.0` существует, Java 25 из Android Studio
JBR доступна. **Однако**:

* Gradle-проекта нет (`android/` — Kivy + Buildozer, `buildozer.spec`);
  каталоги `android/assets/xray` и `android/libs/arm64-v8a` из `buildozer.spec`
  отсутствуют, то есть Xray в сборке нет;
* `buildozer` не установлен и на Windows не собирает python-for-android;
* аппаратная виртуализация отсутствует (`emulator-check accel` → «Android
  Emulator hypervisor driver is not installed»), поэтому эмулятор не является
  тестом реальной производительности;
* физический Android через ADB не подключён (`adb devices` пуст).

Debug APK на этой машине не собран; точная причина — отсутствие Gradle-обвязки
и Windows-несовместимость Buildozer. Для Android нужны: обёртка Gradle/Chaquopy
или сборка Buildozer на Linux, arm64 Xray asset, foreground service, Keystore для
секретов. `AndroidPickerRunner` по-прежнему честно возвращает
`not_configured`/`unsupported`.
