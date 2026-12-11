# VPS Onboarding — полный жизненный цикл подключения нового VPS

Документ описывает сценарий «добавить VPS → проверить SSH → диагностика →
профиль → установка компонентов → Agent API → 3x-ui / Auto-Picker → карточка
VPS → Dashboard». Он относится к Admin App (`engine/cfpicker/servers`,
`desktop/`, `android/`) и не меняет пакет `cf-auto-picker-server`.

## 1. Где живёт логика

| Слой | Модуль | Ответственность |
| --- | --- | --- |
| Модель/реестр | `engine/cfpicker/servers/models.py`, `registry.py` | карточка VPS, atomic JSON, secure credentials |
| SSH | `servers/ssh.py` | подключение, known_hosts, direct-tcpip, mock transport для тестов |
| Диагностика | `servers/discovery.py` | read-only инспекция ОС, ресурсов, компонентов, прав |
| Профили | `servers/onboarding_profiles.py` | что устанавливается, что только обнаруживается |
| Оркестрация | `servers/onboarding.py` | 19 этапов, состояния, отмена, повтор, восстановление, отчёт |
| Фасад | `servers/service.py` | `preflight`, `start_onboarding`, `retry_onboarding_step`, `cancel_onboarding`, `onboarding_report` |
| События | `servers/events.py` | общий контракт для Desktop и Android |
| UI | `desktop/onboarding_panel.py`, `desktop/servers_panel.py`, `android/main.py` | только ввод и отображение |

UI никогда не создаёт SSH-клиент, не пишет `server.json` и не выполняет
команды. Desktop и Android вызывают один и тот же `ServerService` и читают
один и тот же `onboarding.json`.

## 2. Последовательность этапов

Порядок фиксирован в `onboarding.STEP_DEFINITIONS`; каждый этап имеет
собственный статус, сообщение и detail, которые сохраняются после каждого
перехода.

1. `params` — обязательные поля, порт, наличие credentials (blocking).
2. `ssh_reachability` — TCP/баннер/host key (blocking).
3. `ssh_auth` — пароль/ключ/agent (blocking).
4. `os` — ОС и версия, проверка поддерживаемого семейства (blocking).
5. `arch` — `x86_64`, `aarch64`, `arm64`, `armv7l` (blocking).
6. `system` — systemd, python3, пакетный менеджер, диск, root/sudo (blocking
   для systemd/диска; отсутствие python3/sudo — `warning`).
7. `components` — обнаружение 3x-ui, Xray, Admin Agent, Auto-Picker, cloudflared.
8. `profile` — выбор/валидация профиля (blocking, если профиль требует
   отсутствующий компонент или прав).
9. `prepare` — план `install`/`reuse`/`absent` по каждому компоненту.
10. `agent_install` — установка Admin Agent, если он отсутствует.
11. `agent_api` — `/health` через SSH-туннель; недоступность = `warning`.
12. `autopicker_install` — установка `cf-auto-picker-server`, если профиль
    это разрешает и экземпляра нет.
13. `xui` — обнаружение 3x-ui через Agent API или по файлам/юниту.
14. `autopicker` — обнаружение Auto-Picker, контракт `package`/`legacy`,
    версия и маршрут `/api/admin` vs `/admin/api`.
15. `capabilities` — версии, совместимость, инвентарь возможностей.
16. `save_discovery` — `onboarding_discovery.json` в каталоге VPS.
17. `registry` — `server.json` (статус, agent, capabilities, metadata).
18. `dashboard` — обновление компонентов Dashboard (если Agent доступен).
19. `report` — структурированный отчёт без секретов.

Blocking-этапы (1–6, 8) при ошибке останавливают процесс **до** любых
изменений. Необязательные компоненты (Agent API, 3x-ui, Auto-Picker,
Dashboard) дают `warning`/`failed` только на своём этапе: VPS остаётся
управляемым, а компонент отображается как отсутствующий.

## 3. Состояния и переходы

`pending → running → success | warning | failed | cancelled | skipped`.

Итоговый статус VPS:

* `failed` — упал blocking-этап;
* `warning` — есть `warning` или упал необязательный этап;
* `success` — все этапы `success`/`skipped`;
* `cancelled` — пользователь отменил операцию.

`skipped` — нормальный результат: компонент уже установлен, профиль его не
устанавливает или этап уже был успешно выполнен в предыдущем запуске.

## 4. Install Profiles

| id | Когда | Устанавливает | Требует |
| --- | --- | --- | --- |
| `full` | чистый VPS | Agent + Auto-Picker | systemd, python3, root |
| `xui_existing` | уже есть 3x-ui | только Agent | существующий 3x-ui, root |
| `autopicker_existing` | уже есть Auto-Picker | только Agent | существующий Auto-Picker, root |
| `components_existing` | часть компонентов есть | только отсутствующие | systemd |
| `agent_reconnect` | Agent уже стоит | ничего | существующий Agent |

Уже установленный компонент всегда `reuse` — повторной установки нет.
Повторный запуск идемпотентен: успешные этапы пропускаются.

## 5. Восстановление после прерывания

* Состояние пишется атомарно в `servers/<id>/onboarding.json` после каждого
  этапа (revision++, sanitized).
* При повторном запуске `run(resume=True)` этапы со статусом
  `success`/`skipped` не выполняются, `cancelled`/`failed`/`pending`
  выполняются заново.
* Факты, собранные пропущенными этапами (компоненты, версия Agent,
  доступность Agent API), восстанавливаются из `discovery`, поэтому поздние
  этапы не теряют контекст.
* «Повторить этап» (`retry_onboarding_step`) сбрасывает выбранный этап и все
  последующие, сохраняя предыдущие успехи. Необратимый шаг (установка Agent)
  не повторяется, если он уже завершился успешно.
* Отмена (`cancel_onboarding`) выставляет флаг; текущий этап завершается,
  оставшиеся помечаются `cancelled`, состояние остаётся возобновляемым.
* История операций — `servers/<id>/data/operations.jsonl`
  (`vps_onboarding`, `vps_onboarding_retry`), без секретов.

## 6. Multi-VPS изоляция

У каждого VPS отдельные: каталог `servers/<id>/`, `credentials.enc`,
`known_hosts.json`, `onboarding.json`, `preflight.json`, `onboarding_discovery.json`,
`data/*` (клиенты, подписки, пулы, сканы, операции), Agent token, Dashboard.
Состояние одного VPS не читается и не пишется другим: repository проверяет
`server_id` при каждой записи, а событие всегда содержит свой `server_id`.
Одновременные операции на разных VPS разрешены; на одном — запрещены
(`ServerBusy`).

## 7. Диагностика

* SSH: `ServerService.diagnose(server_id)` — этапы dns/tcp/banner/host_key/
  authentication/command/sftp без секретов.
* Preflight (`ServerService.preflight`) — структурированные проверки:
  `ssh_reachability`, `ssh_auth`, `os`, `arch`, `systemd`, `python`,
  `package_manager`, `disk`, `privileges`, `agent`, `xui`, `autopicker`,
  `blocking`, `warnings`, `profile_suggestion`, `profile_issues`.
* Отчёт: `ServerService.onboarding_report(server_id)` — сервер, профиль,
  окружение, компоненты, версии, возможности, статусы этапов, предупреждения,
  ошибки, точка продолжения. Пароли, токены, UUID, приватные ключи и
  passphrase в отчёт не попадают (проверяется тестами).

## 8. Ограничения

* Поддерживаемые ОС: Ubuntu, Debian, AlmaLinux, Rocky, CentOS, Fedora;
  архитектуры: x86_64/amd64/aarch64/arm64/armv7l.
* Установка компонентов требует root или passwordless sudo; без них профиль
  останавливается до изменений.
* Agent API доступен только через SSH-туннель (`127.0.0.1:8765`); без
  port forwarding он считается недоступным (`warning`), VPS остаётся
  управляемым по SSH.
* Auto-Picker обнаруживается по unit/каталогу `/opt/cf-auto-picker` и через
  Agent API. Контракт `package` (`/api/admin/...`) поддерживается начиная с
  `cf-auto-picker-server` 1.0.4; legacy `legacy` (`/admin/api/...`)
  распознаётся отдельно.
* Автотесты используют mock SSH transport и fake ports. Реальный SSH-протокол
  проверяется встроенным Paramiko-сервером (`tests/real_ssh_target.py`), а
  реальный Linux (systemd, установка) — только runner-ом на отдельном тестовом
  VPS: `tools/linux_onboarding_e2e.py` (см. раздел 10). Сам runner в этом
  окружении не запускался.

## 9. Совместимость с `cf-auto-picker-server` 1.0.4


* версия определяется по `VERSION` на диске и/или `/api/admin/version` через
  Agent (`status.api_version`);
* контракт определяется без угадывания: 404 на `/api/admin/version` = legacy,
  401/403/5xx = package;
* Admin App использует маршрут `/api/admin/...` только для `package` и
  никогда не смешивает его с legacy `/admin/api/...`;
* недоступность Auto-Picker не влияет на доступность Agent;
* повторная регистрация существующих устройств не выполняется.

## 9a. Совместимость Ubuntu/Debian (№21.12.2)

Единый слой `servers/os_capabilities.py` классифицирует цель как
`supported` / `supported_with_warnings` / `unsupported` / `unknown` по
структурным фактам (ID, VERSION_ID, codename, архитектура, рабочий
systemd, python, apt, root/sudo). Preflight содержит проверку
`os_support`, этап `system` блокирует неподдерживаемую цель до изменений.
Installer ставит только отсутствующие apt-пакеты и проверяет Agent
через `systemctl is-active` + `/health` + `/api/v1/system`. Подробности и
честная таблица проверок: `docs/LINUX_COMPATIBILITY.md`.

## 10. Проверка №21.12.1 — что реально прогнано

### Реальный SSH-протокол (Windows, без Linux)

`tests/test_server_ssh_real.py` (12 тестов) поднимает настоящий Paramiko SSH
сервер на `127.0.0.1` (`tests/real_ssh_target.py`): реальный host key, реальная
парольная аутентификация, реальные `exec`-каналы и SFTP. Через него проходит
**production** `ParamikoSSHTransport`, а не fake transport. Проверено:

* неизвестный host key (`HostKeyUnknown`) блокирует выполнение команд — сервер
  не получил ни одной команды до подтверждения;
* `trust_new=True` закрепляет SHA-256 fingerprint, в `known_hosts.json` нет
  материала ключа;
* неверный пароль → `SSHAuthenticationError` без пароля в тексте;
* изменённый host key → `HostKeyChanged`; замена только с `replace_host_key`;
* discovery поверх реального SSH: Ubuntu 24.04, x86_64, systemd, sudo,
  package manager, 3x-ui обнаружен, Agent отсутствует;
* `ServerService.preflight` через реестр и secure credentials: все проверки
  `success`, повторный вызов переиспользует соединение, пароль не попадает в
  `index.json`;
* SFTP upload/download и отказ на отсутствующий файл без утечки пути;
* таймаут команды → `SSHTimeout`, сессия остаётся рабочей; ограничение вывода
  (`truncated`, не больше `max_bytes`);
* `disconnect()` блокирует команды, повторный `connect()` работает;
* невалидный приватный ключ → ошибка без материала ключа;
* установка на эмуляторе без `tar`/systemd **падает** на prerequisites и не
  выдаёт `reuse_verified`/«установлено».

Что это доказывает: реальный SSH-транспорт, pinning, креды, таймауты, SFTP и
закрытие сессий. Чего это не доказывает: установку на реальном Linux, systemd,
работу пакетного менеджера и Agent API.

### Crash recovery

`tests/test_onboarding_recovery.py` (16 тестов) прерывает процесс
`KeyboardInterrupt` (BaseException, как при закрытии/убийстве приложения) после
каждого эффекта: connect, inspect, health, install Agent, install Auto-Picker,
snapshot, discovery, registry, dashboard. После перезапуска:

* успешные этапы сохраняются и не выполняются повторно;
* шаг, оставшийся в `running`, перезапускается;
* фактическое состояние перепроверяется (`components` всегда делает свежий
  inspect, а не читает сохранённый отчёт);
* повторная установка Agent не происходит: перед install вызывается живой
  `agent_health`; при недоступном API установщик идемпотентно возвращает
  `existing` и не создаёт второй экземпляр;
* state-файл читается новым объектом оркестратора (эмуляция нового запуска);
* смена профиля пересобирает план с этапа `profile`, не теряя discovery;
* retry с `components` не теряет systemd/python (capabilities берутся из
  сохранённого окружения).

### Изменения по итогам аудита

* `SSHConnection.connect`: `replace_host_key=True` на уже открытой сессии
  выполняет новый handshake вместо тихого возврата старого соединения.
* `ServerService.connect`: `replace_host_key` больше не игнорируется, если
  соединение уже открыто.
* `_step_agent_install`: живая проверка Agent API перед установкой.
* `_step_components`/`_step_profile`/`_step_prepare`: свежая инспекция и учёт
  компонентов, установленных этим запуском.
* `_capabilities`: fallback на сохранённое окружение при resume/retry.
* `run(profile_id=...)`: смена профиля сбрасывает план с этапа `profile`.
* Desktop: закрытие мастера отменяет запущенный onboarding (этапы остаются
  возобновляемыми).
* Android: после подтверждения host key мастер продолжает onboarding, а не
  останавливается на «SSH подключён».

### Реальный Linux runner

`tools/linux_onboarding_e2e.py` запускает production-путь против реального
тестового VPS: preflight → профиль → установка → отчёт. Требует явного
`--i-own-this-test-vps`, читает пароль/ключ только из файла или env, не печатает
секреты, отдельно обрабатывает `HostKeyUnknown`/`HostKeyChanged` (exit 3).
В текущем окружении нет ни Linux, ни WSL/Docker, а production запрещён — runner
**подготовлен, но не запускался**. Запускать только на одноразовом VPS:

```bash
export CFP_TEST_SSH_PASSWORD_FILE=~/.secrets/test-vps.pass
python tools/linux_onboarding_e2e.py --host <test-vps> --user root \
    --i-own-this-test-vps --preflight-only
```
