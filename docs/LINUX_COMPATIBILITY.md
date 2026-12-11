# Linux Compatibility Matrix — Ubuntu/Debian (задания №21.12.3–21.12.4, сертификация)

Документ фиксирует **фактически выполненную** проверку. Статусы:

* **PASS** — реальный тест выполнен на настоящей Linux-системе и успешно пройден;
* **FAIL** — реальный тест выполнен и провален;
* **SKIPPED** — тест сознательно пропущен (с причиной);
* **BLOCKED** — тест невозможно выполнить в доступной среде;
* **UNIT ONLY** — проверена только логика на unit/fixture.

## 0. Что было доступно

| Возможность | Состояние |
|---|---|
| GitHub Actions (запуск `linux-compat.yml`) | **BLOCKED**: у репозитория нет remote, `gh` не установлен, workflow не запускался |
| WSL | **BLOCKED**: компонент Windows не установлен (`wsl --status`) |
| Docker / Podman | **BLOCKED**: не установлены |
| Аппаратная виртуализация | **BLOCKED**: `HypervisorPresent = False` (Win11 26300, Xeon E3-1240 v2) |
| VirtualBox / Vagrant / Hyper-V | **BLOCKED**: не установлены |
| QEMU 11 (64-бит, weilnetz) | **FAIL при запуске**: `STATUS_DLL_INIT_FAILED` (0xC0000142) для любого `qemu-system-*` |
| QEMU 7.2 (32-бит) + amd64 cloud-образ | **FAIL**: TCG падает с SIGSEGV на загрузке ядра Debian 12 и Ubuntu 24.04 |
| QEMU 7.2 (32-бит) + **arm64** cloud-образ | **Работает** — на нём и выполнена сертификация |

Итоговая среда реального теста:

* хост: Windows 11 (QEMU TCG, без KVM/HVF), гость — Debian 12 (`bookworm`, cloud image), `aarch64`;
* `systemd 252 (252.39-1~deb12u2)` как PID 1, `apt 2.6.2 (arm64)`, `Python 3.11.2`;
* 1 vCPU, 640 МБ RAM + 1 ГБ swap (эмуляция, ~20× медленнее реального железа);
* доступ по SSH (ключ ed25519, host key закреплён по SHA-256), root.

## 1. Сертификационная таблица

| ОС | Discovery | apt | Installer | systemd | Agent API | Recovery | Итог |
|---|---|---|---|---|---|---|---|
| Debian 12 (aarch64, реальная VM) | **PASS** | **PASS** | **PASS**: установка, post-install auth-проба и repair (см. 3.3, 3.5) | **PASS** | **PASS** | **PASS** (repair + restart, см. 3.5) | **PASS**: `agent_install` = success, auth 200, неверный токен 401 |
| Ubuntu 22.04 | **BLOCKED** | **BLOCKED** | **BLOCKED** | **BLOCKED** | **BLOCKED** | **BLOCKED** | нет amd64-виртуализации; TCG-ядро падает |
| Ubuntu 24.04 | **BLOCKED** | **BLOCKED** | **BLOCKED** | **BLOCKED** | **BLOCKED** | **BLOCKED** | то же |
| Debian 13 | **BLOCKED** | **BLOCKED** | **BLOCKED** | **BLOCKED** | **BLOCKED** | **BLOCKED** | то же |

Ни одна строка с BLOCKED не считается проверенной: для этих систем остаются
только unit/fixture-тесты (`tests/test_os_capabilities.py`,
`tests/test_linux_compat_matrix.py`, `tests/test_agent_installer_compat.py`).

## 2. Факты, собранные на реальной Debian 12

`python3 tools/linux_onboarding_e2e.py --local --expect-os debian --expect-version 12 --require-systemd`
(exit 0):

```
status=supported, distro_id=debian, version=12, codename=bookworm,
architecture=aarch64, systemd_available=true, systemd_running=true,
python="Python 3.11.2", apt_available=true, privileged=true,
missing_packages=[], missing_binaries=[], disk_free≈16.5 GiB
```

Реальный `apt` (не заглушка):

```
apt-get install python3-venv python3-pip git curl tar ca-certificates   -> rc 0
apt-get install python3-paramiko python3-pytest python3-httpx \
                 python3-pytest-asyncio python3-fastapi python3-uvicorn -> rc 0
apt 2.6.2 (arm64)
```

## 3. Реальный lifecycle (production-код, не тестовая реализация)

### 3.1 Preflight через production SSH transport

`tools/linux_onboarding_e2e.py --host 127.0.0.1 --port 2222 --known-hosts … --preflight-only`
(exit 0). Проверки: `ssh_reachability=success`, `ssh_auth=success`, `os=success`,
`arch=success`, `systemd=success`, `python=success`, `os_support=success`,
`package_manager=success`, `disk=success`, `privileges=success`, `blocking=[]`.
Host key при этом **пинится** (`HOST KEY UNKNOWN` → exit 3, если пина нет).

### 3.2 Установка Agent

`AgentInstaller` установил Agent в `/opt/cloudflare-picker-agent`
(`app/` + `venv/`, 25 МБ), создал пользователя `cfp-agent`, конфиг
`/etc/cloudflare-picker-agent/config.json` (0640, токен только pbkdf2-хеш),
unit `/etc/systemd/system/cloudflare-picker-agent.service`, выполнил
`daemon-reload`, `enable --now`, `restart`.

Результат на реальной VM:

```
systemctl is-active cloudflare-picker-agent   -> active
curl http://127.0.0.1:8765/health             -> {"status":"ok","agent_version":"1.1.0","api_version":"v1",...}
journalctl -u cloudflare-picker-agent         -> GET /api/v1/system 200
                                                 GET /api/v1/services 200
                                                 GET /api/v1/xui/status 200
                                                 GET /api/v1/autopicker/snapshot 200
```

Onboarding-шаг `agent_api` подтвердил версию: `Agent API доступен (1.1.0)`;
шаги `save_discovery`, `registry`, `dashboard` — success; `dashboard`
обновился через реальный API.

### 3.3 Дефект post-install auth-пробы: причина найдена и устранена (№21.12.4)

Симптом воспроизведён прогоном #11 на этой же VM:

```
agent_install | failed | AgentLifecycleError: agent authentication check failed after install
agent_api     | success | Agent API доступен (1.1.0)     # тот же сервис, следующий шаг
systemctl is-active cloudflare-picker-agent -> active
curl /health -> 200
dashboard    | success | Dashboard обновлён            # авторизованные вызовы прошли
```

Первопричина — не токен и не конфиг, а **бюджет времени пробы**. Измерено на
этой VM (1 vCPU, QEMU TCG, Debian 12 aarch64):

| Операция | Время |
|---|---|
| `hashlib.pbkdf2_hmac("sha256", token, salt, 180_000)` | **3.98 s** |
| `curl /health` (без авторизации) | 0.66 s |
| авторизованный `GET /api/v1/system` | **4.89 / 4.94 s** |
| то же с `--max-time 5` | `curl: (28)` + код `000` |

Агент проверяет токен через PBKDF2 (180 000 итераций) на каждый запрос, поэтому
на этом CPU авторизованный ответ занимает ~4–5 s. Проба `_auth_check()` звала
`curl --max-time 5`, то есть обрывала соединение раньше ответа агента: `000` →
статус `None` → «HTTP no response». `AgentClient` в шаге `agent_api` использовал
timeout 8 s и поэтому проходил — отсюда расхождение «install() падает, а API
работает».

Доказательство на живой VM тем же клиентом, что и в приложении
(`cfpicker.servers.agent_client.HTTPAgentTransport`, токен из registry):

```
valid-token:       http=200 elapsed=5.489s
wrong-token:       http=401 elapsed=4.873s
empty-token:       http=401 elapsed=0.068s
valid-token-again: http=200 elapsed=4.597s
```

Исправление (`engine/cfpicker/servers/installer.py`):

* `_auth_probe()` — один запрос `curl -sS --max-time 30 -w '\n%{http_code}' -H @file`:
  тело и HTTP-код в одном ответе, `AUTH_TIMEOUT = 30.0` (≥ 5× измеренного
  времени проверки), таймаут команды 35 s;
* неверный токен различается по коду: `agent authentication check failed after
  install (HTTP 401)`; `000` остаётся отдельным случаем (`status = None`);
* тело ответа и токен вычищаются `_sanitize_body()` перед записью в отчёт;
* `_health()` поднят с `--max-time 5` до 15 s (агент отвечает последовательно,
  auth-запрос в очереди занимает те же ~4–5 s);
* ожидание `/health` и токена — не опрос раз в секунду, а backoff 0.5 → 5 s
  (лимит агента 120 запросов/мин на клиента; прежний опрос мог упираться в
  rate-limit);
* бюджет шага venv поднят 300 → 480 s: измерено 192–266 s, под нагрузкой
  больше 300 s.

Post-install auth check **не отключался и не ослаблялся**: изменён только
таймаут, а неверный токен по-прежнему даёт отказ (`HTTP 401`).

### 3.3a Ограничение по времени выполнения (исправлено)

На этой VM измерено: `python3 -m venv --clear` — **192–266 с**,
`systemctl daemon-reload` — до **24 с**, `systemctl restart` — 4 с.
Прежний бюджет 45 с на команду обрывал установку. Исправлено:

* шаг `runtime` (venv) получил бюджет 300 с, в №21.12.4 — 480 с (см. 3.3);
* проверки `/health` и токена теперь ждут старт Agent до 90 с
  (Type=simple возвращает управление до bind порта — гонка);
* таймаут команды теперь называет шаг: `remote agent step timed out after 45s (systemctl)`.

### 3.4 systemd: реальный lifecycle

`systemctl enable --now` / `restart` / `is-active` выполнялись настоящим
systemd 252. Отдельный тест `tests/integration/test_systemd_vm.py`
(юнит + `is-active` + `failed`-юнит) в этой VM **не запускался**: он требует
`CFP_TEST_VM=1` и предназначен для одноразовой root-VM; для arm64-гостя
он применим, но прогон не выполнялся — статус **BLOCKED** для этого теста.

### 3.5 Восстановление после сбоев

Реально проверено (несколько прогонов, процесс прерывался перезапуском
runner-а и таймаутами):

* прерывание после создания каталогов/venv: каталог и unit остаются,
  сервис не запущен;
* повторный onboarding **больше не считает такой Agent установленным**:
  обнаружение по файлам больше не блокирует установку, `agent_install`
  переходит в repair (исправлено, есть регрессионный тест
  `test_half_installed_agent_is_repaired_not_skipped`);
* прерывание на этапе `enable/restart`: повторный запуск безопасно
  переустанавливает и запускает сервис;
* дублирующих unit-файлов не создаётся (единое имя
  `cloudflare-picker-agent.service`).

* **repair после повреждения конфига (№21.12.4)**: `echo broken >
  /etc/cloudflare-picker-agent/config.json` — агент падает
  (`agent config error: cannot read agent config: JSONDecodeError`,
  `status=2/INVALIDARGUMENT`, restart counter 37), `/health` → `000`;
  повторный onboarding перезаписывает конфиг (7 → 825 байт), поднимает юнит и
  проходит auth-пробу;
* **repair существующей карточки** (`retry_onboarding_step(server_id,
  "agent_install")`) при чужом хеше токена в конфиге: конфиг переписан под
  токен карточки (`CONFIG_ACCEPTS_CARD_TOKEN: True`), авторизованный
  `GET /api/v1/system` — **200**;
* `systemctl restart cloudflare-picker-agent` → active, `/health` 200 (0.76 с),
  авторизованный запрос 200, неверный токен — 401.

Важно для repair: `run_onboarding(profile, resume=True)` продолжает с
последнего незавершённого шага, поэтому повторный запуск той же карточки без
ошибки Agent шаг `agent_install` не переигрывает — repair делается через
`retry_onboarding_step(server_id, "agent_install")` (это же действие кнопки
«Повторить этап»).

Не проверено вживую (BLOCKED): перезагрузка VM, recovery после обрыва SSH
на каждом из 7 шагов installer-а (unit-тесты есть, реального прогона нет).

### 3.6 Найденный дефект: Agent не завершался по SIGTERM

`systemctl stop` зависал на 90 с (`State 'stop-sigterm' timed out`,
`code=killed, signal=KILL`): обработчик SIGTERM вызывал `server_close()`,
а `serve_forever()` продолжал работу. Исправлено в `agent/main.py`
(`serve_forever` в отдельном потоке + `shutdown()` из главного).
Реальная проверка после фикса: `stop`/`start` — 12:19:59 → 12:20:00,
«listening» через 11 с вместо 90 с ожидания SIGKILL.

## 4. Найденные и исправленные дефекты (задание №21.12.3)

| № | Дефект | Исправление | Регрессионный тест |
|---|---|---|---|
| 1 | `--known-hosts` в runner-е не влиял на пиннинг: сервис читает свой per-server store, поэтому любой пин давал `HOST KEY UNKNOWN` | отпечаток копируется в per-server store, при отсутствии — отказ с exit 3 | `test_remote_mode_refuses_a_known_hosts_file_without_the_pin` |
| 2 | частично установленный Agent считался установленным и установка пропускалась | `reuse` подтверждается живым API, иначе — repair | `test_half_installed_agent_is_repaired_not_skipped` |
| 3 | `python3 -m venv` (192–266 с на ARM/эмуляции) обрывался по 45-секундному лимиту | бюджет шага `runtime` — 300 с | покрыто `test_agent_installer*.py` |
| 4 | health-check сразу после `enable --now` проигрывал гонку старта | ожидание `/health` до 90 с | `test_health_probe_waits_for_a_slow_agent_start` |
| 5 | проверка токена падала на стартующем Agent (`agent authentication check failed`), хотя API уже работал | ожидание авторизованного ответа до 90 с | `test_auth_probe_retries_until_the_agent_accepts_the_token` |
| 6 | Agent не завершался по SIGTERM (stop 90 с, SIGKILL) | корректный shutdown | реальная проверка на VM + `tests/test_agent_contract.py` |
| 7 | ошибка таймаута не называла команду | в текст добавлен шаг и команда | покрыто installer-тестами |
| 8 | конфиг с чужим хешем токена сохранялся при repair → ложный auth-сбой | конфиг сохраняется только если принимает текущий токен | installer-тесты |
| 9 | `test_systemd_vm.py` ожидал non-zero от `systemctl start` для `Type=simple` | проверка переведена на `is-active`/`is-failed` | реальный прогон на systemd 252 |
| 10 (№21.12.4) | post-install `_auth_check` даёт отказ при работающем API (`HTTP no response`) | таймаут пробы 5 → 30 s, HTTP-код и тело в диагностике, backoff, `/health` 15 s, venv 480 s (см. 3.3) | `tests/test_installer_auth_contract.py` (13 тестов) + реальный прогон на VM |

## 5. Что осталось BLOCKED

1. Ubuntu 22.04 / Ubuntu 24.04 / Debian 13 — нет способа запустить amd64
   в этой среде (нет гипервизора, 64-битный QEMU не стартует, 32-битный
   TCG падает на amd64-ядре).
2. Запуск `linux-compat.yml` в CI — нет remote/`gh`.
3. `tests/integration/test_installer_linux.py` — не запускался: conftest
   тянет `server/app` (нужен pydantic ≥2, в Debian 12 — 1.10).
   `test_systemd_vm.py` обойдён копированием без conftest и **пройден**
   (`1 passed`, systemd 252).
4. Реальная перезагрузка VM и crash-recovery на каждом шаге installer-а.
5. Установка `cf-auto-picker-server`: каталог пакета отсутствует в этой
   копии проекта, шаг честно упал с `FileNotFoundError` (не блокирующий).

## 6. Как воспроизвести сертификацию

```bash
# 1. Одноразовая Linux-VM (любой гипервизор) с cloud-init:
#    root + SSH-ключ, systemd, apt. Production использовать нельзя.

# 2. Onboarding внутри VM (реальные capabilities, apt, sandbox-тесты):
PYTHONPATH=engine python3 tools/linux_onboarding_e2e.py --local \
    --expect-os debian --expect-version 12 --require-systemd --sandbox-test

# 3. Полный lifecycle через production transport (с пином host key):
python3 tools/linux_onboarding_e2e.py --host <test-vm> --port 22 --user root \
    --key-file ~/.secrets/test-vm.key \
    --known-hosts ~/.secrets/test-vm.known-hosts.json \
    --i-own-this-test-vps --state-dir /tmp/cfp-cert
# exit: 0 ok, 1 onboarding failed, 2 usage, 3 host key, 4 unsupported OS,
#       5 deps, 6 systemd, 7 sandbox

# 4. Реальный systemd unit lifecycle (на одноразовой root-VM):
sudo CFP_TEST_VM=1 python -m pytest tests/integration/test_systemd_vm.py -q
```

Критерий PASS: `systemctl is-active = active`, `/health` = ok,
авторизованный `/api/v1/system` = 200, повторный onboarding не создаёт
дубликатов и не переустанавливает исправный Agent.

## 7. Как устроена поддержка ОС

`engine/cfpicker/servers/os_capabilities.py` — единственный слой классификации:
структурный разбор `/etc/os-release` (`ID`, `ID_LIKE`, `VERSION_ID`,
`VERSION_CODENAME`), матрица Ubuntu 22.04/24.04 + Debian 12/13, архитектуры
`x86_64/amd64/aarch64/arm64`, рабочий systemd (проверка PID 1), Python ≥ 3.9,
apt, root/passwordless sudo, состояние пакетов через `dpkg-query`.
`ID_LIKE` — только подсказка семейства; производные дистрибутивы без записи
в матрице получают `unsupported`.

Preflight выполняет проверку `os_support` до любых изменений, оркестратор
сохраняет `discovery.os_support` и блокирует этап `system` при отказе.

## 8. Пакеты, архив, unit

`AgentInstaller` ставит только отсутствующие пакеты
(`apt-get install -y --no-install-recommends`), `apt-get update` — только
после неудачи установки, `upgrade`/`dist-upgrade` не выполняются.
Архив проверяется `validate_agent_archive` (traversal, symlink/hardlink,
спецфайлы, лимиты 2000 файлов / 32 MiB, наличие `agent/main.py`), затем
SHA-256 на сервере и повторный `tar -tzf`. Распаковка —
`--no-same-owner --no-same-permissions`.

Unit: `User=cfp-agent`, `Restart=on-failure`, `NoNewPrivileges`,
`PrivateTmp`, `ProtectSystem=strict`, `ProtectHome`, `ReadWritePaths`
только для данных и install-dir.

## 9. CI

`.github/workflows/linux-compat.yml` (Ubuntu 22.04/24.04 VM, Debian 12/13
контейнеры, self-hosted systemd-VM job) в этой среде **не запускался** —
у репозитория нет remote. Workflow остаётся способом закрыть BLOCKED-строки:
после подключения remote `workflow_dispatch` даст реальные результаты для
amd64-систем.

## 7. Multi-VPS isolation certification (задание №21.12.5)

### 7.1 Схема проверенной архитектуры

```
<state>/servers/index.json                 ids + active pointer
<state>/servers/<server_id>/
    server.json        публичные поля карточки (host, port, user, auth_method, metadata)
    credentials.enc    SSH credentials этой карточки
    agent_credentials.enc  bearer token + endpoint этого Agent
    known_hosts.json   pin host key этой карточки
    data/              server-scoped repository (agent_snapshot, onboarding, operations)
    operations/        история операций
```

`ServerService` держит `_connections: dict[server_id, SSHConnection]`, `AgentInstaller`
создаётся на конкретный `server_id`, `agent_client(server_id)` читает токен и
endpoint из каталога этого `server_id`. Глобальных кэшей ответов Agent нет:
единственные модульные словари — блокировки путей в `repository.py`.
Dashboard, отчёты onboarding и timestamps пишутся в `data/` своей карточки,
запись с чужим `server_id` отклоняется (`ServerDataRepository._assert`).

### 7.2 Независимые сущности (проверено)

| Сущность | VPS-A | VPS-B |
|---|---|---|
| server_id | `2daa9e15…` | `f97c5a79…` |
| SSH endpoint | 127.0.0.1:2222 | 127.0.0.1:2223 |
| host key pin | `SHA256:M0UfEPnc…` | `SHA256:fjxP0967…` |
| Agent token (fp) | `4a3f80b7a90c` | `8c015f38c50b` |
| Agent config | `/etc/cloudflare-picker-agent/config.json` в своей VM | свой |
| systemd unit | свой | свой |
| onboarding report / dashboard | `data/` карточки A | `data/` карточки B |

### 7.3 Реальные Linux endpoints

* **VPS-A** — Debian 12 (bookworm) aarch64, QEMU TCG, systemd 252 (252.39-1~deb12u2),
  Python 3.11.2, SSH 127.0.0.1:2222 (ключ ed25519, pin по SHA-256).
* **VPS-B** — вторая независимая Debian 12 aarch64 VM, поднятая в этой задаче из
  чистой базовой копии (`vpsb.qcow2` + отдельный pflash + отдельный seed),
  SSH 127.0.0.1:2223, отдельный диск, отдельные host-ключи, systemd 252,
  Python 3.11.2.
* Agent 1.1.0 установлен на обе VM через `ServerService`/`AgentInstaller`:
  `agent_install | success`, `agent_api | success`, `/health` 200,
  авторизованный `GET /api/v1/system` 200, неверный токен — 401.

Обе VM работали одновременно; все действия выполнялись из одного процесса
приложения (одна registry, две карточки) — это и есть проверяемый сценарий.

### 7.4 Что проверено реально, а что на изолированных тестах

Реально (SSH, systemd, apt, venv, Agent, HTTP):

* две карточки в одной registry, разные `server_id` и разные host-key pins;
* установка Agent на A и на B (`agent_install`/`agent_api` — success на обеих);
* `/health` 200 и авторизованный API на обеих VM сразу после установки;
* независимые Agent config и токены (fingerprint токенов различается);
* pinning: подмена host key даёт отказ, pin A не влияет на B (unit-тест на
  реальных store-файлах).

На изолированных тестах (`tests/integration/test_multi_vps_isolation.py`, 12 тестов,
fake SSH/systemd — это **не** реальный Linux-прогон):

* независимые credentials/токены/endpoint на карточку, ротация токена B не
  меняет A;
* `repository` отклоняет запись данных чужого `server_id`;
* независимые dashboard-документы и timestamps (обновление B не перетирает A);
* независимые onboarding-отчёты;
* `set_active` однозначен и сохраняется после пересоздания `ServerService`;
* persistence: обе карточки, оба credentials и оба токена восстанавливаются,
  активный указатель сохраняется;
* отсутствие токена у B даёт `AgentAPIError(kind="credential")` и не трогает A;
* `list()` не содержит паролей/токенов;
* `retry_onboarding_step` для B не меняет state-файл и счётчики вызовов A.

### 7.5 Найденные дефекты и ограничения

1. **Повторное добавление того же VPS создаёт вторую карточку** (`ServerService.add`
   не дедуплицирует host:port). В тесте это дало две карточки на одну VM с разными
   токенами: у старой карточки Agent отвечает `invalid or revoked token`, хотя
   конфиг на VM корректен относительно новой карточки. Для пользователя это
   выглядит как «карточка перестала авторизовываться». Не исправлено: нужно
   продуктовое решение (запрещать дубль host:port или переиспользовать карточку),
   в эту задачу не входит.
2. **Первый boot VM блокирует preflight**: пока cloud-init занимает CPU, шаг
   `inspection` падает с `SSHCommandError`, onboarding корректно останавливается
   (blocking), но без автоматического повтора. В драйвере добавлен явный
   повтор preflight.
3. **Не завершён живой сценарий переключения A↔B после сбоя**: из-за дублей
   карточек (п.1) выбранная карточка могла не совпадать с той, чей токен записан
   в конфиг VM, поэтому живые проверки switching/failure дали 401/`Connect
   failed`. Изоляция на уровне данных, credentials, pinning, persistence и
   retry доказана тестами и реальными установками; живой end-to-end switching
   на двух VM — **не доказан**, статус задания — **PARTIAL PASS**.
4. Repair Agent на существующей карточке проверен в №21.12.4 на реальной VM
   (конфиг перезаписан под токен карточки, авторизация 200); в этом прогоне
   repair на B не выполнялся из-за лимита времени.

### 7.6 Тесты

* `tests/integration/test_multi_vps_isolation.py` — 12 passed.
* Регрессия §9: `test_server_ssh`, `test_agent_installer`,
  `test_agent_installer_compat`, `test_installer_auth_contract`,
  `test_agent_client_dashboard`, `test_server_onboarding`,
  `test_onboarding_recovery`, `test_dashboard_resilience` + новый набор —
  **116 passed**.
* Полный Windows suite (`tests`, кроме известного сетевого `test_pipeline_e2e.py`):
  **1286 passed, 22 skipped**.

### 7.7 Server identity и политика повторного добавления (задание №21.12.6)

Идентичность карточки — это `server_id` (UUID каталога registry). Endpoint
(`host` + SSH-порт) — только признак возможного дубля, а не глобальный ID
сервера. Нормализация (`cfpicker.servers.models.normalize_host`):

| Вход | Сравнимое значение |
| --- | --- |
| ` 203.0.113.10 ` | `203.0.113.10` |
| `VPS.Example.COM.` | `vps.example.com` |
| `[::1]` | `::1` |
| `::ffff:203.0.113.10` | `203.0.113.10` (IPv4-mapped → IPv4) |
| `2001:DB8::1` | `2001:db8::1` (compressed) |

Правило: при `ServerService.add()`/`ServerRegistry.add()` сравнение
нормализованного `host:port` выполняется **под тем же lock, что и вставка**,
поэтому два параллельных добавления одного endpoint не могут оба создать
карточку. При совпадении:

* новая карточка не создаётся, новый Agent token не генерируется,
  credentials не перезаписываются, registry не меняется;
* выбрасывается `DuplicateServerEndpoint` с `existing` (server_id, name,
  endpoint) — вызывающий слой открывает существующую карточку;
* явный отдельный профиль возможен только через `allow_duplicate=True`
  (в Desktop — отдельное подтверждение после предупреждения). Такой профиль
  получает собственные `credential_ref`, credentials, Agent token, known_hosts
  и историю; данные существующей карточки не копируются и не меняются; в
  `metadata` пишется `duplicate_endpoint_profile` и `endpoint_shared_with`.

Разные порты, разные hostname/IP и разные `server_id` — разные карточки.
Изменение host key существующей карточки по-прежнему требует явного
`replace_host_key=True`: без него `HostKeyChanged`, pin не перезаписывается.

Совпадение host-key fingerprint у двух разных endpoint — это предупреждение
(`server_fingerprint_shared` в событиях, `fingerprint_peers()` в сервисе), а не
повод объединять карточки: один и тот же ключ может стоять на нескольких
адресах/портах одной машины и не является глобальным ID.

Проверки: `tests/integration/test_multi_vps_isolation.py` (одинаковый
host:port, разные порты/hostname, нормализация IPv4/IPv6/точки, явный
отдельный профиль, неизменность старых токенов/credentials, параллельное
добавление 6 потоками, повторная проверка после пересоздания сервиса,
совпавший fingerprint, обязательное подтверждение смены host key, отсутствие
секретов в ошибке и `list()`).

#### Исправленный дефект: цикл рестартов при повреждённом config

При повреждённом `config.json` агент завершается с кодом 2
(`INVALIDARGUMENT`), а unit с `Restart=on-failure` перезапускал его каждые
~25 с (наблюдалось 9 рестартов за 4 минуты и `NRestarts=9`). Такой отказ сам
не проходит. В unit добавлен `RestartPreventExitStatus=2`: сервис остаётся в
`failed`, диагностируется, а repair переписывает config и запускает его
явно (`systemctl restart`). Регрессионный тест —
`test_agent_installer_compat.py::test_unit_lifecycle_fields_are_correct`.
### 7.8 Live multi-VPS E2E и recovery (задание №21.12.6)

Две реальные Debian 12.15 aarch64 VM (QEMU, эмуляция), одновременно:

| | VPS-A | VPS-B |
| --- | --- | --- |
| SSH | 127.0.0.1:2222 | 127.0.0.1:2223 |
| machine-id | `f96fec3b…` | `37e47a92…` |
| host key pin | `SHA256:M0UfEPnc…` | `SHA256:NT2VYLOB…` |
| Agent token (sha256 prefix) | `e76f93a024ab` | `2219eb381e2d` |
| диск | отдельный qcow2 | отдельный qcow2 (копия базы → одинаковый fs UUID) |

Карточки созданы один раз через `ServerService.add` (private key), дальше все
фазы использовали только их `server_id`. Результаты:

* повторное добавление A → `DuplicateServerEndpoint`, `card_count=2`,
  credentials/token карточки A не изменились;
* Agent 1.1.0: install/A и install/B `running`, `/health` ok, авторизованный
  `/api/v1/system` ok, неверный токен — 401 на обеих;
* switching A→B→A через `set_active` + живые `health`/`system`/`services`:
  данные каждый раз от той VM, чья карточка активна;
* остановка Agent-B: `systemctl is-active` = `inactive`, dashboard-компонент
  `agent` не `ONLINE`, запросы к A продолжают отвечать `health=ok`;
  `systemctl start` вернул B в `ok` без переустановки Agent;
* потеря SSH-B (`systemctl stop ssh`, возврат отложенным transient-unit):
  `connect(B)` → `SSHConnectionError`, A — `health=ok`, после возврата sshd B
  переподключилась и ответила `ok` без изменения credentials;
* repair B на существующей карточке: Agent остановлен, только
  `/etc/cloudflare-picker-agent/config.json` заменён на `broken`;
  `retry_onboarding_step(B, "agent_install")` переписал config (851 байт,
  pbkdf2), Agent active, авторизованный API 200, чужой токен 401, токен и
  fingerprint A не изменились, API A по-прежнему 200;
* persistence: `ServerService.close()` → новый экземпляр на том же registry:
  те же 2 id, тот же active, равные токены и endpoints, история операций,
  дубль по-прежнему отклоняется, оба Agent отвечают;
* concurrency: параллельные `health`/`system`/`refresh_dashboard`/чтение
  токенов для A и B — все `ok`/`ONLINE`, токены и machine-id различаются;
  вторая одновременная установка Agent того же сервера — `ServerBusy`.

Причина останова Agent-B из №21.12.5: явный `systemctl stop` из тестовой
SSH-сессии (journal 18:21:57, `Stopped` без `Failed`, `Result=success`), затем
тем же драйвером был испорчен config. Приложения это не касалось.

После repair unit на обеих VM содержит `RestartPreventExitStatus=2`;
`NRestarts=0`, `Result=success`, агенты остаются active при последующих
запросах.

Ограничения live-прогона: эмуляция aarch64 (PBKDF2 ≈ 4 с, авторизованный
запрос 5–13 с) даёт транзиентные `ChannelException`/таймауты SSH-каналов;
после исправлений (`open_forward` retry + `AgentAPIError`, таймаут 30 с) они
не влияют на результат. GUI-рестарт приложения не автоматизировался —
проверен persistence/service reconstruction, а не GUI E2E. Смена host key
действующей VM не выполнялась (риск потерять доступ); она покрыта
unit/integration-тестом на реальных файлах known_hosts.

## №21.12.7 — ownership и exit-контракт Agent (живая проверка)

Один физический VPS = одна Agent installation. Владелец записан на хосте в
`/etc/cloudflare-picker-agent/owner.json` (schema 1, 0640 root), поэтому
правило переживает потерю локального registry и переустановку. Установка,
repair, upgrade, rollback и uninstall выполняются только карточкой-владельцем;
duplicate profile получает `AgentOwnershipError` до создания токена и не
меняет config. Передача — только явным `takeover=True`.

Exit-коды: 2 — ошибка конфигурации (`AgentConfigError`: JSON, типы, отсутствующие
поля, нечитаемый файл, форма token), 1 — runtime (ошибка старта сервера,
исключение serve-потока). Unit содержит `RestartPreventExitStatus=2` и
`Restart=on-failure`.

Проверено на двух Debian 12 aarch64 (порты 2222/2223, разные machine-id/host
key):

* install/claim на обеих: owner-маркер, Agent 1.1.0 `active`, `/health` ok,
  авторизованный `/api/v1/system` ok, `NRestarts=0`,
  `RestartPreventExitStatus=2`;
* duplicate profile того же endpoint: отказ, config (`mtime`, `md5sum`) и
  токен владельца не изменились, новый токен не создан, API владельца ok;
* повреждённый `config.json` + `systemctl restart`: `ExecMainStatus=2`,
  `Result=exit-code`, `failed`, `NRestarts=0`, `Scheduled restart job` = 0;
  восстановление файла + restart → `active`, `/health` ok;
* изоляция: при остановленном Agent-B компонент B `health=error`,
  `running=None`; A `active`/`health=ok`, SSH отвечает;
* 3x-ui и Auto-Picker не установлены на этих VM: `installed=None`,
  `running=None`, `error_kind=configuration`; это contract-level поведение, не
  E2E компонентов.

Ограничения те же, что в №21.12.6: эмуляция aarch64 медленная (старт Agent
~15 с), SSH-каналы иногда рвутся; GUI не автоматизировался.

## №21.12.8 — 3x-ui/Xray connection layer

Нормализованная модель (`agent/connections.py`) сохраняет протокол, транспорт,
security и все параметры подключения из `streamSettings`, включая неизвестные
поля; отсутствующее значение отличается от явно пустого; приватные ключи
REALITY не выдаются. Неизвестный транспорт/security/protocol или
непредставимая в URI опция дают `UnsupportedConnection` с причиной, а не
подменяются на TCP/WS. Round-trip проверен fixtures для TCP+TLS,
TCP+REALITY, WS, XHTTP, gRPC, HTTPUpgrade, mKCP, QUIC, Trojan/VMess/
Shadowsocks.

Capabilities привязаны к `server_id`: версии Xray/панели читаются из
`/panel/api/server/status` (если есть), набор транспортов/протоколов/security —
из фактических inbound'ов. Отчёт кешируется в каталоге сервера; при ошибке
возвращается прошлый отчёт со `stale=true`, при первой ошибке —
`available=false` без ложного «ничего не поддерживается».

Ограничение живой проверки: на тестовых Debian 12 VM 3x-ui/Xray не
установлены (`/usr/local/x-ui` нет, 30626 закрыт), поэтому реальное чтение
панели не выполнялось; слой проверен fixtures и HTTP-level тестами агента.
Production не затрагивался.
