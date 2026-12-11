# Unified VPN Engine (Windows + Android)

Задание №21.12.12. Встроенный движок подключения: пользователь и администратор
подключаются к серверам из приложения, без стороннего VPN-клиента.

## 1. Что было в проекте до начала работы

| Компонент | Состояние до задания |
|---|---|
| `cfpicker.clients.connection.ConnectionSpec` | Готов: lossless-модель inbound, `to_stream_settings()` без потерь |
| `cfpicker.clients.models.ClientProfile` / `ClientIdentity` | Готов: профиль без секретов, identity отдельно |
| `cfpicker.clients.store.ClientProfileStore` | Готов: `index.json` + DPAPI-контейнер на профиль |
| `cfpicker.clients.serializer.ProfileSerializer` | Готов: URI, `native_outbound()`, экспорт |
| `cfpicker.local.*` | Готовы: пул, результаты, `LocalConfigRefreshManager`, `LocalProfileService` |
| `132/cf-auto-picker/picker.py` | Эталон Termux: Xray + curl E2E, только чтение |
| Xray binary в репозитории | Отсутствовал; на машине есть `xray 26.11.9` в WinGet |
| Proxy Chain Foundation | Отсутствовал полностью |
| Windows TUN / Wintun | Отсутствовали |
| Android VpnService | Отсутствовал; `android/` — Kivy + Buildozer без Gradle |

Реального подключения в проекте не было ни на одной платформе: были профили,
URI и контракты, но не движок.

## 2. Архитектура

```
engine/cfpicker/vpn/
  states.py      VPNState + проверяемая машина состояний (CONNECTED только с подтверждением)
  config.py      EngineConfigBuilder, EngineSettings, CapabilityMatrix
  runtime.py     XrayRuntime (ABC) + XrayBinaryRuntime + UnavailableRuntime
  engine.py      VPNEngine: initialize/connect/disconnect/reconnect/switch_profile/…
  monitor.py     ConnectionMonitor, ReconnectPolicy, ReconnectController
  health.py      HealthChecker (SOCKS5 + HTTP), socks5_connect
  stats.py       TrafficStats + реальные счётчики процесса
  platform.py    PlatformAdapter (ABC), PlatformPlan, LoopbackAdapter
  windows.py     WindowsPlatformAdapter: TUN/routes/DNS/journal/recover
  android.py     AndroidPlatformAdapter + NativeTunnelBridge/JniusBridge
  diagnostics.py EngineDiagnostics (ring buffer + redaction)
  resolver.py    ProfileResolver: store / активная версия локального пула
  redact.py      Redactor (по значениям секретов, не по regex)
  errors.py      типизированные ошибки с `kind`
```

Единый контракт (`VPNEngine`): `initialize()`, `connect(profile_id)`,
`disconnect()`, `reconnect()`, `switch_profile(profile_id)`, `get_status()`,
`get_stats()`, `get_diagnostics()`, `shutdown()`.

Состояния: `STOPPED`, `INITIALIZING`, `STARTING`, `CONNECTING`, `CONNECTED`,
`RECONNECTING`, `DISCONNECTING`, `DISCONNECTED`, `FAILED`. Переходы описаны
таблицей `TRANSITIONS`; `CONNECTED` требует `confirmed=True`, иначе
`unconfirmed_readiness` — UI не может показать туннель, которого нет.

## 3. Выбранная интеграция Xray

### Windows — внешний исполняемый файл

| Вариант | Вердикт |
|---|---|
| Отдельный `xray.exe` | **Выбран.** Работает на Windows и Android одинаково, версия проверяема, `xray run -test` валидирует конфиг до запуска, процесс изолирован |
| Xray-core как библиотека | Нет стабильного C ABI для Python; потребовал бы cgo-обёртку, которую здесь нечем собирать |
| Go bindings | Только внутри Go-программы; Python-биндингов нет |
| gomobile/libXray | Даёт `.aar`/`.so` для Android, но требует Go+gomobile тулчейн; остаётся вариантом на будущее, контракт `XrayRuntime` его примет |

Выбор сделан не по удобству Python-интеграции, а по проверяемости: бинарник сам
сообщает версию, сам отвергает неподдерживаемый конфиг, его легко убить и
перезапустить, и он одинаков на обеих платформах.

### Android — тот же бинарник + нативный VpnService

`XrayBinaryRuntime` запускает `xray` из `assets/xray` (arm64-v8a) в
приватном каталоге приложения; TUN-дескриптор выдаёт только `VpnService`,
поэтому нативная часть вынесена в Java-модуль. `gomobile/libXray` (вариант C)
не выбран: сборка требует Go/gomobile, а результат нечем проверить на этой
машине; `PlatformAdapter`/`XrayRuntime` позволяют заменить реализацию без
изменения жизненного цикла.

## 4. Реализованные компоненты

- **EngineConfigBuilder** — `ClientProfile` + `ClientIdentity` → документ Xray.
  Переиспользует `ProfileSerializer.native_outbound()`; добавляет inbound
  (SOCKS/HTTP на loopback), routing (private → direct), mux, log. Гарантии:
  блокирующие проблемы `ConnectionSpec` отклоняются; `streamSettings`
  проецируется в клиентскую форму и сверяется с исходным `ConnectionSpec`;
  каждый строковый параметр обязан присутствовать в итоговом JSON, иначе
  `EngineConfigError(kind="parameter_loss")`.
- **CapabilityMatrix** — матрица «фича × минимальная/удалённая версия ×
  платформа». Неизвестная версия блокирует фичи с требованием версии.
- **XrayBinaryRuntime** — `version()`, `validate()` (`xray run -test`),
  `start()` с таймаутом и ожиданием готовности loopback-порта, watchdog
  аварийного завершения, захват stdout/stderr с редактированием секретов,
  `stop()` с убийством дерева процессов (`taskkill /T` / process group),
  удаление временного каталога и конфига.
- **VPNEngine** — потокобезопасный (`RLock` + неблокирующий op-lock →
  `kind="busy"`), отмена, таймауты, переключение профилей с сохранением
  старого соединения при неудаче, ограниченный reconnect, ручное отключение
  без авто-переподключения, fail-closed.
- **ConnectionMonitor / ReconnectController** — периодический health-check,
  обнаружение падения процесса, задержки с backoff и отменой.
- **HealthChecker** — реальный SOCKS5-handshake + HTTP-запрос через туннель.
- **TrafficStats** — реальные счётчики ОС для процесса движка (Windows
  `GetProcessIoCounters`, Linux/Android `/proc/<pid>/io`); при недоступности
  — `None` и `source="unavailable"`, не нули.
- **WindowsPlatformAdapter** — probe без изменений (Wintun, elevation, route
  tool), план маршрутов (`0.0.0.0/1` + `128.0.0.0/1`, bypass `/32` для
  сервера, DNS), журнал перед изменениями, отказ без
  `allow_system_changes=True` и без прав администратора, `teardown()` по
  журналу, `recover()` после падения.
- **AndroidPlatformAdapter + Java VpnService** — согласие через
  `VpnConsentActivity`, `VpnService.Builder` (адрес, маршруты, DNS, MTU),
  `setBlocking(true)`, foreground service с уведомлением, владение
  `ParcelFileDescriptor`, `onRevoke()`, отслеживание сети, освобождение
  дескриптора.
- **ProfileResolver** — обычный профиль из store или узел **активной версии**
  локального пула; узел вне активной версии → `stale_node`.

## 5. Схема ClientProfile → VPN Engine

```
ClientProfileStore.get(profile_id) ─┐
ClientProfileStore.identity(id)     ├→ ProfileResolver → ResolvedProfile
LocalConfigRefreshManager.active_version(id, transport) ┘        (profile+identity)
        ↓
EngineConfigBuilder.build(profile, identity, xray_version, platform)
        ↓  EngineConfig (документ + digest + redactor)
XrayRuntime.validate() → `xray run -test` (реальный бинарник)
        ↓
XrayRuntime.start() → loopback inbound готов
        ↓
HealthChecker.check() → HTTP через SOCKS  (без этого CONNECTED не наступает)
        ↓
PlatformAdapter.plan()/apply() → proxy-only | tun
        ↓
CONNECTED (confirmed=True)
```

Профиль остаётся единственным источником конфигурации: второй формат не
создавался. Секреты берутся из `ClientProfileStore` (DPAPI), в документ идут
только в память и во временный файл `0600`, который удаляется.

## 6. Результаты Windows

Проверено на реальном `xray 26.11.9` (WinGet), Python 3.14:

- `xray version` читается движком; `xray run -test` принял сгенерированные
  конфиги для VLESS+WS/TLS, VLESS+XHTTP/TLS, VLESS+gRPC/TLS,
  VLESS+HTTPUpgrade/TLS, VLESS+TCP/REALITY, VMess+TCP, VMess+mKCP,
  Trojan+WS/TLS, Shadowsocks+TCP.
- Реальный запуск: процесс стартует, SOCKS-порт слушает, счётчики
  `GetProcessIoCounters` читаются (реальные байты), `stop()` убивает процесс,
  временный конфиг и каталог удаляются, повторный запуск работает.
- Обнаружение падения: принудительное убийство процесса поднимает watchdog и
  `status().crash == True`.
- Fail-closed: при старте с недостижимым сервером inbound поднимается, но
  health-check не проходит → движок не переходит в `CONNECTED`
  (`kind="health_failed"`).
- Wintun: `wintun.dll` на машине нет → `probe()` честно отдаёт `tun=False` с
  причиной; `plan(mode="tun")` → `PlatformError(kind="tun_unavailable")`;
  `apply()` без подтверждения → `confirmation_required`/`elevation_required`.
  Реальный TUN не создавался, маршруты не менялись.

Две находки реального бинарника, которые изменили код:

1. **QUIC-транспорт удалён в 26.x** («has been removed and migrated to XHTTP
   stream-one H3»). Матрица теперь содержит `removed_in_version=(26, 0, 0)`;
   попытка собрать QUIC на 26.x → `EngineConfigError(kind="feature_removed")`.
2. **REALITY требует `serverName`, а не `serverNames`** (3x-ui хранит списки).
   Билдер проецирует панельные поля в клиентские (`serverName`, `shortId`),
   сохраняя значения; тест на реальном бинарнике это подтверждает.

## 7. Результаты Android

- `javac` (JDK 25 из Android Studio) + `android.jar` API 37: оба Java-файла
  компилируются, классы `CfpickerVpnService`, `CfpickerVpnService$TunnelForwarder`,
  `CfpickerVpnService$1`, `VpnConsentActivity` созданы (exit 0).
- `android/buildozer.spec` дополнен `android.add_src = native/java` и
  разрешением `FOREGROUND_SERVICE_SPECIAL_USE`.
- Манифест-фрагмент `android/native/AndroidManifest.vpn.xml` объявляет сервис с
  `BIND_VPN_SERVICE`, `foregroundServiceType="specialUse"` и property
  `PROPERTY_SPECIAL_USE_FGS_SUBTYPE`.
- **APK не собран**: Buildozer на Windows не работает, NDK/Linux-сборки нет,
  `android/libs/arm64-v8a/` (форвардер) и `android/assets/xray/` (бинарник под
  arm64) отсутствуют, устройства ADB нет.
- **E2E-туннель на Android заблокирован конкретно**: TUN-дескриптор не переносит
  пакеты без форвардера (hev-socks5-tunnel или аналог). Поэтому
  `startTunnel()` при отсутствии класса `CfTunForwarder` **не** поднимает
  интерфейс и возвращает `forwarder_unavailable`, а не изображает VPN.

## 8. Fail-closed и известные ограничения

Гарантии:

- `CONNECTED` только после health-check через туннель;
- на Android `setBlocking(true)`: мёртвый движок = потеря пакетов, не утечка;
- Android: маршруты — половины по умолчанию, исходный default не удаляется;
- Windows: исходный `0.0.0.0/0` не переписывается, но во время туннеля
  добавляются `0.0.0.0/1` и `128.0.0.0/1` — они **специфичнее** default-маршрута,
  поэтому весь IPv4-трафик уходит в туннель (это full-tunnel, а не «безопасное
  дополнение»). Наружу остаются только `/32` bypass-маршруты эндпоинта. Журнал
  пишется до изменений, каждый успешно добавленный маршрут записывается сразу;
  `teardown()`/`recover()` удаляют только свои строки (gateway + ifIndex) и
  пропускают строку, которая уже не совпадает с журналом;
- Windows: активный сторонний VPN (адаптер up или владеет `0.0.0.0/0`/`/1`)
  блокирует `plan(mode="tun")` с `third_party_vpn_active` — маршруты не ставятся;
- `disconnect()` ставит cancel-флаг и manual-флаг: ни одна отложенная попытка
  reconnect не поднимет туннель;
- `teardown` сначала останавливает движок, потом восстанавливает систему;
  ошибка восстановления логируется как `platform-teardown`, состояние не
  выдаётся за рабочее.

Ограничения (не проверено/не реализовано):

- Windows kill switch (правило firewall) не применяется автоматически: план его
  не содержит, `kill_switch=False`.
- Windows TUN не создавался: нет Wintun, нет прав администратора.
- Android форвардер отсутствует → реального туннеля на устройстве нет.
- Android переключение Wi-Fi↔LTE обрабатывается на уровне состояния
  (`network_lost`/`network_restored` + bounded reconnect), но на устройстве не
  проверялось.
- IPSec/«бесшовное» переключение профилей не реализовано: переключение
  последовательное, с остановкой старого движка после успешной проверки нового.

## 9. Совместимость с будущими возможностями

- `EngineConfigBuilder.build(..., hops=[(profile, identity), ...])` уже
  формирует цепочку: `hops[0]` dialится первым, каждый следующий получает
  `sockopt.dialerProxy` предыдущего. Одиночное подключение — частный случай,
  жизненный цикл менять не придётся.
- `PlatformPlan` описывает маршруты списком с `purpose`, поэтому split
  tunneling и выборочный routing добавляются как правила плана.
- `ProfileResolver` не знает о цепочках, но возвращает `ResolvedProfile` с
  `profile`+`identity`, чего достаточно для `ProxyRegistry`/`ProxyChainManager`.
- `ChainDiagnostics` ложится на `EngineDiagnostics` (ring buffer + redaction).
- `TrafficStats` использует источник байт как параметр — gRPC stats Xray
  подключается заменой `byte_reader`.

## 10. Тесты

`tests/test_vpn_engine.py` — 65 тестов, все проходят:

- unit: config (TLS/REALITY/протоколы/транспорты/потери параметров), матрица
  возможностей, машина состояний, redaction, статистика без источника;
- реальный процесс Xray: версия, валидация 9 комбинаций, отказ QUIC, отказ
  VLESS без TLS, реальный start/stop/restart, удаление временных файлов,
  обнаружение падения, реальные счётчики;
- реальные сокеты: HealthChecker через собственный SOCKS5+HTTP сервер;
- движок (fake runtime): connect/disconnect, fail-closed при неудачном
  health-check, отказ валидации до старта, переключение профилей (успех,
  неудача с сохранением старого, no-op), ручное отключение без reconnect,
  ограниченный reconnect, отмена reconnect, восстановление после потери сети,
  shutdown, независимость VPS;
- локальный пул: подключение к активной версии, ротация → новый узел, старый
  узел отклоняется как `stale_node`;
- Windows adapter: probe, отказ без подтверждения, план маршрутов, recovery
  журнала;
- Android: манифест, гарантии в Java-исходнике, consent-activity, buildozer,
  отказ без нативного модуля, передача `blocking`/`socksPort`, teardown.

## 11. TUN data plane (№21.12.13)

### 11.1 Выбранный форвардер и почему именно он

| Критерий | hev-socks5-tunnel 2.20.0 | tun2socks (xjasonlyu) | badvpn-tun2socks |
|---|---|---|---|
| Лицензия | MIT | GPL-3.0 | GPL-2.0, заброшен |
| Windows | да (нативный, 2.20.0: MSVC+Clang, `wintun.dll`) | да (Go, wintun) | нет |
| Android arm64 | да, `.so` + JNI `TProxyStartService(config, fd)` | в теории (gomobile) | только старый NDK |
| Готовый бинарник | да (signed release: win-x64, 4 ABI, AAR) | нужен Go-тулчейн | нет |
| TCP/UDP/DNS | TCP + UDP (fullcone), UDP-in-TCP | TCP/UDP | TCP/UDP |
| IPv4/IPv6 | dual stack | dual stack | IPv4 |
| MTU | конфигурируемый | конфигурируемый | конфигурируемый |
| Приём готового fd | да (`main_from_str`/`main_from_file`) | нет | нет |

На этой машине нет ни MSVC/clang, ни Go, ни NDK, поэтому решающим стало
наличие официальных подписанных артефактов для обеих целей и способность
принять дескриптор, созданный `VpnService`. Один upstream-проект на обе
платформы — один контракт `TunForwarder`, без второго IP-стека.

### 11.2 Схема datapath

```
приложение → системный TUN ──(IP пакеты)──> hev-socks5-tunnel ──(SOCKS5)──> 127.0.0.1:PORT (Xray inbound)
                    ↑                        │                                   │
                    └──── ответные пакеты ───┘                                   └→ outbound (VLESS/…) → интернет
```

Windows: адаптер Wintun создаёт **сам форвардер**, адрес `198.18.0.1/24` и
маршруты применяются после старта (обратный порядок относительно VpnService).
Android: дескриптор создаёт `VpnService.Builder`, форвардер получает fd и не
владеет им.

### 11.3 Порядок и fail-closed

Подключение: профиль → `xray run -test` → запуск Xray → SOCKS5 health-check →
TUN + форвардер → **проба реального TCP из адреса туннеля** → `CONNECTED`.
Отключение — в обратном порядке: движок → форвардер → маршруты → интерфейс.

`CONNECTED` без успешной пробы не выставляется: `_verify_data_plane()` бросает
`dataplane_failed`, движок останавливается, платформа откатывается.
Монитор связи раз в `policy.health_interval` проверяет и движок, и форвардер;
смерть форвардера при живом Xray — `forwarder_down`: остановка движка, откат
маршрутов, `FAILED` (иначе пакеты уходили бы в никуда).

### 11.4 Что измерено, а что нет

Измерено на этой машине: версия форвардера (2.20.0), отказ без elevation
(`elevation_required`), реальные счётчики адаптеров через `GetIfEntry2`
(сверены с `netsh`), реальный TCP через локальный сокет, порядок вызовов и
fail-closed на интеграционных тестах движка.

**Измерено на реальном kernel-TUN (Windows, №21.12.13):** `tools/vpn_tun_integration.py`
поднимает локальный Xray, создаёт Wintun-адаптер и ровно один `/32` маршрут в
`203.0.113.7` (TEST-NET-3), и **сквозной payload возвращается**: HTTP-ответ с
маркером через TCP (0.4 мс), UDP-эхо (20 байт), DNS-ответ A 203.0.113.7, прирост
счётчиков ядра `rx +536 / tx +399`. Отчёт — `artifacts/tun_datapath_report.json`:
31 PASS, 1 SKIP (`external_ip`).

**Не измерено**: внешний IP на выходе VPN — для этого нужен управляемый внешний
peer (VPS вне рамок задания), а тестовый exit локальный, поэтому его egress IP
совпал бы с обычным подключением. Android-устройство/эмулятор недоступны
(нет телефона в ADB, `emulator -accel-check` → hypervisor-драйвер не установлен).

Android (сборка и статика — проверены, runtime — нет). Два дефекта, найденные
при аудите: (1) `hev.htproxy.TProxyService` не попадал в dex тестового APK, и
рефлексия `CfTunForwarder` падала бы на устройстве — jar теперь передаётся в
`d8`; (2) `VpnService` не исключал собственное приложение, поэтому outbound
Xray (тот же UID) захватывался TUN и зацикливался — добавлен
`addDisallowedApplication(getPackageName())`. Следствие второго пункта: проба
трафика изнутри приложения невозможна (исключённый сокет идёт мимо TUN), сервис
честно отдаёт `dataPlane.verified=false` с причиной, а движок пишет
`data-plane-unverified`; доказательство Android-трафика требует внешнего
наблюдателя (другое приложение или `adb shell`).

### 11.5 Windows/Wintun: что выяснено реальными запусками (№21.12.13, повторно)

Эти факты дорого получены на живой машине и должны остаться в коде:

1. **Адрес адаптеру назначает не форвардер.** hev вызывает
   `hev_tunnel_set_ipv4(ipv4, 32)`, но на Wintun адаптер остаётся без IPv4
   (`GetAdaptersAddresses` показывает только `fe80::`). Без адреса `route add`
   либо не выполняется, либо маршрут ведёт в никуда: пакеты не попадают в
   форвардер. Поэтому адрес ставит адаптер — через **IP Helper**
   (`CreateUnicastIpAddressEntry` по LUID адаптера), а не через
   `netsh ... name=<alias>`.
2. **`netsh` по имени — ловушка.** При повторных запусках в системе живут
   «теневые» Wintun-устройства (`SWD\Wintun\{GUID}`) с тем же именем: `netsh`
   находит чужую/старую запись, отвечает «Этот объект уже существует», и новый
   адаптер остаётся на APIPA (`169.254.x`). Лечится тремя вещами: уникальное
   имя адаптера, `prune_wintun_devices()` (удаляет `SWD\Wintun`-узлы, которых
   нет среди присутствующих адаптеров — чужие VPN не трогаются) и
   закреплённый `tunnel.guid`.
3. **Ненайденные узлы ищутся только с флагом phantom.** `CM_Locate_DevNode`
   без `CM_LOCATE_DEVNODE_PHANTOM` возвращает `CR_NO_SUCH_DEVNODE` (13) для
   отсутствующих устройств, поэтому удаление «висевших» адаптеров молча не
   работало.
4. **MTU у Wintun — 65535 и не меняется.** `netsh ... set subinterface mtu=`
   возвращает успех, но драйвер оставляет 65535; MTU задаётся в конфиге
   форвардера (`tunnel.mtu`), и проверять надо его, а не счётчик адаптера.
5. **Маршрут в туннель должен быть on-link** (`gateway 0.0.0.0`, `if <index>`):
   с настоящим шлюзом стек начинает ARP-ить шлюз через тот же TUN и IP-пакеты
   до форвардера не доходят.
6. **Форвардер сам удаляет адаптер при штатном завершении.** «Адаптер
   отсутствует» при teardown — это успех, а не ошибка.
7. **`connect()` — не доказательство.** hev завершает локальный TCP-handshake
   до обращения к SOCKS5, поэтому успешный `connect()` бывает и при мёртвом
   Xray. Доказательством считается только вернувшийся payload.
8. **Локальная цель не годится для E2E-пробы на Windows.** Пакет к адресу,
   принадлежащему самой машине, доставляется локально и обходит TUN, а `route
   add` на такой адрес отклоняется. Нужен внешний (не локальный) адрес, но
   тогда `xray` (outbound `freedom`) пойдёт по тому же `/32`-маршруту и получит
   петлю: в реальном клиенте эту роль играет удалённый VPS с bypass-маршрутом, а
   не локальный inbound.
9. **Как петля обойдена в тесте (и почему это не mock).** Цель — `203.0.113.7`
   из TEST-NET-3, единственный `/32` в туннель; в тестовом Xray правило
   маршрутизации отправляет этот адрес на SOCKS-outbound к управляемому exit на
   loopback (`127.0.0.1`, а не в туннель), всё остальное — в `blackhole`. Все
   реальные звенья (ядро → Wintun → hev → SOCKS5-inbound Xray → routing →
   outbound) настоящие; подменён только дальний конец последнего хопа, и отчёт
   это явно помечает. Альтернативы (локальный адрес, `freedom` на удалённый
   адрес) дают обход TUN или петлю — см. пункт 8.
10. **`connect()` бессмысленен и без туннеля.** Аплинк этой машины
    (USB-тетеринг) принимает TCP на **любой** адрес и порт и закрывает его без
    данных — прозрачный прокси. Поэтому проверка «без туннеля недоступно»
    требует именно payload-маркера, а не успешного `connect()`.
11. **Удаление адаптера асинхронно.** `GetIfEntry2` (`interface_exists`) ещё
    видит устройство, которое уже удаляется, поэтому «адаптер остался» надо
    решать по списку реальных адаптеров (`GetAdaptersAddresses`), а не по
    `GetIfEntry2`; иначе teardown рапортует ложный leftover.

Что подтверждено реальным запуском: адаптер Wintun создаётся, адрес назначается
и сохраняется, on-link маршрут ставится, IP-пакеты проходят TUN → hev → Xray
SOCKS5-inbound → outbound → управляемый exit и **возвращаются** (TCP payload,
UDP echo, DNS); счётчики растут; падение Xray и остановка форвардера блокируют
трафик; перезапуск Xray и переподключение восстанавливают передачу; teardown не
оставляет адаптеров, маршрутов и процессов.

### 11.6 Android 15, реальное устройство: что доказано (№21.12.13)

Устройство: Xiaomi Redmi Note 8T (`willow`), crDroid 11.2, Android 15 (SDK 35),
`arm64-v8a`, Wi-Fi. Тестовый APK `android/build/cfpicker-vpn-test-debug.apk`
(13 МБ, minSdk 26, targetSdk 34) собирает `tools/build_vpn_test_apk.sh`, прогон
выполняет `tools/android_tun_datapath.py`, отчёт —
`artifacts/android_tun_datapath.json`: **25 PASS, 0 FAIL, 1 SKIP**.

Измерено на телефоне (физическое устройство, не эмулятор; наблюдатель —
`adb shell`, uid 2000, VPN его не исключает):

| Проверка | Результат |
|---|---|
| VPN поднят | `{"ok":true,"running":true,"forwarder":"CfTunForwarder","blocking":true}`; `dumpsys connectivity` → `VPN CONNECTED`, `tun0`, `10.111.222.1/32`, маршруты `0.0.0.0/1` + `128.0.0.0/1`, UID приложения в исключениях |
| TCP через TUN | `https://1.1.1.1/` → **301** за 0.2–0.6 с; в логе движка `accepted tcp:1.1.1.1:443` |
| UDP DNS через TUN | сырой запрос `printf … \| nc -u 1.1.1.1 53` → **61 байт** ответа с QR=1 |
| Fail-closed | движок убит при живом сервисе → запрос `000` за 3–8 мс; `engine_restart` → SOCKS отвечает, туннель снова отдаёт 301 |
| Crash-путь | `am force-stop` → VPN-сеть исчезает (проверено поллингом, не одним замером), прямой запрос снова работает |
| Реконнект | холодный старт: движок → VPN → HTTP через туннель 301 |
| Честность data plane | `dataPlane={"ok":true,"verified":false,…}` — приложение исключено из своего туннеля |

Уроки, полученные на устройстве (должны остаться в коде):

1. **`run-as` не имеет сети.** Процесс в домене `runas_app` не может даже
   `curl` (код 000), хотя в его группах есть `inet`. Движок обязан запускать
   сам app-процесс — как в реальном клиенте (Python → Xray).
2. **targetSdk ≥ 29 запрещает exec из `filesDir`.** `ProcessBuilder.start()`
   даёт `IOException`; бинарник пакуется как `lib/arm64-v8a/libxray.so` с
   `android:extractNativeLibs="true"` и запускается из
   `ApplicationInfo.nativeLibraryDir`.
3. **`Process.pid()` отсутствует в Android libcore** — `NoSuchMethodError`
   роняет процесс сразу после старта движка.
4. **adb-shell раскрывает `$`.** `am broadcast -n pkg/.EngineRunner$Receiver`
   без кавычек уходит в никуда (`$Receiver` → пусто); компонент надо квотировать.
5. **Копирование бинарника в data-каталог.** App UID не читает
   `/data/local/tmp` (SELinux `shell_data_file`), а `adb shell` stdin обрезает
   большой payload (33 МБ → 928 байт). Работает только пайп на устройстве:
   `cat /data/local/tmp/x | run-as pkg sh -c 'cat > files/engine/xray'`
   (md5 совпал).
6. **ETXTBSY.** Перезапись запущенного бинарника невозможна; снимается
   `am force-stop` пакета.
7. **Сеть оператора искажает проверки.** Порт 80 молча дропается, порт 53
   переписывается: `example.com` → `8.6.112.0`/`8.47.69.0` и с туннелем, и без.
   Поэтому TCP проверяется IP-литералом, DNS — сырым UDP-запросом, а «имя →
   страница» сравнивает ответ туннеля с ответом без туннеля и при совпадении
   честно помечается SKIP, а не FAIL.

Ограничение, не выдаваемое за успех: внешний IP через туннель равен обычному
egress (`203.0.113.16`), потому что реального VPN-сервера нет — проверка
записана как ограничение (exit = собственный аплинк телефона).
