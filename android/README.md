# Android: архитектура и прототип

## Что уже сделано

- `android/main.py` — Kivy-интерфейс, который вызывает тот же `cfpicker.Scanner`,
  что и Windows-приложение. Дублирования логики нет.
- `android/buildozer.spec` — конфигурация сборки (arm64-v8a, minSdk 26).
- `tools/build_android.sh` — копирует общий движок в сборочный каталог и
  запускает Buildozer.

## Почему Kivy, а не PySide6

PySide6 официально не поддерживает Android как целевой runtime для
распространения APK, а Kivy + Buildozer — поддерживаемый путь упаковки
Python-кода с нативными зависимостями. Общий движок при этом не меняется:
PySide6 остаётся вариантом для Windows, если понадобится более богатый UI.

## Ключевые ограничения Android

1. **Фоновое выполнение.** Сканирование 50+ узлов с E2E занимает минуты.
   Обычный `Thread` в Kivy останавливается вместе с Activity. Для длительных
   прогонов нужен `Foreground Service` с постоянным уведомлением
   (`FOREGROUND_SERVICE` уже в манифесте). Без него Android 12+ может
   приостановить работу при сворачивании приложения.
2. **Doze и смена сети.** Сканирование нельзя запускать по расписанию без
   `WorkManager`/`JobScheduler`; при переключении Wi-Fi → LTE текущий прогон
   следует считать недействительным и предлагать повторный запуск.
3. **Xray core.** Нужен `xray` под `arm64-v8a`; его нельзя скачивать с
   произвольного URL в runtime. Класть бинарник в `filesDir` **нельзя** при
   targetSdk ≥ 29: Android запрещает exec из writable-каталога приложения
   (проверено на Android 15 — `ProcessBuilder.start()` даёт `IOException`).
   Правильный путь — паковать его как нативную библиотеку
   (`lib/arm64-v8a/libxray.so`, `android:extractNativeLibs="true"`) и
   запускать из `ApplicationInfo.nativeLibraryDir`; SHA256 проверяется при
   сборке. Так же устроен тестовый APK (`tools/build_vpn_test_apk.sh`).
4. **SOCKS-порт.** Слушать только `127.0.0.1` на свободном порту; Android
   разрешает loopback без root.
5. **Секреты.** UUID и API token — в `EncryptedSharedPreferences` (Android
   Keystore), не в открытом JSON. Прототип использует файловое хранилище
   `cfpicker` только для настольного запуска.
6. **Энергия.** Между кандидатами Stage 2 нужен интервал 200–400 мс; при
   уровне заряда < 15 % — предупреждение и запрет запуска по умолчанию.
7. **Свой трафик вне туннеля.** `CfpickerVpnService` вызывает
   `addDisallowedApplication(getPackageName())`, иначе outbound движка (к SOCKS
   и к серверу) попадёт в собственный TUN и данные не пойдут. Цена —
   `dataPlane.verified=false`: трафик нельзя проверять изнутри приложения,
   наблюдатель должен быть снаружи (другое приложение или `adb shell`).
8. **Root не требуется.**

## CA bundle для HTTPS-обновления DrunkLeen

В Android-сборке Python (python-for-android) нет системного CA-хранилища OpenSSL,
поэтому `ssl.create_default_context()` без явного файла может не найти корневые
сертификаты. `engine/cfpicker/source_update.py` использует CA bundle из пакета
`certifi` (он добавлен в `requirements` в `buildozer.spec`). Certifi — pure-Python
пакет с файлом `cacert.pem`; python-for-android устанавливает его в
`site-packages`, поэтому после установки путь `certifi.where()` указывает внутрь
приватного каталога приложения.

Проверка после сборки (выполняется автоматически в `tools/build_android.sh`):

```bash
unzip -l android/bin/*.apk | grep certifi/cacert.pem
```

Если файла нет — обновление DrunkLeen на устройстве завершится ошибкой
`CA bundle`/`CERTIFICATE_VERIFY_FAILED` и Stage 1 продолжит работу на локальной
или bundled-базе. Отключать TLS-проверку в этом случае нельзя.

## Сборка (требуется Linux/WSL + Android SDK/NDK)

```bash
# из корня репозитория, в WSL/Linux
./tools/build_android.sh
# результат: android/bin/cloudflarepicker-0.1.0-arm64-v8a-debug.apk
```

Первый запуск Buildozer скачивает SDK/NDK (~2 ГБ) и требует Java 17.
На текущей Windows-машине Android SDK/NDK отсутствуют, поэтому APK здесь не
собирался и не запускался; это зафиксировано в отчёте как ограничение.

## Что нужно добавить до релиза

- Foreground Service (python-for-android `service_only` или нативная обёртка);
- распаковка и проверка Xray из assets;
- EncryptedSharedPreferences через `pyjnius`;
- экран истории прогонов и экспорт диагностики;
- подпись release-сборки и инструкция распространения (APK + SHA256).

## Multi-VPS и SSH на Android

Экран **VPS** использует тот же `cfpicker.servers` core, что и Desktop:
реестр, host-key verification, discovery, agent lifecycle и server-scoped
клиенты/подписки. Сетевые операции запускаются в worker-потоке.

Транспорт SSH — `ParamikoSSHTransport` (общий интерфейс `SSHTransport`).
В `buildozer.spec` добавлены `openssl`, `pyopenssl`, `paramiko` и
`cryptography`; `tools/check_android_ssh_config.py` проверяет конфигурацию до
сборки, а `tools/build_android.sh` после сборки проверяет наличие пакетов в APK.

Это **конфигурация**, а не доказательство Android runtime: Android SDK/NDK,
устройство и эмулятор на текущей машине отсутствуют. Нужна сборка в
Linux/WSL, затем проверка на Pixel: host-key confirmation, password,
private key/passphrase, SSH tunnel к агенту, timeout, reconnect и закрытие
соединений при lifecycle events. Если python-for-android не соберёт
cryptography для выбранной ABI, сборка должна упасть с явной ошибкой, а не
подменять SSH заглушкой.
Windows Kivy smoke не считается Android runtime.

## VPN engine (Unified VPN Engine, #21.12.12)

Общий движок подключения живёт в `engine/cfpicker/vpn/` и используется и
Windows-, и Android-сборкой. Android-часть — единственное место, где нужен
нативный код.

### Что добавлено в Android

- `native/java/com/dontpanicma/cloudflarepicker/vpn/CfpickerVpnService.java` —
  настоящий `VpnService`: согласие пользователя, `VpnService.Builder` (адрес,
  маршруты, DNS, MTU), `setBlocking(true)` (fail-closed), foreground service с
  уведомлением, владение `ParcelFileDescriptor`, `onRevoke()`, отслеживание
  потери сети, освобождение дескриптора в `onDestroy()`.
- `native/java/.../VpnConsentActivity.java` — системный диалог согласия
  (`VpnService.prepare`), результат возвращается в сервис через `CountDownLatch`.
- `native/AndroidManifest.vpn.xml` — фрагмент манифеста с
  `BIND_VPN_SERVICE`, `foregroundServiceType="specialUse"` и property
  `PROPERTY_SPECIAL_USE_FGS_SUBTYPE`.

Почему Java, а не Kotlin: python-for-android компилирует из `android.add_src`
только Java своим Gradle-шаблоном. Kotlin-модуль потребовал бы Kotlin-плагин и
собственный classpath, который на этой машине нечем проверить; Java
компилируется существующим конвейером без второго тулчейна.

### Форвардер (data plane)

TUN-дескриптор сам по себе не переносит пакеты. Форвардер —
`hev-socks5-tunnel 2.20.0` (MIT): `libhev-socks5-tunnel.so` из официального AAR
плюс класс `hev.htproxy.TProxyService` (JNI-мост, `TProxyStartService(configPath,
fd)`). Получает **путь к файлу конфигурации**, а не YAML-текст — JNI вызывает
`hev_socks5_tunnel_main(path, fd)`. Дескриптор остаётся во владении
`CfpickerVpnService` и закрывается только после `TProxyStopService()`, который
join'ит нативный поток.

Без упакованных `.so` и jar `CfTunForwarder` бросает
`ClassNotFoundException` с точной инструкцией, а `startTunnel()` возвращает
`forwarder_unavailable` — вместо фиктивного «VPN работает».

```bash
python tools/fetch_vpn_forwarder.py --android   # пинит 2.20.0, сверяет sha256
```

Кладёт `libs/<abi>/libhev-socks5-tunnel.so` (4 ABI) и `libs/hev-htproxy.jar`
(`android/libs/` в `.gitignore`: бинарники воспроизводимы). `buildozer.spec`
подхватывает их через `android.add_libs_arm64_v8a` и `android.add_jars`.

### Сборка

```bash
# Полный APK приложения: Linux/WSL + Android SDK/NDK + Java 17
./tools/build_android.sh

# Только VPN-модуль, прямо на Windows (aapt2+d8+zipalign+apksigner из SDK):
bash tools/build_vpn_test_apk.sh          # android/build/cfpicker-vpn-test-debug.apk
```

`build_vpn_test_apk.sh` собирает подписанный debug APK с `CfpickerVpnService`,
`CfTunForwarder`, `VpnConsentActivity`, `VpnTestActivity` и `.so` — это
проверяемый артефакт модуля (644 KB, minSdk 26, все 4 ABI: arm64-v8a,
armeabi-v7a, x86, x86_64). Полное приложение по-прежнему собирается только
Buildozer'ом на Linux.

APK содержит `hev.htproxy.TProxyService` в dex (jar передан в `d8`) и все четыре
`.so`; `CfpickerVpnService` исключает собственный пакет из VPN
(`addDisallowedApplication`), иначе outbound Xray зацикливается в TUN. Из-за
этого проба трафика изнутри приложения невозможна: сервис отдаёт
`dataPlane.verified=false` с причиной, а движок фиксирует
`data-plane-unverified`.

На этой машине APK собран и подписан, Java скомпилирован (`javac`, API 37), но
на устройстве не запускался: `adb devices` пуст, а эмулятор требует
аппаратной виртуализации (`emulator -accel-check`: "Android Emulator hypervisor
driver is not installed").
