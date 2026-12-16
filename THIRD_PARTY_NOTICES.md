# Сторонние компоненты и лицензии

Код этого репозитория распространяется по лицензии MIT (см. [`LICENSE`](LICENSE)).
В собранные приложения входят сторонние компоненты. Их лицензии перечислены ниже,
полные тексты лежат в каталоге [`licenses/`](licenses).

## Что входит в сборки

| Компонент | Лицензия | Автор / источник | Где используется | Текст лицензии |
| --- | --- | --- | --- | --- |
| Xray-core | MPL-2.0 | XTLS / Project X — <https://github.com/XTLS/Xray-core> | `app/mobile/.../libxray.so`, `xray.exe` в Windows-сборке | [`licenses/MPL-2.0.txt`](licenses/MPL-2.0.txt) |
| hev-socks5-tunnel | MIT, © 2022 hev | <https://github.com/heiher/hev-socks5-tunnel> | `libhev-socks5-tunnel.so`, `hev-htproxy.jar`, `hev-socks5-tunnel.exe` | [`licenses/MIT-hev-socks5-tunnel.txt`](licenses/MIT-hev-socks5-tunnel.txt) |
| DrunkLeen IP Scanner (список `drunkleen_ipv4.txt`, 4240 подсетей `/24`) | MIT, © 2024 DrunkLeen | <https://github.com/drunkleen/ip-scanner> (`assets/ipv4.txt`) | `engine/cfpicker/data/drunkleen_ipv4.txt`, `app/mobile/src/main/assets/drunkleen_ipv4.txt` | [`licenses/MIT-drunkleen-ip-scanner.txt`](licenses/MIT-drunkleen-ip-scanner.txt) |
| Wintun (`wintun.dll`) | Wintun Prebuilt Binaries License (© WireGuard LLC) | <https://wintun.net/> | `Tunnel.exe` (`_internal/hev/wintun.dll`), неизменённый подписанный DLL | [`licenses/Wintun-Prebuilt-Binaries-License.txt`](licenses/Wintun-Prebuilt-Binaries-License.txt) |
| GeoIP / GeoSite (`geoip.dat`, `geosite.dat`) | CC-BY-SA-4.0 и/или GPL-3.0 | XTLS/Xray-rules-dat, Loyalsoldier/geoip, v2fly/geoip; содержит GeoLite Data от MaxMind (<https://maxmind.com>) | `app/mobile/src/main/assets/geoip.dat`, `app/mts/src/main/assets/geoip.dat`, Windows-сборка | <https://github.com/XTLS/Xray-rules-dat>, <https://github.com/Loyalsoldier/geoip> |
| AndroidX, Jetpack Compose, Kotlin, kotlinx.coroutines | Apache-2.0 | Google / JetBrains | Android-приложения (`app/mobile`, `app/mts`) | [`licenses/Apache-2.0.txt`](licenses/Apache-2.0.txt) |
| ZXing Core | Apache-2.0 | <https://github.com/zxing/zxing> | QR-коды в `app/mobile` | [`licenses/Apache-2.0.txt`](licenses/Apache-2.0.txt) |
| ML Kit Barcode Scanning | Условия Google APIs и ML Kit | Google | Сканер QR в `app/mobile` | <https://developers.google.com/ml-kit/terms> |
| Python 3.14, Tcl/Tk | PSF License, Tcl/Tk License | Python Software Foundation | Windows-сборка | <https://docs.python.org/3/license.html> |
| Paramiko | LGPL-2.1 | <https://github.com/paramiko/paramiko> | Мастер настройки VPS в Windows-версии | <https://github.com/paramiko/paramiko/blob/main/LICENSE> |
| cryptography | Apache-2.0 OR BSD-3-Clause | <https://github.com/pyca/cryptography> | Windows-сборка (SSH, TLS) | [`licenses/Apache-2.0.txt`](licenses/Apache-2.0.txt) |
| PyNaCl, bcrypt | Apache-2.0 | <https://github.com/pyca> | Windows-сборка | [`licenses/Apache-2.0.txt`](licenses/Apache-2.0.txt) |
| httpx, httpcore, h11, anyio, certifi, cffi, invoke, PyYAML | BSD-3-Clause / MIT / MPL-2.0 | соответствующие авторы | Windows-сборка | — |
| PyInstaller | GPL-2.0-or-later WITH Bootloader-exception | <https://pyinstaller.org/> | только инструмент сборки Windows-версии | — |

## Примечания

- **Xray-core** используется как неизменённый бинарник. Если исходники Xray-core
  изменяются, их изменённые файлы нужно опубликовать под MPL-2.0; на код
  приложения это не распространяется.
- **Wintun** в Windows-сборке — официальный подписанный `wintun.dll` без
  изменений. Его нельзя модифицировать, декомпилировать или убирать из него
  уведомления; распространять DLL можно только вместе с программой, которая
  использует его через публичный API `wintun.h`.
- **DrunkLeen IP Scanner**: список `assets/ipv4.txt` из репозитория под MIT
  перенесён без изменений. При распространении приложений сохраняйте файл
  [`licenses/MIT-drunkleen-ip-scanner.txt`](licenses/MIT-drunkleen-ip-scanner.txt).
- **GeoIP/GeoSite**: данные используются как готовые правила маршрутизации;
  при распространении сохраняйте указание источника и лицензий. Файлы
  распространяются по CC-BY-SA-4.0 и/или GPL-3.0 согласно их исходным
  репозиториям.
- **Пресеты обхода DPI** повторяют набор параметров из проекта zapret
  (<https://github.com/bol-van/zapret>). Явной лицензии в его репозитории нет;
  используются только числовые параметры (длины фрагментов и паузы).
- **PyInstaller** — инструмент сборки. Благодаря исключению Bootloader-exception
  собранный `Tunnel.exe` можно распространять под лицензией MIT; включать
  уведомление PyInstaller в приложение не требуется.
- **Paramiko** (LGPL-2.1) входит в Windows-сборку как обычная библиотека. Её
  исходный код доступен по ссылке выше; для соблюдения LGPL при распространении
  сохраняйте уведомление и не изменяйте библиотеку.

## Полные тексты лицензий

- [`licenses/Apache-2.0.txt`](licenses/Apache-2.0.txt)
- [`licenses/MPL-2.0.txt`](licenses/MPL-2.0.txt)
- [`licenses/Wintun-Prebuilt-Binaries-License.txt`](licenses/Wintun-Prebuilt-Binaries-License.txt)
- [`licenses/MIT-hev-socks5-tunnel.txt`](licenses/MIT-hev-socks5-tunnel.txt)
- [`licenses/MIT-drunkleen-ip-scanner.txt`](licenses/MIT-drunkleen-ip-scanner.txt)
