# Windows 11 QEMU VPN Integration Lab

Лаборатория для испытаний Windows-датаплана VPN Engine вне основной машины:
отдельная гостевая Windows 11 x64 в QEMU, собственный виртуальный TPM-независимый
UEFI-загрузчик, собственная user-mode (slirp) сеть и единственный проброшенный
порт для управления. Хост, его маршруты, DNS, firewall и работающий клиент
`v2RayTun` не изменяются.

## Зачем

Предыдущий этап (`#21.12.13`, см. `docs/VPN_ENGINE.md` §11.5) доказал путь
`TUN -> hev-socks5-tunnel -> SOCKS5` на основной машине, но не смог доказать
сквозной payload: локальная цель обходит TUN, а удалённая цель попадает в
собственный `freedom` outbound, потому что на хосте активен другой VPN-клиент,
владеющий `172.16.0.0/12` и default route. Лаборатория решает это изоляцией:
цель — настоящий удалённый VPS, а сам гость не имеет посторонних туннелей.

## Что запускается

| Компонент | Значение |
| --- | --- |
| Гипервизор | `qemu-system-x86_64` 9.2.0, `-accel tcg` |
| Машина | `q35`, UEFI (OVMF `edk2-x86_64-code.fd`), записываемый `edk2-i386-vars.fd` |
| CPU-модель | `max` (см. «Особенности прошивки», п. 5) |
| Память / CPU | 6144 MB, 4 vCPU |
| Диск | `D:/vpn-qemu-lab/vm/win11-cfpicker.qcow2`, 80 GiB, QCOW2 |
| Установочный образ | официальный Microsoft Evaluation Center ISO, Windows 11 Enterprise 24H2 (26100.1742) en-us |
| Сеть | QEMU user-mode (slirp) NAT + `hostfwd tcp:127.0.0.1:2222 -> :22` |
| Управление | SSH (OpenSSH Server, ставится из seed-образа), QEMU monitor на `127.0.0.1:4555` |

Каталог лаборатории — `D:/vpn-qemu-lab` (вне рабочего дерева исходников):

```
D:/vpn-qemu-lab/
  iso/      официальный установочный ISO
  assets/   python-3.13.7-amd64.exe, OpenSSH-Win64.zip (офлайн-провижининг)
  vm/       win11-cfpicker.qcow2, OVMF_VARS.fd, seed.iso
  secret/   profile.uri — share-URI удалённого VPS (не в git, ACL только Administrators)
  seed-staging/  содержимое seed-образа (autounattend.xml, guest/)
```

## Изоляция и границы

* нет бриджа и tap-устройств; физические интерфейсы хоста не подключены к VM;
* на хосте не создаются маршруты, не меняются DNS и firewall;
* общие папки с секретами не монтируются; в гостя попадает только `profile.uri`
  (одна share-URI собственного VPS пользователя) и бинарники движка;
* гостевая Windows получает интернет только через slirp NAT;
* административные действия с VPN-интерфейсом выполняются внутри гостя.

## Как запустить

```bash
# 1. обследование среды -> artifacts/windows-vpn-lab/environment.json
python tools/vpn_qemu_lab.py survey

# 2. снимок сети хоста до/после (доказательство, что лаборатория ничего не меняла)
python tools/vpn_qemu_lab.py snapshot-network            # -> network_before.json
python tools/vpn_qemu_lab.py snapshot-network --out artifacts/windows-vpn-lab/network_after.json

# 3. выбрать реальный удалённый профиль (host-side preflight, без TUN и без маршрутов)
python tools/vpn_qemu_lab.py select-profile --from-client

# 4. собрать seed-образ (autounattend.xml + payload + SHA256 манифест)
python tools/vpn_qemu_lab.py build-seed

# 5. создать диск и хранилище UEFI-переменных
python tools/vpn_qemu_lab.py create

# 6. установка: загрузка с образа и прогон answer-файла
python tools/vpn_qemu_lab.py start --boot d            # по умолчанию -cpu max, перезагрузки разрешены
python tools/vpn_qemu_lab.py shell-boot --settle 240     # см. «Особенности прошивки»

# 7. дождаться окончания провижининга гостя
python tools/vpn_qemu_lab.py wait --timeout 10800

# 8. испытания внутри гостя
python tools/vpn_qemu_lab.py run --cycles 10

# 9. корректное выключение
python tools/vpn_qemu_lab.py stop
```

`status`, `screenshot` и `stop --force` — вспомогательные.

### Особенности прошивки (локализованный блокер)

1. **UEFI не запускает установочный носитель сам.** OVMF в этой сборке
   перечисляет ATAPI CD-ROM (`Boot0001`), сообщает
   `failed to start ... Time out` и уходит в UEFI Shell. Поэтому загрузчик
   запускается из шелла явной командой `fs0:\efi\boot\bootx64.efi`
   (подкоманда `shell-boot`). Это одноразовое действие: после установки Windows
   Setup сам пишет NVRAM-запись, и дальше VM грузится с диска.
2. **Windows bootmgr просит «Press any key to boot from CD or DVD…»** даже в
   UEFI-режиме. Клавиша должна прийти внутрь окна ожидания, поэтому
   `shell-boot` повторяет нажатие 40 раз.
3. **CD-ROM должен быть AHCI/ATAPI, а не virtio-scsi.** При загрузке с
   virtio-scsi Setup стартует, но теряет установочный носитель, как только
   подгружает собственные драйверы: `A media driver your computer needs is
   missing`. Windows не содержит inbox-драйвера vioscsi.
4. **Виртуальный TPM 2.0 недоступен.** `swtpm` не имеет Windows-сборки
   (upstream публикует только исходники), а встроенного эмулятора TPM в QEMU
   нет. Установка идёт с задокументированным пропуском проверок требований
   (`HKLM\SYSTEM\Setup\LabConfig`: `BypassTPMCheck`, `BypassSecureBootCheck`,
   `BypassCPUCheck`, `BypassRAMCheck`). Это пропуск **аппаратных** проверок,
   а не лицензирования:    используется официальный evaluation-образ Microsoft,
   он остаётся неактивированным.
5. **Модель CPU должна быть `max`, а не именованной.** С `-cpu Skylake-Client`
   TCG маскирует часть заявленных моделью фич (в логе QEMU:
   `CPUID.0DH:EAX.xsavec`, `CPUID.01H:ECX.pcid/tsc-deadline`,
   `CPUID.07H:EBX.rtm/invpcid/hle`) и уведомляет гостя об их отсутствии.
   Windows 11 24H2 Setup на такой машине проходит `Setup is starting`, а затем
   зависает на спиннере: по `info blockstats` установочный ISO не читается
   десятки минут, диск не пишется, одно ядро крутится в цикле. С `-cpu max`
   QEMU отдаёт ровно то, что сам эмулирует, и установка идёт дальше. Поэтому
   `start` по умолчанию использует `-cpu max`; переопределение —
   `--cpu`/`CFP_QEMU_CPU`.
6. **Установка обязана перезагружаться самой.** `-no-reboot` превращает
   каждый reset гостя в жёсткое отключение питания, и после этапа specialize
   Setup показывает «The computer restarted unexpectedly or encountered an
   unexpected error. Windows installation cannot proceed». Классическая петля:
   нажатие OK перезагружает машину и приводит к тому же окну.
   Поэтому `start` **не** передаёт `-no-reboot`; выход QEMU на reset включается
   только явным `--no-reboot`.
7. **Восстановление после «restarted unexpectedly» без переустановки.**
   Ошибка означает, что шаг `setup.exe` не получил статус завершения. Лечится
   правкой офлайн-куста: загрузиться с установочного носителя (Boot Manager →
   `UEFI QEMU DVD-ROM`, затем Shift+F10 → `cmd`) и выполнить
   `reg load HKLM\OFF C:\Windows\System32\config\SYSTEM`,
   `reg add HKLM\OFF\Setup\Status\ChildCompletion /v setup.exe /t REG_DWORD /d 3 /f`,
   `reg unload HKLM\OFF`. После перезапуска с диска Setup продолжает specialize
   с того же процента, не начиная установку заново.

## Провижининг гостя

`autounattend.xml` (генерируется `build-seed`) делает разметку диска
(ESP 300 MB + MSR + NTFS), выбор редакции `Windows 11 Enterprise Evaluation`,
пропуск OOBE, включение встроенного `Administrator` с автологоном и запуск
`guest\setup.ps1` из seed-образа (`CFPSEED`).

`guest\setup.ps1` внутри гостя:

1. фиксирует версию ОС, CPU, RAM, состояние виртуальных адаптеров;
2. проверяет интернет (`http://cp.cloudflare.com/generate_204`) и DNS;
3. ставит Python 3.13.7 (офлайн-инсталлятор из seed);
4. разворачивает OpenSSH Server из офлайн-архива, включает `sshd`,
   правило firewall на порт 22 и `DefaultShell = powershell.exe`;
5. распаковывает актуальное дерево репозитория (`project.zip` — рабочее
   состояние, включая незакоммиченные изменения) в `C:\vpnlab\project`;
6. копирует бинарники движка в `C:\vpnlab\bin` и считает их SHA256;
7. копирует `profile.uri` в `C:\vpnlab\profile.uri` с ACL только для
   Administrators/SYSTEM;
8. проверяет импорт `cfpicker.vpn.engine` и пишет `C:\vpnlab\READY.txt`.

Все шаги пишутся в `C:\vpnlab\setup.log`; отчёт по каждому шагу попадает в
`READY.txt`. Хост не считает провижининг успешным по факту запуска QEMU — он
ждёт `READY.txt` по SSH (`wait`).

## Что именно проверяется

Сценарий `tools/qemu_lab_guest/vpn_qemu_scenario.py` запускается **внутри**
гостя с правами администратора и использует настоящий движок
(`cfpicker.clients` + `cfpicker.vpn.engine` + `cfpicker.vpn.forwarder` +
`cfpicker.vpn.netif`). Никакой упрощённой реализации для теста нет.

| Группа | Проверки |
| --- | --- |
| Идентичность среды | версия Windows/сборка, CPU, RAM, UEFI, SHA256 `xray.exe`/`hev-socks5-tunnel.exe`/`wintun.dll`, права администратора |
| Жизненный цикл (A) | `engine.initialize()`, `engine.connect()` -> адаптер, адрес, маршруты, `/32` bypass до VPS, счётчики ядра, `disconnect()` |
| Сквозной TCP (B) | GET `example.com` источником с TUN-адреса; PASS только при полученном payload (`Example Domain`) |
| UDP (C) | DNS-дейтаграмма `1.1.1.1:53` через TUN -> hev SOCKS5 UDP -> Xray -> VPS, разбор A-записи |
| DNS (D) | тот же ответ плюс системный `nslookup` через туннель |
| Внешний IP (E) | exit-адрес через туннель сравнивается с прямым exit-адресом VM |
| Fail-closed (F) | убить Xray -> payload не проходит; убить hev -> payload не проходит; заблокировать firewall-правилом адрес VPS -> payload не проходит; затем reconnect |
| Циклы (G) | 10 циклов connect/disconnect с проверкой отсутствия остатков (адаптеры, процессы, temp-каталоги, маршруты) |
| Coexistence | после остановки движка прямой интернет VM восстанавливается |

Уровни доказательности фиксируются в каждом чеке (`level`):
`real-vm`, `real-wintun`, `real-xray`, `real-vps`, `mock`.

## Отчёты

| Файл | Содержимое |
| --- | --- |
| `artifacts/windows-vpn-lab/environment.json` | обследование среды, ресурсы, ISO + SHA256, блокеры |
| `artifacts/windows-vpn-lab/selected_profile.json` | выбранный удалённый профиль (без секрета) и результат preflight |
| `artifacts/windows-vpn-lab/seed_manifest.json` | SHA256 answer-файла, seed-образа, payload и бинарников |
| `artifacts/windows-vpn-lab/tun_datapath_report.json` | результат сценария внутри гостя |
| `artifacts/windows-vpn-lab/network_before.json` / `network_after.json` | состояние сети хоста до и после |
| `artifacts/windows-vpn-lab/logs/` | `qemu.log`, `qemu-stdout.log`, `guest-setup.log`, `scenario.out`, скриншоты |

## Ограничения

* лаборатория автоматизирует установку через `autounattend.xml`, но **не**
  автоматизирует ручную часть прошивки: первый запуск установщика требует
  `shell-boot` (см. п. 1 выше);
* эмуляция TCG без аппаратного ускорения: гость работает медленно, установка и
  прогон занимают часы, а не минуты;
* виртуального TPM 2.0 нет (см. п. 4);
* точка выхода — собственный удалённый VPS пользователя; лаборатория не
  создаёт, не меняет и не переконфигурирует его;
* без файла `secret/profile.uri` все проверки, зависящие от VPS, докладываются
  как `SKIPPED` с причиной, а не как успех.
