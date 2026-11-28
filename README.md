# Cloudflare Auto-Picker

Поиск и проверка рабочих Cloudflare edge-IP для VLESS (XHTTP и WebSocket),
персональные подписки и мультитенантный сервер на FastAPI + SQLite.

Сканирование выполняется **на устройстве пользователя** и через его сеть.
VPS принимает только результаты, прошедшие реальную VLESS E2E-проверку.

## Состояние

| Компонент | Состояние | Проверка |
|---|---|---|
| Stage 1 (DrunkLeen) | готов | 3 узла из 46 проверенных за 24.5 с (реальная сеть) |
| Stage 1.5 (TCP/TLS) | готов | реальный handshake 443/2053, ALPN `h2` / `http/1.1`, валидный сертификат |
| Stage 2 (VLESS E2E) | готов код | требует локальный Xray и UUID; в этой среде не запускался |
| Stage 3 (upload) | готов | mock-тесты + идемпотентность |
| Сервер (мультитенантность) | готов | 61 автотест |
| Админ-панель | готов | серверный рендер + same-origin JSON API |
| Windows GUI | готов | импорт проверен; standalone-сборка не запускалась |
| Android | прототип | Kivy + buildozer.spec; SDK/NDK на машине нет |
| X-UI API | клиент готов | реальный read-only Discovery заблокирован `webBasePath` |
| Production deployment | **не выполнялся** | требует согласования владельца |

## Быстрый старт

```bash
python -m venv .venv
.venv/Scripts/python.exe -m pip install -e ".[dev]"    # Windows
.venv/bin/python -m pip install -e ".[dev]"           # Linux/macOS

.venv/Scripts/python.exe -m pytest                     # 61 тест
PYTHONPATH=engine .venv/Scripts/python.exe -m cfpicker.cli doctor
```

Сканирование (без загрузки на сервер):

```bash
PYTHONPATH=engine .venv/Scripts/python.exe -m cfpicker.cli scan \
    --stage all --out artifacts --no-upload
```

Windows-приложение из исходников:

```bash
.venv/Scripts/python.exe desktop/main.py
```

Standalone-сборка: `powershell -ExecutionPolicy Bypass -File desktop/build_windows.ps1`.

Сервер локально:

```bash
CFP_DB_PATH=runtime/picker.db \
CFP_ADMIN_TOKEN=dev-admin-token \
CFP_TOKEN_PEPPER=dev-pepper \
CFP_SESSION_SECRET=dev-session \
.venv/Scripts/python.exe -m uvicorn app.main:app --app-dir server --host 127.0.0.1 --port 8000
```

Панель: <http://127.0.0.1:8000/admin>.

## Структура

```
engine/cfpicker/     общий движок: stage1.py, tls.py, stage2.py, socks.py, runner.py, uploader.py
server/app/          FastAPI: api_public.py, subscription_routes.py, admin_api.py, xui.py, observer.py
desktop/             Tkinter GUI + PyInstaller spec + build_windows.ps1
android/             Kivy-прототип, buildozer.spec, план фонового режима
deploy/              systemd unit, env.example, install/backup/restore, ingress-пример
tests/               61 автотест (pytest)
tools/               snapshot, X-UI discovery, build_android
cf-auto-picker/      исходные Termux-скрипты и исторические результаты (reference)
```

Документация: [ARCHITECTURE.md](ARCHITECTURE.md), [SECURITY.md](SECURITY.md),
[TESTING.md](TESTING.md), [DEPLOYMENT.md](DEPLOYMENT.md), [MIGRATION.md](MIGRATION.md),
[XUI_API_DISCOVERY.md](XUI_API_DISCOVERY.md), [WORKLOG.md](WORKLOG.md),
[CHANGELOG.md](CHANGELOG.md).

## Что важно знать

- **Stage 1 исправлен:** исключение больше не считается успешной попыткой
  (в `scan_stage1_drunkleen.py` было `successes += 1` в `except`). Legacy-скоринг
  доступен только как `stage1.strict = false` для сравнения.
- **UUID и токены не печатаются** и не попадают в артефакты. Временные конфиги
  Xray создаются с правами `0600`, перезаписываются и удаляются.
- **Origin IP VPS** отсутствует в клиентском коде, подписках и документации;
  клиенты ходят только на `https://picker.example.com`.
- **Изоляция:** каждый запрос к данным фильтруется по `user_id`, который берётся
  только из проверенного Bearer-токена.
- **Ограничение IP (5 / 120 с) не включено.** Реализован только наблюдатель
  (`server/app/observer.py`), потому что Xray за Cloudflare видит edge-адреса,
  а не адреса пользователей.

## Лицензия и распространение

Внутренний проект владельца `example.com`. Публикация APK/EXE — отдельное
решение владельца.
