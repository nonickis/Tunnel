# GAS relay: персональные подписки

Скрипт `Code.gs` — самостоятельный релей. VPS `picker.example.com` больше не
используется: он недоступен с мобильных сетей, а подписка теперь живёт в самом
Apps Script.

## Как развернуть

1. Открыть проект Apps Script, который стоит за
   `https://script.google.com/macros/s/EXAMPLE_DEPLOYMENT_ID.../exec` (этот URL приложение уже
   использует).
2. Заменить содержимое `Code.gs` на файл из этого каталога.
3. «Развернуть» → «Управление развертываниями» → у текущего развертывания
   «Изменить» (карандаш) → «Новая версия» → «Развернуть». URL `/exec` при этом
   не меняется.
4. Доступ веб-приложения: «Все» (иначе устройство не сможет ни
   зарегистрироваться, ни забрать подписку). Запуск от имени владельца.

Если развернуть как новое развертывание, URL станет другим — тогда его нужно
заменить в `GasClient.BASE` (`app/mobile/.../data/Gas.kt`).

## Маршруты

| Запрос | Назначение |
| --- | --- |
| `GET ?route=ping` | `{"status":"ok","relay":"cf-picker","version":2}` |
| `POST ?route=register` `{device_id,label}` | ключ устройства + его адрес подписки; повтор с тем же `device_id` отдаёт те же ключи |
| `POST ?route=publish` `Authorization: Bearer <api_token>` `{links:[...]}` | заменить пул **этого** устройства (до 120 ссылок) |
| `GET ?route=sub&t=<subscription_token>` | base64-подписка этого устройства |
| `GET ?route=status&token=<api_token>` | сколько ссылок сохранено и когда обновлялось |

`device_id` — случайные 32 hex, которые приложение генерирует один раз и хранит
в Keystore. Это единственный секрет регистрации: по нему GAS возвращает те же
`api_token`/`subscription_token`, поэтому восстановление после переустановки
возможно только с тем же `device_id`.

## Проверка руками

```bash
BASE="https://script.google.com/macros/s/EXAMPLE_DEPLOYMENT_ID.../exec"

curl -sL "$BASE?route=ping"

curl -sL -X POST "$BASE?route=register" \
  -H 'Content-Type: application/json' \
  -d '{"device_id":"0123456789abcdef0123456789abcdef","label":"test"}'

curl -sL -X POST "$BASE?route=publish" \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer <api_token>' \
  -d '{"links":["vless://example@1.2.3.4:443?security=tls&type=xhttp#test"]}'

curl -sL "$BASE?route=sub&t=<subscription_token>" | base64 -d
```

## Лимиты

- ScriptProperties: 500 КБ на весь скрипт, 9 КБ на значение. Пул пишется
  кусками по 8 КБ, одно устройство — до 120 ссылок (~48 КБ).
- Время выполнения 6 минут на вызов; здесь всё укладывается в секунды.
- Квоты Apps Script общие на аккаунт: для десятков активных устройств лучше
  держать пул небольшим (10–30 адресов) или переезжать на собственный сервер,
  когда он станет доступен.
