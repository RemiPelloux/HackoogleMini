# Speaker Panel

Local web UI + HTTP API for the Google Home Mini gen 1 that we have code execution on
(see `../notes/renderer-rce-cve-2022-1364.md` and `../notes/jse-via-dmr-mitm.md`).
Stdlib-only Python 3 (no pip packages), one HTML page, no build step.

![status](https://img.shields.io/badge/python-3.10%2B-blue) — нет зависимостей

## Что умеет

| Раздел | Что делает | Как реализовано |
| --- | --- | --- |
| Колонка | статус (имя, прошивка, IP, аптайм, текущее приложение, громкость), запуск/стоп Cast-приложений, громкость | Cast v2 (TLS :8009) + `eureka_info` (:8008) |
| Сказать вслух | TTS → воспроизведение на колонке | Google Translate TTS → mp3 на локальном `:8095/tts/` → Cast `LOAD` в Default Media Receiver (`CC1AD845`) |
| WiZ — свет | список ламп, вкл/выкл, яркость/температура | прямой WiZ-протокол по UDP :38899 (`getPilot` / `setPilot`), HA не нужен |
| Home Assistant | список `light`/`switch`/`scene` + toggle | REST API HA (`/api/states`, `/api/services/...`) с long-lived token |
| Ассистент | чат → LLM (OpenRouter) с function-calling: `set_light`, `say_on_speaker` | `POST /api/ask`, инструменты описаны в `server.py` (`TOOLS`) |
| Настройки | ключ OpenRouter, токен HA, модель, список WiZ IP | `config.json` (chmod 600), маскируется при чтении |

## Запуск

```bash
cp config.example.json config.json     # вписать свои значения
python3 server.py                       # http://<server>:8095
```

Или в docker:

```bash
docker run -d --name speaker-panel --network host -v $PWD:/app -w /app python:3.12-slim python3 server.py
```

`config.json`:

```json
{
  "device_host": "192.168.0.129",
  "public_base": "http://192.168.0.167:8095",
  "tts_lang": "ru",
  "wiz_ips": ["192.168.0.90", "192.168.0.189", "192.168.0.204"],
  "ha_url": "http://127.0.0.1:8123",
  "ha_token": "",
  "openrouter_key": "",
  "openrouter_model": "openai/gpt-4o-mini",
  "bind": "0.0.0.0:8095"
}
```

* `public_base` — адрес, по которому колонка может скачать mp3 (LAN-адрес сервера).
* `ha_token` — Home Assistant → профиль → Long-lived access tokens.
* `openrouter_key` — https://openrouter.ai/keys (можно вставить в UI, «Настройки»).

## API

```
GET  /api/status                 состояние колонки + приложения + громкость
POST /api/launch   {"app":"CC1AD845"}
POST /api/stop
POST /api/volume   {"level":0.4}          # 0..1
POST /api/say      {"text":"…","lang":"ru"}
GET  /api/wiz
POST /api/wiz      {"ip":"192.168.0.90","state":true,"dimming":80,"temp":4000}
GET  /api/ha/states
POST /api/ha/toggle {"entity_id":"light.kitchen"}
POST /api/ask      {"text":"включи свет"}
GET  /api/config   POST /api/config {…}
```

## Проверено на живом устройстве

* `GET /api/status` → `online:true`, fw `3.78.540761`, `apps:[]`, volume 0.71.
* `POST /api/wiz {"ip":"192.168.0.90","state":true}` → `success:true`, `getPilot` → `state:true`; выключение так же.
* `POST /api/say {"text":"Привет! …"}` → 38016 байт mp3, в логе сервера `GET /tts/<hash>.mp3 200` от колонки,
  `MEDIA_STATUS playerState=BUFFERING` → колонка реально проигрывает.
* `POST /api/ask` без ключа → `{"error":"no_key"}` (UI показывает подсказку).

## Ограничения

* Порт 8095 не имеет аутентификации — держите в LAN / за Tailscale, наружу не публикуйте.
* HA-часть заработает после создания токена (в этом HA пока 0 пользователей — онбординг не пройден).
* «Слушать» колонку (микрофон) панель не может: для этого нужен доступ к аудио-узлу устройства изнутри
  (вне текущих возможностей рендерера — см. `../notes/roadmap.md`).
