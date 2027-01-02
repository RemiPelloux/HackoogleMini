# Что можно делать с колонкой сейчас (roadmap)

Статус на 2026-12-31. Всё описанное в разделах 1–2 проверено на живом Google Home Mini gen 1
(`p=mushroom`, fw `3.78.540761`, Chrome/92.0.4515.0 armv7).

## 1. Уже сделано (апгрейд-лог)

| Что | Как |
| --- | --- |
| JS-выполнение в `cast_shell` | спуфнутый DNS + ARP-MITM + leaf-сертификат на базе промежуточного CA eMudhra → `app.html` ресивера отдаётся наш код (`notes/jse-via-dmr-mitm.md`) |
| RCE в рендерере | CVE-2022-1364 (не бэкпорчен в Chrome 92): TheHole leak → OOB-массив → addrof → произвольное чтение/запись → `WasmInstanceObject.jump_table_start` → страница кода wasm (RW) → ARM32 шеллкод (`notes/renderer-rce-cve-2022-1364.md`) |
| Паспорт песочницы | seccomp-bpf: `open/openat/execve/socket/connect` → EPERM; `uid=1000`; `mprotect` разрешён (`notes/renderer-rce-cve-2022-1364.md`, §6) |
| Кастомный код в любом уголке ресивера | канал `shaka-player.compiled.js` (отдаём свой JS вместо библиотеки) + разные `skin=` → разные URL `app.html` (обход кеша страниц) |
| Веб-панель | `panel/` — локальный UI + HTTP API: статус, запуск приложений, громкость, TTS на колонку, WiZ-лампы, Home Assistant, LLM-ассистент (OpenRouter + tools) |

## 2. Что можно делать прямо сейчас, без root на устройстве

* **Озвучка чего угодно (TTS)** — `POST /api/say` → mp3 на сервере → Cast `LOAD` в Default Media Receiver.
  Из HA: `rest_command` → `POST http://<server>:8095/api/say` → любая автоматизация может говорить
  голосом колонки («Кто-то открыл дверь», «Будильник»).
* **Своя музыка/стримы/радио** — тот же медиа-канал (`contentId` = любой URL/mp3/стрим).
* **Управление** — громкость, запуск/остановка приложений (DMR, Music, Backdrop), будить от сна.
* **Свой UI на колонке** — страница ресивера отдаётся нашим MITM-сервером: можно рисовать свои
  состояния/анимации (у Mini только 4 LED-точки и звук, экрана нет), играть звуки на события,
  периодически сбрасывать статус в свою панель (XHR из JS работает — сеть из рендерера есть).
* **Связка с Home Assistant** — панель уже ходит в HA REST (`/api/states`, `/api/services/*`) и
  напрямую управляет WiZ-лампами (UDP :38899) даже без HA.
* **Локальный «мозг»** — любой LLM через OpenRouter (или свой ключ OpenAI/Anthropic) с function-calling:
  `set_light`, `say_on_speaker` → «включи свет» / «скажи …» из чата панели.
* **Реверс и данные** — сбор версий прошивки/карты софта, эксперименты с новыми V8-медиа CVE и пр.

## 3. Что пока нельзя (и почему)

* **Слушать комнату / микрофон, отправлять звук в распознавание речи** — аудио-узел устройства
  живёт вне рендерера (`cast_shell`), а из рендерера сеть/файлы закрыты seccomp-политикой.
  Для «говори, ассистент услышал» нужен побег из песочницы (см. §4) или прошивка (см. §5).
* **Свои демоны/сервисы/прошивка, правка системных файлов, LED (sysfs)** — то же: нужен root/shell.
* **Полная замена Google Assistant** (свой wake-word, STT, HA-интент) — требует доступа к аудио-пайплайну.

### Побег из песочницы — что выяснено (2027-01-01/02)

Рендерер сидит под seccomp-bpf (uid 1000, файлы/сеть/exec → EPERM, `mmap2`/`mprotect(RWX)`/`pipe2`/`socketpair`
разрешены) — простой шеллкод бессилен. Пройдены все публичные пути:

* микрофон через WebRTC — `getUserMedia` → `NotSupportedError` (`notes/sandbox-escape-research.md` §1);
* CVE-2021-30633 (IndexedDB UAF, браузерный процесс) — нужен сырой mojo (`commit`→`put`) и FileSystemAccess-токен;
  `window.Mojo` undefined, JS-гейт IDB режет `put()` после `commit()`;
* CVE-2021-37973 (Portals UAF) — `HTMLPortalElement` выключен;
* usb/serial/hid и File System Access — за user gesture (и устройств/пикера нет);
* `cast.__platform__` / `:8008 /v2/ipc` / TLS-порты (8443 device-auth, 8012/10005/10101 Usonia mTLS) —
  разведаны, привилегированных операций без ключей не дают.

Полный побег = разработка эксплойта под Chrome 92 / arm32 с нуля (недели–месяцы, риск высокий).
Практические варианты — drop-in плата (§5) либо колонка как TTS/медиа под `panel/` + внешний микрофон.
Все детали: `notes/sandbox-escape-research.md`, зонды в `scripts/cast-mitm-lab/sandbox-probes/`.

## 4. Как это встраивается в Home Assistant

```yaml
# configuration.yaml — озвучка событий на колонке
rest_command:
  speaker_say:
    url: http://192.168.0.167:8095/api/say
    method: POST
    content_type: "application/json"
    payload: '{"text": "{{ message }}", "lang": "ru"}'

automation:
  - alias: "Говорить при срабатывании датчика"
    trigger: { platform: state, entity_id: binary_sensor.front_door, to: "on" }
    action:
      - service: rest_command.speaker_say
        data: { message: "Открылась входная дверь" }
```

Лампы: панель умеет WiZ напрямую (UDP 38899 — `getPilot`/`setPilot`), а через HA REST — любые
сущности `light`/`switch`/`scene`. Токен HA: профиль → Long-lived access tokens → поле в
«Настройки» панели.

## 5. План «Б» — своё железо вместо прошивки

Если цель — полностью свой голосовой ассистент (ESPHome/HA voice), есть готовый drop-in проект:
`iMike78/home-mini-v1-drop-in-pcb` — плата ESP32-S3 + XMOS с тем же форм-фактором для Home Mini
gen 1. Тогда микрофон, STT (whisper), wake-word и TTS — всё локальное, а текущая колонка
остаётся для экспериментов через эту панель.
