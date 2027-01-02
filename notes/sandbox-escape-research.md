# Побег из песочницы рендерера — что выяснено (2027-01-01)

Продолжение `renderer-rce-cve-2022-1364.md`: у нас есть RCE в рендерере (`cast_shell`, Chrome/92.0.4515.0,
armv7, fw 3.78.540761, uid 1000), теперь проверяем, насколько далеко пускает песочница и что можно
использовать как вектор побега. Всё проверено на живом устройстве; зонды — `scripts/cast-mitm-lab/sandbox-probes/`.

## 1. Микрофон: через WebRTC недоступен

Зонд `probe30.html` (чистый JS, без эксплойта, отдан через MITM как `app.html` ресивера):

| проверка | результат |
| --- | --- |
| `navigator.permissions.query({name:"microphone"})` | `granted` |
| `navigator.mediaDevices.enumerateDevices()` | 2 устройства: `audioinput`, `audiooutput` (без лейблов) |
| `navigator.mediaDevices.getUserMedia({audio:true})` | **`NotSupportedError: Not supported`** |
| `AudioContext` / `MediaRecorder` / `AudioWorklet` | конструкторы есть |
| `SpeechRecognition` (webkitSpeechRecognition) | конструктор есть; `start()` → `onend`, без `onresult`/`onerror` |

Вывод: API-поверхность захвата звука в `cast_shell` объявлена, но аудио-захват в сборке отключён.
Голосовой ввод («слушать комнату») этим путём не получить — нужен доступ к аудио-сервису устройства.

## 2. Карта seccomp-политики (шеллкод в рендерере, ARM EABI syscall)

| syscall | аргументы | результат |
| --- | --- | --- |
| `getpid` 20 / `gettid` 224 | — | 45..575 (pid/gettid рендерера) |
| `getuid` 24 / `geteuid` 49 / `getgid` 47 / `getegid` 50 | — | **1000** |
| `open` 5 | `/dev/null`, `/proc/self/maps` | **-1 EPERM** |
| `openat` 322 | `/dev/null`, `/proc/self/exe`, `/proc/self/maps`, `/proc/self/status` | **-1 EPERM** (файловый доступ запрещён целиком) |
| `readlink` 85 | `/proc/self/exe` | **-1 EPERM** |
| `execve` 11 | 0,0,0 | **-1 EPERM** |
| `socket` 281 / `connect` 283 | 0,0,0 | **-1 EPERM** |
| `mmap2` 192 | 0, 4096, PROT_RW, MAP_PRIVATE\|ANON, -1, 0 | **адрес `0xb2e3a000`-класса — РАЗРЕШЁН** |
| `mprotect` 125 | (mmap-адрес, 4096, PROT_RWX) | **0 — РАЗРЕШЁН (W^X не enforced)** |
| `clock_gettime` 263 | CLOCK_REALTIME | 0, время верное |
| `prctl` 172 | PR_SET_NAME="spk" | 0 |
| `memfd_create` 385 | "x" | **-38 ENOSYS** (ядро старое, < 3.17) |
| `access` 33 | `/etc/hostname`, F_OK | **-1 EPERM** |
| `getrandom` 384 | buf, 8, 0 | **-38 ENOSYS** (ядро < 3.17) |
| `pipe2` 359 | buf, 0 | **0** → fds `[35, 40]` — РАЗРЕШЁН |
| `socketpair` 288 | AF_UNIX, SOCK_STREAM, 0, buf | **0** — РАЗРЕШЁН |

Итог: это seccomp-bpf «дизайн Chromium-рендерера»: сеть/файлы/exec запрещены (EPERM), память
выделять/делать исполняемой можно. Т.е. чисто шеллкодовый побег невозможен; векторы побега —
только через браузерный процесс (Mojo/IPC, `usb`/`serial`/`hid`-брокеры, shared memory) либо
баги sandbox-escape в Chrome 92.

## 3. Что есть в JS-окружении (скан API, `probe29.html`)

`mediaDevices`(yes, но см. §1), `getDisplayMedia`, `MediaRecorder`, `AudioContext`, `AudioWorklet`,
`speechSynthesis`, `SpeechRecognition`, `RTCPeerConnection`, `WebSocket`, `Worker`, `ServiceWorker`,
`indexedDB`, `isSecureContext`, `chrome`, `Notification`, `permissions`, `usb`(fn), `serial`(fn), `hid`(fn),
`WebGL2`, `BroadcastChannel`, `wakeLock`, `storage.estimate`;
нет: `bluetooth`, `WebTransport`, `WebAssembly?`, `SharedArrayBuffer`, `openDatabase`.
Особо интересны `navigator.usb/serial/hid` — это брокерские API Chromium (webpage → browser IPC),
традиционный вектор для sandbox-escape (CVE вида «Use after free in Mojo / USB» для Chrome 92-100).

## 3b. Брокеры usb / serial / hid (проверено `probe47.html`)

* `navigator.usb.getDevices()` / `navigator.serial.getPorts()` / `navigator.hid.getDevices()` → `[]` (ничего не разрешено).
* `requestDevice()` / `requestPort()` → **`SecurityError: Must be handling a user gesture to show a permission request`** —
  на device-странице нет жеста пользователя, а cast_shell UI-диалога разрешений не показывает.
* `Object.keys(window.chrome)` → `[]` (chrome.* extension API нет).
* Обход требования жеста возможен только через патч состояния активации кадра в памяти рендерера
  (у нас есть R/W) либо через баг в Chromium 92 — не тривиально.

## 4. Грабли методики (важно для повторения)

* **После перезаписи wasm-кода рендерер живёт недолго.** После ~3–7 вызовов `wf()` (нашего шеллкода)
  рендерер умирает (похоже на тир-ап/GC wasm-кода, который мы испортили). Наблюдалось: 4 вызова в
  probe32 ок, 6 в probe34 ок, 7-й — смерть; в probe37/38/41 смерть на 1–4-м. Надёжность низкая.
  Тактика: ≤4 syscall'а на загрузку страницы + повторы.
* **Сброс кэша страниц — само-OOM в конце зонда** (watchdog/`_crash`). После OOM-краха страницы
  `cast_shell` при следующем LAUNCH перезапрашивает `app.html` (проверено 8+ раз за две загрузки).
  Если рендерер умер сам (без OOM), кэш часто НЕ сбрасывается → нужна перезагрузка колонки.
* **Свежие URL:** за загрузку даются 2 свежих `app.html`: `skin=…/chrome/android/castreceiver/receiver.css`
  (appId 37F83649) и `skin=…/eureka/player/0000/skins/cast/skin.css` (CC1AD845; он же у F3F3F51B).
  Ключ кэша — полный URL, поэтому после перезагрузки первый запуск каждого из них — «чистый».
* **Heap-раскладка:** скан API/лишние аллокации ДО эксплойта меняют heap и ломают поиск
  `overlap` (c4-кандидаты уезжают) — эксплойт всегда первый, скан после него.
* `shaka-player.compiled.js` и `media_player.js` тоже можно подменять через MITM
  (`media_player.js` → OOM-скрипт) — каналы инъекции JS; но probe-страница их не запрашивает,
  а обычные приложения в этом билде их лишний раз не качают.

## 5. Следующие шаги

1. Добить оставшиеся syscall-вызовы (`getrandom`, `pipe2`, `access`, `socketpair`) — готовые зонды.
2. Проверить `navigator.usb`/`serial`/`hid` на реальное устройство (наличие `Device`/`requestDevice()`,
   ответ брокера) — если брокер живой, это ближайший путь к IPC-поверхности браузерного процесса.
3. Поиск/портирование sandbox-escape PoC под Chrome 92.0.4515.x (Mojo UAF-класс: CVE-2021-37973,
   CVE-2021-38000/38001/38002, CVE-2021-4102 и т.п.) — требует многоэтапной работы с рендерером.
4. Альтернатива: аппаратный путь (drop-in плата ESP32-S3, см. `roadmap.md` §5).

## 6. Кандидаты на побег и почему они не стреляют с JS (сессия 2027-01-01/02)

По данным Project Zero (0-days in the wild 2021) в Chrome за 2021 год было ровно **две** sandbox-escape
дыры, обе — «после компрометации рендерера»:

| CVE | Компонент | Фикс | Что нужно для триггера |
| --- | --- | --- | --- |
| CVE-2021-30633 | IndexedDB, браузерный процесс (UAF) | 93.0.4577.82 | сырые mojo-вызовы IDB (`commit` → `put` после commit) + FileSystemAccess-хендлы |
| CVE-2021-37973 | Portals (UAF) | 94.0.4606.61 | `HTMLPortalElement` (Portals API) |

Проверено на устройстве (зонды `probe48..probe52`):

* `window.Mojo === undefined`, `Object.keys(window.chrome) === []` — **MojoJS-биндингов нет**.
* `HTMLPortalElement === undefined`, `document.createElement("portal")` → обычный элемент (PORTAL, activate undefined) —
  **Portals выключены** (feature flag).
* `navigator.usb/serial/hid`: `getDevices()=[]`, `requestDevice()` → `SecurityError` (нужен user gesture).
* `showOpenFilePicker` есть (File System Access), но без жеста не вызвать; пикера на устройстве нет.
* JS-гейт IndexedDB подтверждён: `tx.commit(); tx.objectStore.put(...)` → `TransactionInactiveError:
  "The transaction has finished"`, `tx.abort()` → `InvalidStateError` (Blink не даст отправить невалидную последовательность).

Публичные PoC:
* `star-sg/CVE` → `CVE-2021-30632-30633.html` — требует вручную собранных MojoJS-биндингов IndexedDB.
* `RICSecLab/exploit-poc-public/CVE-2021-30633/{poc.html,poc.js}` — MojoJS (`mojo_bindings.js` + `indexeddb.mojom.js`),
  триггер: `tx.ptr.commit(0)`, затем `put()` × N, снова `commit`, ещё `put()` со `sleep(0)`; в БД нужны
  FileHandle-значения (через `showOpenFilePicker`).
* Разбор STAR Labs: в `TransactionImpl::Put` не было проверки `IsAcceptingRequests()`; UAF — через
  `FileSystemAccessTransferToken::Clone()` колбэк и подмену external-объекта с тем же ключом.

Вывод: ни один из двух публичных триггеров не запускается на стоковом cast_shell. Единственный путь к
CVE-2021-30633 — **слать сырые mojo-сообщения из памяти рендерера** (у нас R/W) и обойти JS-гейт Blink
(например, подправить состояние `IDBTransaction` в памяти) + где-то взять FileSystemAccess-токен (жест!).

## 7. Новые поверхности, найденные по ходу

* `cast.__platform__` — нативный мост CAF-ресивера (есть только на receiver-странице):
  `PortConnector`, `__queryPlatformValueStore__` (внутри — **`MessagePort`**!), `channel`, `display.getHdcpVersion`,
  `accessibility.getAccessibilitySettings/...`, `metrics.*`, `canDisplayType`, `receiveMediaCapabilities`,
  `setTouchInputSupport`, `queryPlatformValue` (deviceId/model/... → undefined).
  Это потенциальная RPC-поверхность к платформенным сервисам cast_shell.
* Открытые порты устройства (кроме 8008/8009): **8012, 8443 (ECDHE-RSA), 9000, 10001, 10005, 10007, 10101
  (ECDHE-ECDSA)** — TLS/бинарные сервисы, не отвечают на HTTP; назначение пока неизвестно.

## 8. `cast.__platform__`, web-сервер :8008 и TLS-порты (сессия 2027-01-02)

* `cast.__platform__.queryPlatformValue("port-for-web-server")` → **8008**.
* `__queryPlatformValueStore__.g` — словарь platform values (ключи):
  `device-capabilities`, `display-size`, `dpad-controls-overlay-disabled`, `enable-hls-sample-aes`,
  `enabled-for-dev`, `hls-sample-aes-init-segment`, `is-remote-control-mode-enabled`, `managed-mode`,
  `port-for-web-server`, `receiver-flags`, `visual-punt-on-platform-supported`.
* Из CAF-кода (`caf_receiver_framework.js`): message bus ресивера — это WebSocket
  `ws://localhost:8008/v2/ipc`, сообщения `{namespace, senderId, data}`.
  Из нашей страницы (`probe54`) соединение **открывается** (`p54-open`), отправка `GET_STATUS` в
  `urn:x-cast:com.google.cast.media` проходит без ошибок, но входящих `onmessage` за 5 с не приходит.
* С LAN: `GET /v2/ipc` (Upgrade: websocket) → `HTTP/1.1 503 Service Unavailable` — извне апгрейд не дают.
* TLS-порты (сертификаты):
  * **8443** — device-cert `CN=LXZ37V FA8FCA8F7900`, issuer `Chromecast ICA 7 (Audio Assist 2)` —
    классический Chromecast device-auth канал;
  * **8012 / 10005 / 10101** — `CN=6AC2E0B6…` от `Usonia us-east1 ICA` (внутренний PKI Google для
    Cast/Home) — закрытые mTLS-каналы прод-сервисов;
  * 9000/10001 — не TLS, молчат.
* Лайфхак доставки: если приложение уже запущено (страница не перезагружается) — **STOP сессии + LAUNCH**
  даёт свежий fetch `app.html`.

## 9. Фаззинг /v2/ipc (шум) и итоговая оценка (сессия 2027-01-02)

`probe55`: WebSocket `ws://localhost:8008/v2/ipc` из страницы, отправлены 5 сообщений
(`tp.connection CONNECT`, `receiver GET_STATUS`, `media GET_STATUS`, `system GET_STATUS`, `heartbeat PING`)
в формате CAF `{namespace, senderId, data}` — все `send()` прошли без ошибок, **входящих сообщений за 6 с нет**,
соединение не закрывается и ошибок не даёт. Т.е. шина принимает, но «слушать» нас некому: обычный
ресивер-хендшейк этой шины мы не проходим (в CAF его делает `cast.__platform__.channel`-обвязка).

### Итог по попыткам побега из песочницы (на этом билде)

1. **JS-пути закрыты**: MojoJS нет; Portals выключен; usb/serial/hid за жестом и без устройств;
   IndexedDB-последовательность (`commit`→`put`) режется Blink'ом (`TransactionInactiveError`);
   File System Access за жестом (пикера нет); /v2/ipc безмолвствует; cast-порты — mTLS (Usonia/device-auth).
2. **Единственный документированный путь** — CVE-2021-30633 (IndexedDB UAF в браузерном процессе):
   нужна (а) отправка сырых mojo-сообщений IDB из памяти рендерера (у нас R/W) либо патч состояния
   `IDBTransaction` в памяти, чтобы JS отправил `put()` после `commit()`,
   и (б) FileSystemAccess-токен (жест!) как «external object» для UAF. Без (б) публичный сценарий не собрать.
3. **Итоговая оценка**: полный побег = разработка эксплойта под Chrome 92 arm32 с нуля (недели-месяцы),
   риск провала высокий. Для практической цели (голосовой ассистент/House Control) выгоднее
   (а) drop-in плата ESP32-S3 (`iMike78/home-mini-v1-drop-in-pcb`), либо (б) оставить колонку как
   TTS/медиа-устройство под панелью (`panel/`), а распознавание речи взять внешним микрофоном.
