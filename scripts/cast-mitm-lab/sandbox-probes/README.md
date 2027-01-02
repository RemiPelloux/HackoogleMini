# Sandbox probes — index

Зонды, которыми исследована песочница рендерера (см. `notes/sandbox-escape-research.md`).
Доставка: MITM-подмена `app.html` ресивера (`../../cast-mitm-lab/`), запуск через LAUNCH appId `CC1AD845`
(или `37F83649`); если приложение уже запущено — STOP сессии + LAUNCH. После эксплойта рендерер живёт
~3–7 вызовов шеллкода, поэтому в каждом зонде ≤4 syscall-теста, в конце — само-OOM (сброс кэша страницы).

| probe | что делает | результат |
| --- | --- | --- |
| [probe30.html](probe30.html) | чистый JS: permissions.query(microphone)=granted, enumerateDevices (audioinput/audiooutput), getUserMedia → NotSupportedError, MediaRecorder/AudioContext есть, SpeechRecognition start→end без результата | mic недоступен |
| [probe32.html](probe32.html) | эксплойт + 4 syscall (getpid/getuid/gettid) + caps-скан + media → проверка, что ≥4 вызова шеллкода живы | uid=1000, getpid/gettid ok, gum NotSupported, self-OOM ok |
| [probe37.html](probe37.html) | mmap2(0,4096,RW,PRIVATE|ANON,-1,0), mprotect(RWX) — знаковое сравнение mm>0 пропустило mprotect, потом openat /dev/null, /proc/self/exe | mmap2 → 0xb2e3a000; openat → EPERM |
| [probe38.html](probe38.html) | readlink /proc/self/exe, access /etc/hostname, getrandom, pipe2 | readlink EPERM; died before rest (retry: access/getrandom ok) |
| [probe39.html](probe39.html) | memfd_create, clock_gettime, prctl(PR_SET_NAME), socketpair | memfd → ENOSYS, clock ok, prctl ok, died at socketpair |
| [probe41.html](probe41.html) | lean: mmap2 + mprotect(RWX) + readlink | mmap ok; mprotect RWX → 0; died before readlink |
| [probe42.html](probe42.html) | lean: readlink /proc/self/exe | -1 EPERM (clean finish + self-OOM) |
| [probe43.html](probe43.html) | access, getrandom, pipe2, socketpair | access -1 EPERM; getrandom -38 ENOSYS; died before pipe2 |
| [probe45.html](probe45.html) | pipe2 only | pipe2 → 0, fds [35, 40] |
| [probe46.html](probe46.html) | socketpair(AF_UNIX, SOCK_STREAM) only | socketpair → 0 (allowed) |
| [probe47.html](probe47.html) | чистый JS: navigator.usb/serial/hid getDevices()/requestDevice, Object.keys(chrome) | [] ; requestDevice → SecurityError (user gesture); chrome keys [] |
| [probe48.html](probe48.html) | чистый JS: typeof Mojo, blink, idb, ua | window.Mojo undefined; no blink; secure ctx |
| [probe49.html](probe49.html) | чистый JS: HTMLPortalElement, portal element, PresentationRequest, showOpenFilePicker, PaymentRequest, credentials, … | Portals off (HTMLPortalElement undefined, portal tag generic); presentation fn; showOpenFilePicker fn; Payment fn |
| [probe50.html](probe50.html) | чистый JS: IDB tx.commit() тогда tx.objectStore.put() и tx.abort() | put → TransactionInactiveError «The transaction has finished»; abort → InvalidStateError |
| [probe51.html](probe51.html) | чистый JS: cast.__platform__ keys, queryPlatformValue(deviceId, model, …) | __platform__: PortConnector, __queryPlatformValueStore__, queryPlatformValue, channel, display, accessibility, metrics, canDisplayType, receiveMediaCapabilities; все пробы → undefined |
| [probe52.html](probe52.html) | чистый JS: __queryPlatformValueStore__ (g/h/i MessagePort), channel.g, display, accessibility, PortConnector | store: g,h,i[MessagePort],enableAcksForTest,updateValue; display.getHdcpVersion; accessibility.get*; порт в store.i |
| [probe53.html](probe53.html) | чистый JS: queryPlatformValue('port-for-web-server' и др.), store.g keys | port-for-web-server = 8008; platform values: device-capabilities, display-size, dpad-controls-overlay-disabled, enable-hls-sample-aes, enabled-for-dev, hls-sample-aes-init-segment, is-remote-control-mode-enabled, managed-mode, port-for-web-server, receiver-flags, visual-punt-on-platform-supported |
| [probe54.html](probe54.html) | JS: WebSocket ws://localhost:8008/v2/ipc → send GET_STATUS media | open/send ok, ответов нет |
| [probe55.html](probe55.html) | JS: /v2/ipc 5 namespaces (tp.connection, receiver, media, system, heartbeat) | send ok, ответов нет (шина без хендшейка молчит) |
