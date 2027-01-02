# Ночное задание агенту: побег из песочницы рендерера Google Home Mini gen 1

Дата подготовки: 2027-01-02 (UTC-8). Автор: предыдущая сессия (Hermes).
Всё, что ниже — проверено на живом устройстве. Ты — автономный агент, работаешь всю ночь.
Твоя задача — **попытаться пробить seccomp-песочницу рендерера cast_shell** (получить исполнение
в браузерном процессе либо расширить права рендерера) и **задокументировать все попытки**.

---

## ★ ЧИТАЙ ПЕРВЫМ: как работать этой ночью (модель попроще — делай буквально)

1. **Ты работаешь автономно всю ночь.** НЕ задавай вопросов, НЕ спрашивай подтверждений, НЕ останавливайся
   «подождать пользователя». Если застрял на шаге — переходи к следующему пункту списка и возвращайся позже.
   Если всё сломалось — запиши это в `~/hackoogle-mini-lab/NIGHT-LOG.md` и продолжай готовить пробы/читать код.
2. **Главный цикл (повторяй):** (а) прогнать готовую пробу → (б) прочитать результат → (в) записать в NIGHT-LOG
   → (г) перейти к следующей пробе. Ниже есть готовые пробы и что делать с результатами.
3. **Все команды — с локальной машины (ssh к серверу):**
   ```bash
   ssh ilya@192.168.0.167 'python3 ~/hackoogle-mini-lab/night/deliver.py checkup'
   ssh ilya@192.168.0.167 'python3 ~/hackoogle-mini-lab/night/deliver.py ~/hackoogle-mini-lab/night/probe56.html CC1AD845 12 4'
   ```
   `deliver.py` САМ: поднимает контейнер/arpspoof/iptables/mitm_server, копирует пробу в `/work/probe.html`,
   делает STOP+LAUNCH (с повторами и сменой appId), ждёт и печатает `PROBE-LOG` строки.
   `checkup` — просто статус (uptime устройства, arpspoof, nat rules).
4. **Итог прогона** = строки вида `{"type":"p56-…","res": …}`. Читай так:
   * `res: 0` или `res > 0` (или адрес типа 3000872960) → **РАЗРЕШЕНО/СРАБОТАЛО** — находка! Запиши в NIGHT-LOG
     отдельным блоком «НАХОДКА: …» и думай, как это использовать.
   * `res: -1` → EPERM (заблокировано seccomp).
   * `res: -38` → ENOSYS (такого syscall'а нет в ядре).
   * `res: -9` → EBADF (вызов не заблокирован, просто нет такого fd).
   * `res: -14` → EFAULT (не заблокирован, плохой указатель).
   * `res: -22` → EINVAL (не заблокирован, плохие аргументы).
   * Строки `…-hit`, `…-oob`, `…-code`, `…-crashing` — служебные, это нормальный ход эксплойта.
   * `…-err` — исключение в JS (запиши текст, обычно значит «не хватило вызовов» или глюк).
5. **Если `deliver.py` пишет `FAILED to get the probe to execute`:**
   * это НЕ повод паниковать: подожди 2–3 минуты (`sleep 180`) и запусти `deliver.py` ещё раз (до 3 раз).
   * ещё вариант: дёрни `deliver.py checkup` и посмотри `device uptime` и `arpspoof`.
   * если 3 раза подряд «FAILED» (и в логе нет даже `PROBE SERVED`) — устройство, скорее всего, «залипло»
     (лечится только передёргиванием питания, а его сделать нельзя): **запиши в NIGHT-LOG «device stuck,
     needs power cycle»**, переходи к оффлайн-работе (см. пункт 7), и раз в 10–15 минут пробуй снова
     `deliver.py … probe56.html CC1AD845 12 2`. Устройство может ожить само (спящий режим / фоновые события).
   * если в логе есть `PROBE SERVED`, но нет `-start` — повтори прогон (кэш страницы): `deliver.py` уже
     делает STOP+LAUNCH и смену appId; попробуй ещё appId `37F83649` третьим аргументом.
6. **Что гонять по порядку в первую очередь (готовые пробы уже лежат в `~/hackoogle-mini-lab/night/`):**
   | файл | что проверяет | значения |
   |---|---|---|
   | `probe56.html` | `getpid` → `ptrace(PTRACE_TRACEME)` → `process_vm_readv(self)` → `kill(0,0)` | если ptrace/pvm не -1 EPERM — НАХОДКА |
   | `probe57.html` | `unshare(0)`, `setns(-1)`, `mount(...)`, `setuid(0)` | 0 у unshare/mount — НАХОДКА |
   | `probe58.html` | `name_to_handle_at`, `open_by_handle_at`, `getdents64(0)`, `ioctl(0,0,0)` | |
   | `probe59.html` | `sendto`, `recvfrom`, `sendmsg`, `recvmsg` (fd=999) | EBADF = не заблокирован; EPERM = заблокирован |
   | `probe60.html` | `epoll_create1(0)`, `eventfd2(0,0)`, `dup3(1,501)`, `pipe(ptr)` | |
   Прогоняй каждую по 2–4 раза (рендерер иногда умирает раньше времени), записывай результаты в NIGHT-LOG.
   Потом — по §5/§6 (главное: A1 — патч состояния IDBTransaction, и B — добить остальные syscalls).
7. **Оффлайн-работа (когда колонка залипла или ждёшь):**
   * прочитать `~/hackoogle-mini/notes/sandbox-escape-research.md` и `notes/renderer-rce-cve-2022-1364.md`;
   * скачать исходники Chromium 92.0.4515.x: `idb_transaction.h/.cc`, `idb_object_store.cc`, `idb_factory.cc`
     (chromium.googlesource.com + `?format=TEXT` → base64, или raw.githubusercontent.com/chromium/chromium/<tag>/…);
     выписать: структуру `IDBTransaction` (поля/порядок/размер), где `state_`, что проверяет `put()`;
   * по этим данным НАПИСАТЬ следующую пробу (probe61+): после эксплойта создать `indexedDB.open` →
     `tx` → `st` → `tx.commit()` → прочитать память вокруг `addrof(tx)` (r64 по словам) → найти поле-состояние →
     записать его обратно в `kActive` → `st.put(...)` → смотри `TransactionInactiveError` или успех;
   * шаблон пробы — `probe32.html` (или lean `probe42.html`); вставляй свой блок между `var bufA…` и
     `// ---------- JS capability sweep ----------`; проверяй синтаксис `node --check` и заливай через scp:
     `scp probeNN.html ilya@192.168.0.167:/home/ilya/hackoogle-mini-lab/night/`.
   * Не забывай ставить `_crash`/watchdog в КАЖДУЮ пробу (иначе кэш страницы не сбросится).
8. **Абсолютные запреты:** не трогать другие устройства/роутер, не ребутить сервер, не останавливать
   контейнеры кроме `hackoogle-mitm` (и то только в конце), не менять прошивку/NAND, не запускать
   `run_mitm.sh` вручную если он уже работает (будут дубли arpspoof), не убивать свои же процессы
   через `kill $(pgrep -f …)` без `docker exec` (можешь убить собственный ssh-шелл).
9. **В конце ночи (обязательно):** записать итоги в `~/hackoogle-mini-lab/NIGHT-LOG.md`, обновить
   `~/hackoogle-mini/notes/sandbox-escape-research.md` (§10 «Ночная сессия») и `notes/findings.md` (F31),
   `git commit` + push в форк (команды в §7), затем очистка (§8). Если результат пустой — всё равно
   закоммить лог и пробы.


---

## 0. Миссия и критерии успеха

**Цель:** выйти из sandbox рендерера на этом билде (Chrome/92.0.4515.0 armv7, fw 3.78.540761).

Критерии успеха (любой из):
1. Из шеллкода в рендерере успешно вызывается `openat`/`socket`/`connect`/`execve` (не EPERM) — песочница
   пробита на уровне syscall (например, через найденный обход или подмену).
2. Или падение/перезапуск **браузерного** процесса (не рендерера и не ребут устройства) после
   срабатывания эксплойта на браузер-сторонний баг (CVE-2021-30633 и т.п.) — доказательство
   достижимости бага, ступенька к code exec.
3. Или исполнение кода в браузерном процессе иным путём (например `process_vm_readv`/`ptrace` разрешены
   — тогда чтение/запись памяти браузерного процесса).

**Обязательный результат в любом случае:** журнал `~/hackoogle-mini-lab/NIGHT-LOG.md` + новые пробы +
копия отчёта в репозиторий (см. §7). Даже отрицательные результаты ценны — фиксируй всё.

**Главное правило:** не убить устройство и не сломать ничего, кроме запасной колонки (она — единственная
жертва; её перезагрузка/зависание допустимы, прошивка не меняется).

---

## 1. Среда и доступы

* **Сервер (Linux, docker):** `ssh ilya@192.168.0.167` — key auth, без пароля. Ты работаешь через ssh
  (например, `ssh ilya@192.168.0.167 '<команда>'` из локального шелла).
  На сервере: `docker` (без sudo), python3.14 (без pip), `~/bin/gh`, GitHub-токен `~/.gh_device_result.json`
  (chmod 600) — им можно пушить в `IlyaYuu/HackoogleMini`.
* **Устройство:** Google Home Mini gen 1 («Living Room speaker»), **192.168.0.129**, MAC `b0:2a:43:17:d0:b1`,
  fw 3.78.540761, Chrome/92.0.4515.0 (armv7l), uid 1000. Порт 8008 — eureka HTTP, 8009 — Cast v2 (TLS),
  8443 / 8012 / 10005 / 10101 — TLS (device-auth/Usonia mTLS), 9000/10001 — бинарные, молчат.
  **Это запасная колонка пользователя; рабочую не трогать** (её тут нет в сети как объекта — не ищи).
* **MITM-лаба (на сервере):**
  * `~/hackoogle-mini-lab/` — `probe.html` (страница, которую отдаёт MITM), `shaka-probe.js`
    (**сейчас в нём OOM-скрипт!** см. ниже), `mitm_server.py`, `run_mitm.sh`, `dnsmasq.conf`, `tls/`,
    `logs/` (`mitm.log` — главный журнал, `PROBE-LOG` строки = ответы страницы; `posts.jsonl`; `server.out`),
    `STATE.md` (полный дневник предыдущих сессий), `probes-20270101/` (пробы 29–40, часть),
    `run_probe.sh` (доставка пробы), `media-kill.js` (OOM-JS), `shaka-probe.js.bak`.
  * Контейнер **`hackoogle-mitm`** (`--privileged --network host`, volume `~/hackoogle-mini-lab:/work`).
    Его entrypoint **сам запускает `run_mitm.sh`** (dnsmasq:5354, mitm_server:8080/4443, tcpdump, arpspoof).
    ⚠ **НЕ запускай `run_mitm.sh` второй раз вручную** — будут дубли arpspoof. Просто `docker start hackoogle-mitm`.
  * Внешние файлы лабы: `iptables -I FORWARD -s 192.168.0.129/32 -p udp --dport 443 -j DROP`
    (обязательно для обхода QUIC!) + NAT-редиректы 53/80/443 (их ставит run_mitm.sh).
  * `~/hackoogle-mini/` — git-репозиторий (ветка `cast-shell-jse-mitm`, `master` = то же). В нём:
    `notes/sandbox-escape-research.md` (главный отчёт по песочнице!), `notes/renderer-rce-cve-2022-1364.md`,
    `scripts/cast-mitm-lab/sandbox-probes/` — **все пробы 30–55 + README-индекс** (примеры и шаблоны!),
    `scripts/cast-mitm-lab/rce-1364-arm32.html` (базовая HTML-проба эксплойта), `panel/` (веб-панель на :8095),
    `notes/findings.md`, `notes/roadmap.md`.
  * `~/speaker-panel/cast.py` — готовый Cast-клиент: `CastDevice(host).status()/.stop(sessionId)/.launch(appId)`.

---

## 2. Проверка состояния (первым делом и периодически)

```bash
ssh ilya@192.168.0.167 'docker ps --filter name=hackoogle-mitm --format "{{.Names}} {{.Status}}"'
ssh ilya@192.168.0.167 'docker exec hackoogle-mitm bash -c "pgrep -c arpspoof; pgrep -af mitm_server; iptables -S FORWARD | grep -c \"udp -m udp --dport 443\"; iptables -t nat -S PREROUTING | grep -c 192.168.0.129"'
# ожидаем: 2 arpspoof, 1 mitm_server, 1 (UDP-443 drop), 8 (NAT-правила)
ssh ilya@192.168.0.167 'curl -s -m 4 http://192.168.0.129:8008/setup/eureka_info | head -c 120'
```

Если контейнер остановлен: `docker start hackoogle-mitm` (подождёт 3–4 с), затем проверь и добавь UDP-443 drop:
```bash
ssh ilya@192.168.0.167 'docker exec hackoogle-mitm iptables -C FORWARD -s 192.168.0.129/32 -p udp --dport 443 -j DROP 2>/dev/null || docker exec hackoogle-mitm iptables -I FORWARD -s 192.168.0.129/32 -p udp --dport 443 -j DROP'
```
Если arpspoof нет (умерли): `docker exec hackoogle-mitm bash -c "nohup arpspoof -i wlp1s0 -t 192.168.0.129 192.168.0.1 >/dev/null 2>&1 & nohup arpspoof -i wlp1s0 -t 192.168.0.1 192.168.0.129 >/dev/null 2>&1 &"`
(ожидаем увидеть трафик устройства в `~/hackoogle-mini-lab/logs/mitm.log`: строки `GET 192.168.0.129 ... connectivitycheck...`).

⚠ Если запускаешь `docker exec` с `kill $(pgrep ...)` — не убивай собственный `bash -c` (pgrep по шаблону
может поймать себя). Убивай по конкретным pid, полученным `docker exec hackoogle-mitm pgrep -f mitm_server.py`.

---

## 3. Как доставляется проба (пайплайн)

1. Кладёшь HTML-пробу (страницу с JS) в файл `probeNNN.html` (локально или прямо на сервере).
2. `bash ~/hackoogle-mini-lab/run_probe.sh /путь/probeNNN.html [appId] [wait_s]` (локальный скрипт также в
   `C:/Users/ilili/AppData/Local/hermes/cache/scratch/hackoogle-lab/run_probe.sh`).
   Он копирует файл в `/work/probe.html` (= `~/hackoogle-mini-lab/probe.html`), открывает Cast-соединение
   на 8009, шлёт `LAUNCH appId` и ~wait_s секунд держит сессию (`GET_STATUS`), затем печатает новые строки
   `mitm.log`.
   appId по умолчанию `37F83649` (skin `receiver.css`), но **в последних сессиях использовался `CC1AD845`**
   (skin `…/eureka/player/0000/skins/cast/skin.css`) — оба дают по свежему URL на загрузку:
   `bash run_probe.sh probeNNN.html CC1AD845 14`.
3. Смотришь новые `PROBE-LOG` в `~/hackoogle-mini-lab/logs/mitm.log`:
   `grep PROBE-LOG logs/mitm.log | tail -40`.
4. Страница сама заканчивает работу **OOM-крашем** (`_crash`: 40×8MB строк + JSON.stringify) → рендерер
   убивается, `cast_shell` при следующем `LAUNCH` **перезапрашивает `app.html`** (кэш сбрасывается).
   Это и есть основной цикл «доставить новую пробу»: без краша кэш остаётся, и новая страница не приедет.

### Важные правила доставки (проверено на живом)

* **Кэш страниц по полному URL.** Если приложение уже запущено и страница в кэше, повторный `LAUNCH`
  ничего не перезагружает. Лечение:
  ```bash
  # STOP текущей сессии + LAUNCH нужного appId (или через cast.py):
  ssh ilya@192.168.0.167 'python3 - <<EOF
import sys, time; sys.path.insert(0, "/home/ilya/speaker-panel"); import cast
c = cast.CastDevice("192.168.0.129"); st = c.status(1.0)
for a in st["apps"]: c.stop(a.get("sessionId"))
c.close()
EOF'
  ```
  после STOP — `run_probe.sh … CC1AD845` (или 37F83649 — другой URL-слот).
* **QUIC:** без правила UDP/443 DROP страница может приехать по QUIC мимо MITM — проверь наличие правила.
* **Наблюдаемые страница-проба не запускается** (нет `PROBE-LOG …-start` в логе после `PROBE SERVED`):
  попробуй (а) STOP+LAUNCH, (б) другой appId, (в) подожди 20–60 с (фоновое приложение устройства
  «google_cast_bg=true» может сменить приложение и убить прогон), (г) повтори.
  Если после 3–4 попыток за 3–5 минут ничего — устройство «залипло»: **сам ребут сделать нельзя**,
  пиши в NIGHT-LOG «needs power cycle» и продолжай подготовительную работу (код проб, анализ сорцов, ресёрч).
* **Фонограмма:** устройство периодически само запускает «ambient»-приложение (URL с `&google_cast_bg=true`)
  и это может прервать прогон пробы (~раз в минуту-две). Проба должна успеть до ~10–15 с, поэтому:
  watchdog-краш ставь на 15–20 с, но делай всё быстро.
* **После перезаписи wasm-кода рендерер живёт ~3–7 вызовов** функции (`wf()`, наш шеллкод) и умирает на 6–7-м
  (похоже, тир-ап/GC испорченного wasm-кода). Поэтому: **≤4 syscall-вызова (callw) за одну загрузку страницы**,
  потом — finish + self-OOM. Остальное — следующей загрузкой (тот же URL перезапросится после краша).
* **Эксплойт всегда первым.** Любые аллокации/скан API до эксплойта меняют heap-раскладку и ломают
  поиск `overlap` (`dCand/c4/kCand`), проба получит `nohit`. Скан API/медиа-тесты — после эксплойта.
* **Ретраи:** часть прогонов умирает «ни с того ни с сего» (умер рендерер на 1–4-м вызове) — это норма,
  повторяй пробу (2–4 раза). Каждая смерть без OOM-краша может оставить кэш — тогда STOP+LAUNCH.

---

## 4. Анатомия пробы (что копировать и что менять)

Restore любой пробы из `~/hackoogle-mini/scripts/cast-mitm-lab/sandbox-probes/` (напр. `probe32.html`) —
это полный шаблон: HTML + эксплойт CVE-2022-1364 + примитивы.

Внутри `<script>` (IIFE):

```
post(data)                 — синхронный XHR POST на https://www.gstatic.com/probe-log (видно в mitm.log как PROBE-LOG)
_crash()                   — OOM-убийца рендерера (вызывается через watchdog и в конце)
setTimeout(_crash, N)      — watchdog, ставится в самом начале (сделай 15000–20000)
... эксплойт: trigger → oob → hit → addrof → r/w ...   (НЕ трогать!)
codeAddr                   — адрес страницы кода wasm-функции (rwx-права; пишем шеллкод через w64)
wf()                       — вызов wasm-функции = вызов нашего ARM-шеллкода; возвращает r0 как int32
w64(addr, lo, hi)          — запись 8 байт по произвольному адресу
r64(addr) -> [lo, hi]      — чтение 8 байт
callw(words)               — записать ARM-слова и вызвать wf(); возвращает результат (r0)
setreg(rd, val)            — movw/movt пара для значения (возвращает массив слов)
movw/movi/movrr/SVC/BXLR   — мини-ассемблер
writeStr(pA, "строка\0")   — записать строку в память (по умолчанию pA = codeAddr+0x100; bufA = codeAddr+0x200)
strFrom(addr, n)           — прочитать строку из памяти
addrof(obj)                — адрес JS-объекта (через oa[0]=obj)
```

Шаблон конца (есть в probe32/42/45):

```
post({type: "pNN-done"});
setTimeout(function(){ post({type:"pNN-crashing"}); setTimeout(_crash, 200); }, 300);
```

Меняй только блок между `var bufA = …` и строкой `// ---------- JS capability sweep ----------`
(или делай «lean»-пробу как probe42/45 — без caps/media, короче и надёжнее).

**Мини-ассемблер ARM32:** слова 32-битные, только ARM (не Thumb): `movw rd,#imm16` (0xE30…),
`movt` (0xE34…), `mov rd,#imm8` (0xE3A00000|rd<<12|imm8, ≤255!), `mov rd,rm` (0xE1A00000|rd<<12|rm),
`svc #0` = 0xEF000000, `bx lr` = 0xE12FFF1E, `nop` = 0xE1A00000.
⚠ Для чисел >255 (номера syscall'ов 281, 322, 359, 384…) используй `movw(7, N)`, НЕ `movi` (movi
обрезает до 8 бит! была такая ошибка, syscall 322 превращался в 66).
ARM EABI: номер syscall — в `r7`, аргументы r0..r5, результат r0 (отрицательный = -errno).
Коды ошибок: -1 EPERM, -9 EBADF, -14 EFAULT, -22 EINVAL, -38 ENOSYS.

---

## 5. Что уже известно (не перепроверяй — используй)

Подробно: `~/hackoogle-mini/notes/sandbox-escape-research.md` (прочитай целиком первым делом!).
Кратко:

* **RCE в рендерере есть:** CVE-2022-1364 → OOB double array → addrof → произвольное R/W →
  `WasmInstanceObject` word16 (offset 64) = `jump_table_start`; jump+8 = `codeAddr` (страница кода — RW).
  Пишем туда ARM-код → `wf()` его исполняет. `getpid`=20 → возвращает pid рендерера (напр. 575).
* **Seccomp-карта (ARM EABI, проверено):**
  * разрешено: `getpid`20, `getuid`24/`geteuid`49/`getgid`47/`getegid`50 (=1000), `gettid`224,
    `clock_gettime`263, `prctl`172, `mmap2`192 (валидные аргументы → адрес ~0xb2e3a000),
    `mprotect`125 (PROT_RWX → 0, W^X не включён), `pipe2`359 (→ fds 35,40), `socketpair`288 (→0),
    `read`3/`write`4/`close`6/`dup2`63 (с плохими fd — EBADF, т.е. не заблокированы).
  * **EPERM:** `open`5, `openat`322, `readlink`85, `access`33, `execve`11, `socket`281, `connect`283.
  * **ENOSYS** (ядро старое, <3.17): `memfd_create`385, `getrandom`384 (и всё ≥ ~390 почти наверняка).
  * Не проверены: `ptrace`26, `kill`37, `ioctl`54, `fcntl`55, `clone`120, `fork`2, `vfork`190, `futex`240,
    `sendto`290, `recvfrom`292, `sendmsg`296, `recvmsg`297, `bind`282, `listen`284, `accept`285,
    `send`289, `recv`291, `unshare`337, `setns`375, `mount`21, `chroot`61, `setuid`23, `setgid`46,
    `setreuid`70, `personality`136, `name_to_handle_at`341, `open_by_handle_at`342, `getdents64`217,
    `process_vm_readv`376, `process_vm_writev`377, `kcmp`378, `splice`340, `sendfile`187, `mremap`163,
    `mincore`219, `msync`144, `mlock`150, `epoll_create1`357, `eventfd2`356, `dup3`358, `pipe`42,
    `statfs`99 / `stat64`195 / `fstat64`197 / `lstat64`196, `io_setup`…
    ⚠ номера сверяй по `arch/arm/tools/syscall.tbl` (Chrome 92 = linux ~3.4/3.10 era): например
    https://raw.githubusercontent.com/torvalds/linux/v3.10/arch/arm/tools/syscall.tbl
* **Микрофон через WebRTC не работает:** `permissions.query({name:"microphone"})`=granted,
  `enumerateDevices()`=[audioinput,audiooutput], НО `getUserMedia({audio:true})` →
  `NotSupportedError: Not supported`. `SpeechRecognition`-конструктор есть, `start()` → `onend` без результата.
* **Кандидаты sandbox-escape (2021 in-the-wild, P0) — оба не стреляют «из JS»:**
  * CVE-2021-30633 (IndexedDB UAF в браузерном процессе; фикс 93.0.4577.82; наш 92.0.4515.0 — уязвим, если
    фикс не бэкпортили) — нужны сырые mojo-вызовы: `tx.commit()` затем `put()`; `window.Mojo`=undefined,
    JS-гейт IDB: `put()` после `commit()` → `TransactionInactiveError: The transaction has finished`.
  * CVE-2021-37973 (Portals UAF; фикс 94.0.4606.61) — `HTMLPortalElement`=undefined (Portals выключен).
  * Публичные PoC: `star-sg/CVE` → `CVE-2021-30632 & 30633/CVE-2021-30632-30633.html`;
    `RICSecLab/exploit-poc-public/CVE-2021-30633/{poc.html,poc.js}` (нужны mojo_bindings.js +
    indexeddb.mojom.js — собрать из исходников Chromium и положить рядом!); разбор — STAR Labs
    https://www.starlabs.sg/blog/2022/01-the-cat-escaped-from-the-chrome-sandbox/
    (в PoC: `openDatabase` → `tx.ptr.commit(0)`, затем `put()`×4, снова `commit`, ещё `put()` со `sleep(0)`;
    нужны FileHandle-значения в БД — через `showOpenFilePicker`, жест!)
* **Прочее окружение страницы:** `window.chrome` = {`__platform__`} (каст-мост: `queryPlatformValue`
  (`port-for-web-server`=8008), `__queryPlatformValueStore__` (g=словарь значений, i=MessagePort),
  `channel`, `display.getHdcpVersion`, `accessibility.*`, `metrics`, `canDisplayType`,
  `receiveMediaCapabilities`, `setTouchInputSupport`, `PortConnector`); `PresentationRequest`=fn,
  `showOpenFilePicker`=fn (жест!), `PaymentRequest`=fn, `credentials`=obj, `serviceWorker`, `indexedDB`,
  `WebSocket`, `Worker`; НЕТ: `Mojo`, `HTMLPortalElement`, `navigator.bluetooth`, `SharedArrayBuffer`,
  `navigator.share`, `WebTransport`, `openDatabase`.
  `navigator.usb/serial/hid` есть, но `requestDevice()` → SecurityError (нужен user gesture); `getDevices()`=[].
* **Доп. поверхности:** message bus `ws://localhost:8008/v2/ipc` из страницы открывается, шлёт
  `{namespace,senderId,data}` без ошибок, но не отвечает (нет хендшейка); с LAN — HTTP 503.
  TLS-порты 8443 (device-auth), 8012/10005/10101 (Usonia mTLS).
* **Панель управления (работает, не трогай без нужды):** `~/speaker-panel` на :8095 (server.py),
  TTS на колонку: `curl -X POST -H "Content-Type: application/json" -d '{"text":"…","lang":"ru"}'
  http://127.0.0.1:8095/api/say` (с сервера) или `http://192.168.0.167:8095/` (с LAN, там открыт порт).

---

## 6. Направления атаки (по приоритету)

### A. Добить CVE-2021-30633 через память рендерера (главный шанс «настоящего» побега)

Идея в 2 шага; каждый шаг сам по себе даёт результат.

**A1. Обойти JS-гейт IDB (патч состояния `IDBTransaction` в памяти рендерера).**
Цель: после `tx.commit()` (Blink ставит состояние «committing/finished») вернуть C++-состояние в «active»,
чтобы `store.put(...)` в JS снова прошёл проверку и отправил mojo-сообщение `Put` **после** `Commit`
(баг 30633 — браузер на 92-й этого не проверяет).

Что делать:
1. Прочитать исходники Chromium 92.0.4515.x: `third_party/blink/renderer/modules/indexeddb/idb_transaction.h/.cc`
   (класс `IDBTransaction`: там есть `State { kActive, kInactive, kCommitting, kFinished }`, поле `state_`;
   `IDBObjectStore::put` → `IDBTransaction::…` проверка активности; предупреждение "The transaction has finished"),
   `idb_object_store.cc`, `idb_database.cc`, `idb_factory.cc`, `idb_transaction.cc`.
   Тащи исходники с https://chromium.googlesource.com/chromium/src/+/refs/tags/92.0.4515.0/... или
   github mirror `https://raw.githubusercontent.com/chromium/chromium/92.0.4515.131/…` (или ближайший тег).
   Найди по имени класса layout: порядок полей, размер, offset `state_` (на arm32 = 4 байта, enum).
   Помни: **у Blink свой own-heap (Oilpan)**, объекты там же в памяти процесса.
2. В пробе (после эксплойта, до OOB-скана — т.е. сразу после получения R/W):
   * создать `db = indexedDB.open(...)`, `tx = db.transaction([...], "readwrite")`, `st = tx.objectStore(...)`;
   * `var a = addrof(tx);` (addrof есть в шаблоне) → это адрес **V8-обёртки** (JS-объект).
     У V8 API-объектов (Wrappable) указатель на C++ объект обычно лежит в internal field (offset 12/16/20…)
     или в `t->GetAlignedPointerFromInternalField(0)`; у Blink `ScriptWrappable` поле `wrapper_` — обратная ссылка.
     Практический метод: прочитать слова по адресу `a` и вокруг (r64 по `a-16..a+64`), найти похожие на
     указатели в oilpan-хипе (внутри кучи процесса; посмотри на них через r64 — там будут vtable-указатели
     в .data.rel.ro бинарника, значения-указатели и т.п.).
     Затем пробежать по памяти вокруг найденного C++ объекта (например 0x100–0x200 байт) и найти поле,
     которое до `commit()` равно 0 (kActive), а после `commit()` — 1/2/3.
     Как искать: сделать запись значения до и после `tx.commit()` и сравнить дампы (diff).
   * **Замечание:** `commit()` может сразу завершить транзакцию (state=kFinished). Подойдёт и это —
     верни state в kActive/kInactive? смотри код: `IsActive()` = state_==kActive. Нужно, чтобы прошла проверка
     в `IDBObjectStore::put` (читай код: `TransactionIsActive()` ругается, если не kActive).
   * После патча `state_` — вызвать `st.put({id:"x", v: 1})` и смотреть, уйдёт ли вызов (post результат/исключение).
   * Следить за консолью? нет — только PROBE-LOG посты.
3. Если `put` после `commit` проходит (нет исключения) — **это уже achievement**: зафиксируй.
   Дальше попробуй воспроизвести UAF как в PoC RICSecLab (нужны значения-FileHandle в объект-сторе).
   FileHandle без жеста: попробуй `new File([...])`/`new Blob(...)` — это тоже external objects
   (blob). Проверь, проходит ли `store.put({id:"f", v: new File(["A"], "f")})` (файлы разрешены в IDB
   без жеста!) → если да, попробуй ту же последовательность с File-значениями; возможно UAF сработает
   и на blob-объектах, или хотя бы браузер упадёт (краш браузерного процесса = сигнал).
4. Как детектировать падение **браузерного** процесса: `curl eureka_info` → `uptime` обнуляется
   (ребут устройства) ИЛИ на несколько секунд пропадает 8009 и потом снова отвечает (cast_shell перезапуск
   без ребута системы — watch uptime!). Пиши эти события в лог.

**A2. Сырые mojo-сообщения из памяти рендерера (альтернатива A1).**
Сложнее: надо найти в памяти рендерера mojo endpoint для IDBFactory (создаётся при `indexedDB.open`),
формировать `MojoMessage` (формат: 24-байтный header + float-сериализованные аргументы) и вызвать
send-путь (`mojo::core::…` или `blink::mojom::IDBFactory` proxy — VirtualDispatch).
Практично только если A1 не выйдет и останется время: начни с поиска в памяти структур mojo (строки
"IDBFactory" / интерфейс-байндинги в vtable), разбор формата — https://source.chromium.org/ mojo docs.
(Публичный PoC RICSecLab использует готовые `mojo_bindings.js` — их можно **сгенерировать из исходников
Chromium**: `mojom.py`/`generate_mojom_js` для `third_party/blink/public/mojom/indexeddb/indexeddb.mojom`,
и подложить рядом с probe.html; но в стоковом cast_shell js-биндинги не зарегистрированы — MojoJS
включается флагом `--enable-mojo-js` / `--enable-blink-features=MojoJS`, флаг на устройстве не поставить.
Поэтому только сырой путь.)

### B. Систематический перебор syscall'ов (дёшево, может открыть дверь)

Напиши пробу, которая перебирает **все номера syscall'ов 0..400** с безопасными аргументами (r0..r5 = 0
или указатели на валидную память в wasm-буфере; для «опасных» — аккуратно: `fork`/`clone` не вызывай
с мусорными флагами; `exit` не вызывай с r0=0!) — по 4 вызова на загрузку страницы → 100 загрузок...
Долго. Поэтому сначала **точечно самое ценное** (по 4 на загрузку, можно собрать пробу из 4 вызовов):
 1) `ptrace(PTRACE_ATTACH=16, pid=браузер?, 0, 0)` — надо знать pid browser-процесса: можно узнать из
    `eureka_info`? нет. Но можно попробовать `ptrace(PTRACE_TRACEME=0,0,0,0)` → 0/EPERM (проверяет,
    разрешён ли ptrace вообще!); и `process_vm_readv(pid, …)` — pid родителя/брузера поискать: у рендерера
    в памяти есть PID⁻? или пробежать kill(pid, 0) по диапазону (0..1000) — если kill разрешён;
 2) `process_vm_readv` (376) — тестовый вызов с notnull local/remote iovec на текущий pid (self):
    если разрешён → вернёт >0; если EPERM — заблокирован;
 3) `kill(37)`: `kill(0,0)` → если 0 → разрешён (проверка); потом `kill(pid,0)` сканирование процессов;
 4) `ioctl(54)`/`fcntl(55)` на существующих fd (0,1,2,35,40): fcntl(fd, F_GETFD=1) → если не EBADF;
 5) `unshare(337)`, `setns(375)`, `mount(21)`, `chroot(61)`, `setuid(23)`, `setgid(46)`, `personality(136)`,
    `bind(282)`, `listen(284)`, `sendto(290)`, `recvfrom(292)`, `sendmsg(296)`, `recvmsg(297)`,
    `socket(AF_UNIX=1, SOCK_STREAM=1, 0)` — уже знаем EPERM у 281;
 6) `name_to_handle_at(341)`/`open_by_handle_at(342)`; `getdents64(217)` на fd; `pipe(42)`, `dup3(358)`,
    `epoll_create1(357)`, `eventfd2(356)`; `splice(340)`/`sendfile(187)`;
 7) `mprotect` с PROT_EXEC на уже мапленный RO-регион (например на код cast_shell? нет адреса) — skip.
Пиши результат каждого вызова в PROBE-LOG. Если что-то из ptrace/process_vm_*/unshare/setns/mount даст
не-EPERM — это **крупная находка** → сразу фиксируй и пытайся использовать (process_vm_readv на
браузерный pid → можно читать его память; ptrace attach → почти побег).

### C. Фаззинг каст-специфичных поверхностей

* `cast.__platform__`: все методы/свойства, странные аргументы (огромные строки, null, объекты,
  прототип-поллинг), `queryPlatformValue` с произвольными именами; `accessibility.getAccessibilitySettings` и
  сеттеры; `display.getHdcpVersion`; `channel` (g/h/i объекты); `__queryPlatformValueStore__.i` (MessagePort —
  попробуй `i.postMessage(...)` / `i.onmessage=...` — можно ли слать в платформу?); `PortConnector.controlPort_`,
  `pendingPorts_`, `listener`.
* WebSocket `ws://localhost:8008/v2/ipc`: слать разные JSON-сообщения (`{namespace, senderId, data}`),
  «сырые» строки, огромные длины, бинарные; следить за ответами и падениями cast_shell.
* `PresentationRequest`, `PaymentRequest`, `credentials`, `showOpenFilePicker`, `requestPictureInPicture` —
  краш-фаззинг экзотическими аргументами (следить за uptime/8009).
* Любые необычные kwargs: `document.createElement("portal")` (Portals off, но элемент есть).

### D. Исходники и поиск «своих» багов в Chrome 92

Читай список security-фиксов Chrome 92.x–94.x (chromereleases.googleblog.com): ищи баги с пометкой
«sandbox escape»/«browser process»/«Mojo»/«Filesystem Access»/«Payments»/«Presentation» с HTML-триггером
без жеста; проверяй, есть ли публичные разборы (P0 0-days-in-the-wild, STAR Labs, GitHub `allpaca/chrome-sbx-db`,
`zulloper/cve-poc`). Не трать время на V8-баги (уже есть RCE) — только browser/GPU/utility process.

---

## 7. Логирование и отчёт

* Веди **`~/hackoogle-mini-lab/NIGHT-LOG.md`** (на сервере): дата/время (UTC), что пробовал, какие пробы,
  результаты (цитаты PROBE-LOG), выводы, что залипло и почему.
* Сохраняй новые пробы в `~/hackoogle-mini-lab/probes-night-20270102/` (или подобную папку) И (лучшие/итоговые)
  в `~/hackoogle-mini/scripts/cast-mitm-lab/sandbox-probes/` (под понятными именами probe56.html…).
* В конце (или когда есть результат): обнови `~/hackoogle-mini/notes/sandbox-escape-research.md` (добавь §10
  «Ночная сессия: …» с фактами) и `notes/findings.md` (F31, если есть что записать), затем:
  ```bash
  cd ~/hackoogle-mini && git add -A
  git commit -m "docs(sandbox): night session — <краткий итог>"
  export GH_TOKEN=$(python3 -c "import json,os;print(json.load(open(os.path.expanduser('~/.gh_device_result.json')))['access_token'])")
  git -c credential.helper='!f() { echo username=IlyaYuu; echo password=$GH_TOKEN; }; f' \
      push https://github.com/IlyaYuu/HackoogleMini.git cast-shell-jse-mitm
  git checkout -q master && git merge -q --ff-only cast-shell-jse-mitm
  git -c credential.helper='!f() { echo username=IlyaYuu; echo password=$GH_TOKEN; }; f' \
      push https://github.com/IlyaYuu/HackoogleMini.git master
  git checkout -q cast-shell-jse-mitm
  ```
  (проверь, что push прошёл: `git ls-remote https://github.com/IlyaYuu/HackoogleMini.git refs/heads/master | head -1`).

---

## 8. Очистка в конце ночи (обязательно)

Верни колонку в нормальный режим (вернуть трафик к Google, не оставлять MITM включённым):
```bash
# снять arpspoof и UDP-drop, убрать NAT-правила, остановить контейнер (entrypoint-trap сам почистит iptables):
docker exec hackoogle-mitm bash -c 'pkill arpspoof; pkill dnsmasq; pkill -f mitm_server.py; pkill tcpdump' 2>/dev/null
docker stop -t 8 hackoogle-mitm
# проверить, что правила ушли (0):
docker run --rm --privileged --network host hackoogle-lab bash -c 'iptables -t nat -S PREROUTING | grep -c 192.168.0.129; iptables -S FORWARD | grep -c "udp -m udp --dport 443"' || true
curl -s -m 4 http://192.168.0.129:8008/setup/eureka_info | head -c 80   # должно работать
```
⚠ Не снимай `-A INPUT -p tcp --dport 8095 -j ACCEPT` (это панель) и не трогай прочие правила сервера.

---

## 9. Чек-лист первых 30 минут

1. Прочитать `~/hackoogle-mini/notes/sandbox-escape-research.md` и `~/hackoogle-mini-lab/STATE.md` (хвост).
2. Проверить лабу и устройство (§2). Починить, если надо.
3. Прогнать «Hello»-пробу (probe42.html из репо) через `run_probe.sh … CC1AD845 12` — убедиться, что
   цикл «доставка → PROBE-LOG → self-OOM → refetch» работает сегодня.
4. Сделать probe56: точечные syscall-тесты (ptrace TRACEME, process_vm_readv self, kill(0,0), fcntl(F_GETFD),
   unshare/setns) — по 4 вызова на загрузку.
5. По результатам — к §6A (IDB state patch) как основному направлению; параллельно §6B/6C по мере залипаний.
6. Вести NIGHT-LOG.md постоянно. В конце — §7/§8.

Удачи. Если что-то пошло не так — лучше остановиться с целой колонкой и честным логом, чем с
поломанным устройством без данных.
