# JS execution in `cast_shell` via TLS interception + DMR page swap

Status: **verified on 2026-12-30** on a stock Google Home Mini gen 1 (H0A, `mushroom`,
fw **3.78.540761**, Chrome/92.0.4515.0) on a home LAN. No hardware modification, no
reboot required for the launch step, nothing written to the device.

This closes the blocker described in F26 (self-signed cert rejected by `cast_shell`),
corrects the registry endpoint assumed in F22, and provides the missing JS-execution
primitive for the V8 n-day path (F21).

## Summary of what works

1. **TLS interception is possible on this firmware** using a leaf certificate signed
   by the compromised **eMudhra `EM DV TLS CA - G3B`** intermediate (private scalar
   `156`, publicly recoverable, Oct 2026 incident). Chrome 92's CA store on this
   firmware still trusts `emSign ECC Root CA - G3`; `cast_shell` accepts the chain and
   performs an ordinary TLS handshake.
2. **`/cast/v2/receiver` does not exist** on `clients3.google.com` (HTTP 404). The
   Cast receiver catalogue is embedded in the **`baseconfig`** response:
   `GET https://clients3.google.com/cast/chromecast/device/baseconfig?m=…&p=mushroom&b=3.78.540761&…`
   returns a ~2.95 MB JSON (after the `)]}'` XSSI prefix) with
   `applications` (68 entries). The Default Media Receiver entry is:
   ```json
   {"app_id": "CC1AD845",
    "url": "https://www.gstatic.com/cast/sdk/default_receiver/1.0/app.html?skin=https://www.gstatic.com/eureka/player/0000/skins/cast/skin.css"}
   ```
3. **Launching `CC1AD845` over the normal Cast protocol** makes `cast_shell` fetch
   that `www.gstatic.com` URL. Serving our own HTML for that path (with a leaf
   covering `www.gstatic.com`) yields **JavaScript execution in the `cast_shell`
   renderer**. No reboot needed: `baseconfig` is re-fetched periodically and the
   receiver page is requested on Cast LAUNCH (observed 4 s after `launch_app`).
4. A JS probe ran and POSTed back its results (same origin / MITM-intercepted HTTPS):
   - UA: `Mozilla/5.0 (X11; Linux armv7l) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/92.0.4515.0 Safari/537.36 CrKey/1.56.500000 DeviceType/SmartSpeaker`
   - `navigator.platform`: `Linux armv7l`
   - `typeof window.openDatabase` → **`undefined` (WebSQL is not available)**
   - `fetch` available; `window.chrome` is an empty object; `chrome.cast` absent in a
     plain page (CAF not loaded).

## Consequence for the attack chains

- **Chain B (Magellan / CVE-2018-20346) is not reachable via `cast_shell`**: the
  renderer has no WebSQL (`openDatabase` undefined), regardless of the SQLite version
  (F16 should be marked not-applicable for this path).
- **Chain A (V8 n-day)** now has its missing prerequisite: arbitrary HTML/JS in
  `cast_shell`. Remaining work is a Chrome-92 V8 exploit ported to armv7, plus
  checking whether the renderer is sandboxed in a way that blocks a sandbox escape.
- `tools.google.com/service/update2/json` (Omaha), `play.googleapis.com/log`,
  `clients3.google.com/cast/cloudcast/device/register` and other HTTPS calls were
  transparently proxied during the experiment; the device stayed functional on the
  LAN while the MITM was up and recovered without any action after it was stopped.

## Notes for reproduction

- The Mini ignores DHCP DNS in some cases and queries `8.8.8.8` directly — hijack
  DNS **by destination port 53**, not by resolver address.
- Redirecting `tcp/443` to the MITM listener works for every destination: the device
  addresses the host by name (SNI), our leaf has the matching SANs, and the proxy
  pass-throughs everything except the receiver `app.html`.
- Relevant hosts seen at boot: `clients3.google.com`, `clients1.google.com`,
  `connectivitycheck.gstatic.com`, `tools.google.com`, `play.googleapis.com`,
  `homeplatformmesh-pa.googleapis.com`, `gcm-http.googleapis.com`,
  `mtalk.google.com`, `android.clients.google.com`, later `www.gstatic.com`.
- Local HTTPS CA validation with `openssl s_client -CAfile anchor.pem` returns
  `Verify return code: 0 (ok)`. On the device no `TLS-FAIL` was recorded (the only
  entries in `tls_errors.log` are idle keep-alive `RESET` lines).
- A full lab (Dockerfile, proxy server, probe, run script, leaf-ceremony helper) is
  in `scripts/cast-mitm-lab/`; evidence excerpts are in
  `evidence/20261230-cast-shell-js-exec.txt` and
  `evidence/20261230-cast-shell-probe-posts.jsonl`.
- Device serial / MAC were redacted from the committed evidence.

## Open items

- Port a public Chrome 92 V8 n-day (e.g. CVE-2021-30632 < 93.0.4577.82 or
  CVE-2021-38003 < 95.0.4638.69) to armv7 and serve it in place of the probe.
- Check renderer sandbox / how far a renderer RCE reaches on this build.
- Confirm behaviour on units still on the older 1.56.264660 / 3.75.468362 builds.
