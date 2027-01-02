#!/usr/bin/env python3
"""Speaker Panel — local web UI for a rooted-via-MITM Google Home Mini (gen 1).

Stdlib only. Run:  python3 server.py  (or via run.sh / docker).
Endpoints:
  GET  /                      web UI
  GET  /api/status            device info (eureka_info + cast receiver status)
  POST /api/launch {app}      launch cast receiver app
  POST /api/stop              stop current app
  POST /api/volume {level}    set volume 0..1
  POST /api/say {text,lang}   TTS (Google Translate TTS) -> cast to speaker
  GET  /api/wiz               list WiZ bulbs (LAN UDP 38899)
  POST /api/wiz {ip,state?,dimming?,temp?}   setPilot
  POST /api/ha/toggle {entity_id}  Home Assistant service call
  GET  /api/ha/states         HA states (lights/switches)
  POST /api/ask {text}        LLM (OpenRouter) with light-control tools
  GET  /api/config, POST /api/config   settings (HA token, OpenRouter key)
"""
import hashlib
import json
import os
import re
import socket
import sys
import threading
import time
import urllib.request
import urllib.error
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cast as castmod  # noqa: E402

CONFIG_PATH = os.path.join(HERE, "config.json")
TTS_DIR = os.path.join(HERE, "tts")
os.makedirs(TTS_DIR, exist_ok=True)

DEFAULTS = {
    "device_host": "192.168.0.129",
    "public_base": "",
    "tts_lang": "ru",
    "wiz_ips": [],
    "ha_url": "http://127.0.0.1:8123",
    "ha_token": "",
    "openrouter_key": "",
    "openrouter_model": "openai/gpt-4o-mini",
    "bind": "0.0.0.0:8095",
}

APPS = {
    "CC1AD845": "Default Media Receiver (аудио)",
    "F3F3F51B": "Music / radio receiver",
    "37F83649": "Cast Receiver (apps)",
    "38579375": "Backdrop / ambient",
}


def load_config():
    cfg = dict(DEFAULTS)
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            cfg.update(json.load(f) or {})
    except FileNotFoundError:
        pass
    except Exception as e:
        print("config error:", e)
    if not cfg.get("public_base"):
        cfg["public_base"] = "http://%s:%s" % (_lan_ip(), cfg["bind"].split(":")[-1])
    return cfg


def save_config(cfg):
    clean = {k: cfg.get(k, DEFAULTS[k]) for k in DEFAULTS}
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(clean, f, ensure_ascii=False, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, CONFIG_PATH)


def _lan_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.168.0.1", 9))
        return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"
    finally:
        s.close()


# ---------------- device (Cast) ----------------

def _cast(cfg):
    return castmod.CastDevice(cfg["device_host"])


def device_status(cfg):
    out = {"host": cfg["device_host"], "online": False}
    try:
        with urllib.request.urlopen(
                "http://%s:8008/setup/eureka_info" % cfg["device_host"], timeout=4) as r:
            info = json.loads(r.read().decode("utf-8", "replace"))
        out.update({
            "online": True,
            "name": info.get("name"),
            "build": info.get("cast_build_revision") or info.get("build_version"),
            "ip": info.get("ip_address"),
            "uptime": info.get("uptime"),
            "ssid": (info.get("wifi_ssid") or ""),
            "location": info.get("location", {}).get("room"),
            "device_info": info.get("device_info", {}),
        })
    except Exception as e:
        out["error"] = str(e)
    try:
        with _cast(cfg) as c:
            st = c.status()
            apps = []
            for a in st.get("apps") or []:
                apps.append({
                    "appId": a.get("appId"),
                    "displayName": a.get("displayName"),
                    "sessionId": a.get("sessionId"),
                })
            out["apps"] = apps
            out["volume"] = st.get("volume")
    except Exception as e:
        out["cast_error"] = str(e)
    return out


def say(cfg, text, lang=None):
    text = (text or "").strip()
    if not text:
        raise ValueError("empty text")
    lang = lang or cfg.get("tts_lang", "ru")
    mp3 = tts_fetch(text, lang)
    name = hashlib.sha1(("%s|%s" % (lang, text)).encode()).hexdigest()[:16] + ".mp3"
    path = os.path.join(TTS_DIR, name)
    with open(path, "wb") as f:
        f.write(mp3)
    url = "%s/tts/%s" % (cfg["public_base"].rstrip("/"), name)
    with _cast(cfg) as c:
        res = c.load_media("CC1AD845", url, "audio/mpeg", title=text[:60])
    return {"ok": True, "url": url, "bytes": len(mp3), "player": res}


def tts_fetch(text, lang):
    """Google Translate TTS (<=200 chars per call, concat chunks)."""
    def one(chunk):
        q = urllib.parse.quote(chunk)
        url = ("https://translate.google.com/translate_tts?ie=UTF-8&q=%s&tl=%s&client=tw-ob" % (q, lang))
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.read()
    # split on sentence boundaries, then hard-wrap at 180
    parts = [p.strip() for p in re.split(r"(?<=[.!?…\n])\s+", text) if p.strip()]
    chunks = []
    for p in parts or [text]:
        while len(p) > 180:
            cut = p.rfind(" ", 0, 180)
            if cut < 40:
                cut = 180
            chunks.append(p[:cut])
            p = p[cut:].strip()
        if p:
            chunks.append(p)
    return b"".join(one(c) for c in chunks[:12])


# ---------------- WiZ bulbs (LAN UDP 38899) ----------------

def wiz_call(ip, method, params=None, timeout=1.2):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        msg = json.dumps({"method": method, "params": params or {}}).encode()
        s.sendto(msg, (ip, 38899))
        data, _ = s.recvfrom(2048)
        return json.loads(data.decode("utf-8", "replace"))
    finally:
        s.close()


def wiz_list(cfg):
    out = []
    for ip in cfg.get("wiz_ips") or []:
        try:
            r = wiz_call(ip, "getPilot")
            res = r.get("result", {})
            out.append({"ip": ip, "state": res.get("state"), "dimming": res.get("dimming"),
                        "temp": res.get("temp"), "rssi": res.get("rssi"), "mac": res.get("mac")})
        except Exception as e:
            out.append({"ip": ip, "error": str(e)})
    return out


def wiz_set(ip, state=None, dimming=None, temp=None):
    params = {}
    if state is not None:
        params["state"] = bool(state)
    if dimming is not None:
        params["dimming"] = max(10, min(100, int(dimming)))
    if temp is not None:
        params["temp"] = int(temp)
    if not params:
        raise ValueError("no params")
    return wiz_call(ip, "setPilot", params)


# ---------------- Home Assistant ----------------

def ha_request(cfg, path, method="GET", payload=None):
    token = cfg.get("ha_token") or ""
    if not token:
        raise RuntimeError("HA token not configured")
    url = cfg["ha_url"].rstrip("/") + path
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Authorization": "Bearer " + token,
                                          "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=8) as r:
            body = r.read().decode("utf-8", "replace")
            return json.loads(body) if body else None
    except urllib.error.HTTPError as e:
        raise RuntimeError("HA %s: %s" % (e.code, e.read().decode("utf-8", "replace")[:200]))


def ha_states(cfg):
    st = ha_request(cfg, "/api/states")
    out = []
    for s in st or []:
        eid = s.get("entity_id", "")
        if eid.split(".")[0] in ("light", "switch", "scene"):
            out.append({"entity_id": eid, "name": s.get("attributes", {}).get("friendly_name", eid),
                        "state": s.get("state")})
    return out


def ha_toggle(cfg, entity_id):
    dom = entity_id.split(".")[0]
    if dom not in ("light", "switch", "input_boolean", "scene"):
        raise ValueError("bad entity")
    svc = "toggle" if dom != "scene" else "turn_on"
    return ha_request(cfg, "/api/services/%s/%s" % (dom, svc), "POST", {"entity_id": entity_id})


# ---------------- LLM assistant (OpenRouter, function calling) ----------------

TOOLS = [
    {"type": "function", "function": {
        "name": "set_light",
        "description": "Включить/выключить свет или изменить яркость/температуру WiZ-лампы.",
        "parameters": {"type": "object", "properties": {
            "ip": {"type": "string", "description": "IP-адрес лампы"},
            "state": {"type": "boolean"},
            "dimming": {"type": "integer", "minimum": 10, "maximum": 100},
            "temp": {"type": "integer", "minimum": 2200, "maximum": 6500},
        }, "required": ["ip"]}}},
    {"type": "function", "function": {
        "name": "say_on_speaker",
        "description": "Произнести текст вслух на колонке Google Home.",
        "parameters": {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}}},
]


def _or_call(cfg, messages):
    body = json.dumps({"model": cfg["openrouter_model"], "messages": messages,
                       "tools": TOOLS, "tool_choice": "auto", "max_tokens": 400}).encode()
    req = urllib.request.Request("https://openrouter.ai/api/v1/chat/completions", data=body,
                                 headers={"Authorization": "Bearer " + cfg["openrouter_key"],
                                          "Content-Type": "application/json",
                                          "HTTP-Referer": cfg.get("public_base") or "http://localhost",
                                          "X-Title": "Speaker Panel"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read().decode())


def ask(cfg, text):
    if not cfg.get("openrouter_key"):
        raise RuntimeError("no_key")
    ctx = []
    try:
        for w in wiz_list(cfg):
            ctx.append("wiz:%s state=%s dim=%s" % (w.get("ip"), w.get("state"), w.get("dimming")))
    except Exception:
        pass
    sys_prompt = (
        "Ты — голосовой ассистент умного дома. Отвечай кратко (1-3 предложения) на русском.\n"
        "Доступные WiZ лампы (ip, состояние): " + ("; ".join(ctx) or "нет данных") + ".\n"
        "Если просят управлять светом или сказать что-то вслух — вызывай инструменты."
    )
    messages = [{"role": "system", "content": sys_prompt}, {"role": "user", "content": text}]
    actions = []
    for _ in range(4):
        data = _or_call(cfg, messages)
        msg = data["choices"][0]["message"]
        tc = msg.get("tool_calls") or []
        if not tc:
            return {"ok": True, "answer": msg.get("content") or "", "actions": actions,
                    "model": data.get("model")}
        messages.append(msg)
        for call in tc:
            fn = call["function"]["name"]
            try:
                args = json.loads(call["function"].get("arguments") or "{}")
            except Exception:
                args = {}
            try:
                if fn == "set_light":
                    r = wiz_set(args.get("ip"), args.get("state"), args.get("dimming"), args.get("temp"))
                    actions.append({"tool": fn, "args": args, "result": r.get("result") or r})
                elif fn == "say_on_speaker":
                    r = say(cfg, args.get("text") or "")
                    actions.append({"tool": fn, "args": args, "result": "ok"})
                else:
                    actions.append({"tool": fn, "args": args, "result": "unknown tool"})
            except Exception as e:
                actions.append({"tool": fn, "args": args, "result": "error: %s" % e})
            messages.append({"role": "tool", "tool_call_id": call.get("id", ""),
                             "content": json.dumps(actions[-1], ensure_ascii=False)})
    return {"ok": True, "answer": "", "actions": actions}


# ---------------- HTTP ----------------

class Handler(BaseHTTPRequestHandler):
    server_version = "SpeakerPanel/1.0"

    def log_message(self, fmt, *args):
        sys.stderr.write("[%s] %s\n" % (time.strftime("%H:%M:%S"), fmt % args))

    def _json(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if not n:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode("utf-8"))
        except Exception:
            return {}

    def do_GET(self):
        cfg = load_config()
        path = self.path.split("?")[0]
        try:
            if path == "/":
                with open(os.path.join(HERE, "index.html"), "rb") as f:
                    html = f.read()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html)))
                self.end_headers()
                self.wfile.write(html)
                return
            if path.startswith("/tts/"):
                name = os.path.basename(path)
                fp = os.path.join(TTS_DIR, name)
                if not re.match(r"^[0-9a-f]{16}\.mp3$", name) or not os.path.exists(fp):
                    self._json(404, {"error": "not found"})
                    return
                with open(fp, "rb") as f:
                    data = f.read()
                self.send_response(200)
                self.send_header("Content-Type", "audio/mpeg")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            if path == "/api/status":
                self._json(200, device_status(cfg))
                return
            if path == "/api/wiz":
                self._json(200, {"lights": wiz_list(cfg)})
                return
            if path == "/api/ha/states":
                try:
                    self._json(200, {"entities": ha_states(cfg)})
                except Exception as e:
                    self._json(200, {"entities": [], "error": str(e)})
                return
            if path == "/api/config":
                pub = {k: v for k, v in cfg.items() if k not in ("ha_token", "openrouter_key")}
                pub["ha_token_set"] = bool(cfg.get("ha_token"))
                pub["openrouter_key_set"] = bool(cfg.get("openrouter_key"))
                pub["apps"] = APPS
                self._json(200, pub)
                return
            self._json(404, {"error": "not found"})
        except Exception as e:
            self._json(500, {"error": str(e)})

    def do_POST(self):
        cfg = load_config()
        path = self.path.split("?")[0]
        b = self._body()
        try:
            if path == "/api/launch":
                with _cast(cfg) as c:
                    apps = c.launch(b.get("app") or "CC1AD845")
                self._json(200, {"ok": True, "apps": apps or []})
                return
            if path == "/api/stop":
                with _cast(cfg) as c:
                    c.stop(b.get("sessionId"))
                self._json(200, {"ok": True})
                return
            if path == "/api/volume":
                with _cast(cfg) as c:
                    lvl = c.set_volume(b.get("level", 0.5))
                self._json(200, {"ok": True, "level": lvl})
                return
            if path == "/api/say":
                self._json(200, say(cfg, b.get("text", ""), b.get("lang")))
                return
            if path == "/api/wiz":
                r = wiz_set(b.get("ip"), b.get("state"), b.get("dimming"), b.get("temp"))
                self._json(200, {"ok": True, "result": r})
                return
            if path == "/api/ha/toggle":
                ha_toggle(cfg, b.get("entity_id", ""))
                self._json(200, {"ok": True})
                return
            if path == "/api/ask":
                try:
                    self._json(200, ask(cfg, b.get("text", "")))
                except RuntimeError as e:
                    if str(e) == "no_key":
                        self._json(400, {"error": "no_key",
                                         "detail": "Укажите OpenRouter API ключ в настройках"})
                    else:
                        self._json(500, {"error": str(e)})
                return
            if path == "/api/config":
                for k in ("device_host", "public_base", "tts_lang", "ha_url",
                          "openrouter_model", "wiz_ips"):
                    if k in b:
                        cfg[k] = b[k]
                for k in ("ha_token", "openrouter_key"):
                    if b.get(k):
                        cfg[k] = b[k]
                save_config(cfg)
                self._json(200, {"ok": True})
                return
            self._json(404, {"error": "not found"})
        except Exception as e:
            self._json(500, {"error": str(e)})


def main():
    cfg = load_config()
    host, _, port = cfg["bind"].partition(":")
    srv = ThreadingHTTPServer((host, int(port)), Handler)
    print("Speaker Panel on http://%s:%s (device %s)" % (host, port, cfg["device_host"]))
    srv.serve_forever()


if __name__ == "__main__":
    main()
