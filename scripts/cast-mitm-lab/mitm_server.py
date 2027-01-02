#!/usr/bin/env python3
"""Cast-MITM lab server: HTTPS interception proxy for a Google Home Mini (own device).

HTTPS :4443 (leaf signed by the revoked eMudhra EM DV TLS CA - G3B intermediate):
  /probe-log                    -> collect probe POSTs (logs/posts.jsonl)
  /cast/sdk/default_receiver/.../*.html -> serve probe.html (fake DMR receiver page)
  /probe.html*                  -> serve probe.html
  everything else               -> transparent pass-through to the real host
HTTP :8080
  /generate_204 -> 204, /probe.html -> probe, /probe-log -> collect, rest pass-through

Configuration via environment:
  CAST_LAB_WORK   directory holding probe.html, tls/, logs/   (default: this script's dir)
  CAST_LAB_CERT   PEM chain (leaf + issuer + parent)          (default: WORK/tls/chain.pem)
  CAST_LAB_KEY    leaf private key                            (default: WORK/tls/leaf.key)
  CAST_MITM_HTTP_PORT  (default 8080)   CAST_MITM_HTTPS_PORT (default 4443)

Run it inside a privileged container with host networking; see run_cast_mitm.sh.
"""
import datetime
import http.server
import json
import os
import re
import socketserver
import ssl
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request

WORK = os.environ.get("CAST_LAB_WORK") or os.path.dirname(os.path.abspath(__file__))
LOG_DIR = os.path.join(WORK, "logs")
CERT = os.environ.get("CAST_LAB_CERT") or os.path.join(WORK, "tls", "chain.pem")
KEY = os.environ.get("CAST_LAB_KEY") or os.path.join(WORK, "tls", "leaf.key")
PROBE = os.path.join(WORK, "probe.html")
HTTP_PORT = int(os.environ.get("CAST_MITM_HTTP_PORT", "8080"))
HTTPS_PORT = int(os.environ.get("CAST_MITM_HTTPS_PORT", "4443"))
HIT_LOG = os.path.join(LOG_DIR, "mitm.log")
POSTS = os.path.join(LOG_DIR, "posts.jsonl")
TLS_ERR = os.path.join(LOG_DIR, "tls_errors.log")
PROXY_LOG = os.path.join(LOG_DIR, "proxy.log")
DMR_PATH_RE = re.compile(r"^/cast/sdk/default_receiver/.*\.html$")

os.makedirs(LOG_DIR, exist_ok=True)


def log(msg):
    ts = datetime.datetime.now().strftime("%H:%M:%S")
    line = f"[{ts}] {msg}"
    print(line, flush=True)
    with open(HIT_LOG, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def is_probe_path(path):
    return path.endswith("/probe.html") or path == "/probe.html" or bool(DMR_PATH_RE.match(path))


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _send(self, code, body=b"", ctype="application/json", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Cache-Control", "no-store")
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD" and body:
            self.wfile.write(body)

    def _collect(self, body):
        ts = datetime.datetime.now().isoformat()
        rec = {"ts": ts, "from": self.client_address[0],
               "host": self.headers.get("Host"), "path": self.path,
               "body": body.decode("utf-8", "replace")[:200000]}
        with open(POSTS, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
        log(f"PROBE-LOG {self.client_address[0]} {self.headers.get('Host')} :: {rec['body'][:800]}")

    def _proxy(self):
        host = (self.headers.get("Host") or "").split(":")[0]
        if not host:
            self._send(400, b"no host")
            return
        n = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(n) if n else None
        url = f"https://{host}{self.path}"
        hdrs = {}
        for h in ("User-Agent", "Content-Type", "Accept", "X-Requested-With", "Cookie",
                  "X-Goog-API-Key", "Authorization", "X-Device-ID"):
            if self.headers.get(h):
                hdrs[h] = self.headers[h]
        hdrs["Accept-Encoding"] = "identity"
        req = urllib.request.Request(url, data=body, headers=hdrs, method=self.command)
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                data, code = r.read(), r.status
                ctype = r.headers.get("Content-Type", "application/octet-stream")
        except urllib.error.HTTPError as e:
            data, code = e.read(), e.code
            ctype = e.headers.get("Content-Type", "application/octet-stream")
        except Exception as e:  # noqa: BLE001
            log(f"PROXY-ERR {host}{self.path[:120]} -> {e!r}")
            self._send(502, b"proxy error")
            return
        with open(PROXY_LOG, "a", encoding="utf-8") as f:
            f.write(f"{datetime.datetime.now().isoformat()} {self.command} {url} {code} {len(data)}\n")
        self._send(code, data, ctype=ctype)

    def do_OPTIONS(self):
        self._send(200, b"", extra={
            "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
            "Access-Control-Allow-Headers": "*",
        })

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        host = (self.headers.get("Host") or "").split(":")[0]
        log(f"GET {self.client_address[0]} host={host} {self.path[:160]}")
        if "generate_204" in path:
            self._send(204, b"")
            return
        if path == "/probe-log":
            self._collect(b"")
            return
        if is_probe_path(path):
            try:
                with open(PROBE, "rb") as f:
                    data = f.read()
            except FileNotFoundError:
                self._send(404, b"no probe")
                return
            log(f"  -> PROBE SERVED ({host})")
            self._send(200, data, ctype="text/html; charset=utf-8")
            return
        self._proxy()

    def do_POST(self):
        if urllib.parse.urlparse(self.path).path == "/probe-log":
            n = int(self.headers.get("Content-Length", 0))
            self._collect(self.rfile.read(n))
            self._send(200, "ok", ctype="text/plain")
            return
        self._proxy()

    def log_message(self, fmt, *args):
        pass


class TLSServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        if isinstance(exc, ssl.SSLError):
            line = f"[{ts}] TLS-FAIL {client_address[0]}:{client_address[1]} reason={getattr(exc, 'reason', None)} ({exc})"
        elif isinstance(exc, (ConnectionResetError, BrokenPipeError)):
            line = f"[{ts}] RESET {client_address[0]}:{client_address[1]}"
        else:
            line = f"[{ts}] ERR {client_address[0]}:{client_address[1]} {exc!r}"
        print(line, flush=True)
        with open(TLS_ERR, "a", encoding="utf-8") as f:
            f.write(line + "\n")


class PlainServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def run_http():
    srv = PlainServer(("0.0.0.0", HTTP_PORT), Handler)
    log(f"[HTTP] listening :{HTTP_PORT}")
    srv.serve_forever()


def run_https():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, KEY)
    ctx.set_ciphers("ALL:@SECLEVEL=0")
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    srv = TLSServer(("0.0.0.0", HTTPS_PORT), Handler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    log(f"[HTTPS] listening :{HTTPS_PORT} (chain {CERT})")
    srv.serve_forever()


if __name__ == "__main__":
    if not (os.path.exists(CERT) and os.path.exists(KEY)):
        print(f"missing cert/key: {CERT} / {KEY} (run mint_leaf.sh first)")
        sys.exit(1)
    threading.Thread(target=run_http, daemon=True).start()
    run_https()
