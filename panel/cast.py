"""Minimal Cast v2 (port 8009) client for Google Home Mini — stdlib only."""
import socket
import ssl
import struct
import json
import time

NS_CONN = "urn:x-cast:com.google.cast.tp.connection"
NS_RECV = "urn:x-cast:com.google.cast.receiver"
NS_MEDIA = "urn:x-cast:com.google.cast.media"
NS_HB = "urn:x-cast:com.google.cast.tp.heartbeat"


def _varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _fld(num, wt, payload):
    return _varint((num << 3) | wt) + payload


def _s(x):
    b = x.encode("utf-8")
    return _varint(len(b)) + b


def _cm(src, dst, ns, payload):
    return (_fld(1, 0, _varint(0)) + _fld(2, 2, _s(src)) + _fld(3, 2, _s(dst))
            + _fld(4, 2, _s(ns)) + _fld(5, 0, _varint(0)) + _fld(6, 2, _s(payload)))


def _read_varint(buf, i):
    r = 0
    shift = 0
    while True:
        b = buf[i]
        i += 1
        r |= (b & 0x7F) << shift
        if not b & 0x80:
            return r, i
        shift += 7


def _decode(buf):
    """Decode CastMessage -> dict."""
    out = {}
    i = 0
    while i < len(buf):
        tag, i = _read_varint(buf, i)
        num, wt = tag >> 3, tag & 7
        if wt == 0:
            v, i = _read_varint(buf, i)
            out[num] = v
        elif wt == 2:
            ln, i = _read_varint(buf, i)
            out[num] = buf[i:i + ln]
            i += ln
        elif wt == 5:
            out[num] = buf[i:i + 4]
            i += 4
        elif wt == 1:
            out[num] = buf[i:i + 8]
            i += 8
        else:
            break
    res = {}
    if 2 in out:
        res["src"] = out[2].decode("utf-8", "replace")
    if 3 in out:
        res["dst"] = out[3].decode("utf-8", "replace")
    if 4 in out:
        res["ns"] = out[4].decode("utf-8", "replace")
    if 6 in out:
        try:
            res["json"] = json.loads(out[6].decode("utf-8", "replace"))
        except Exception:
            pass
    return res


class CastDevice:
    def __init__(self, host, port=8009, timeout=4.0):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.sock = None
        self._rid = 0
        self.recv = []

    # --- transport ---
    def open(self):
        if self.sock is not None:
            return
        s = socket.create_connection((self.host, self.port), timeout=self.timeout)
        ctx = ssl._create_unverified_context()
        self.sock = ctx.wrap_socket(s, server_hostname=self.host)
        self.sock.settimeout(0.6)
        self._send_raw("sender-0", "receiver-0", NS_CONN, {"type": "CONNECT"})

    def close(self):
        try:
            if self.sock:
                try:
                    self._send_raw("sender-0", "receiver-0", NS_CONN, {"type": "CLOSE"})
                except Exception:
                    pass
                self.sock.close()
        except Exception:
            pass
        self.sock = None

    def __enter__(self):
        self.open()
        return self

    def __exit__(self, *a):
        self.close()

    def _next_rid(self):
        self._rid += 1
        return 7000 + self._rid

    def _send_raw(self, src, dst, ns, obj):
        m = _cm(src, dst, ns, json.dumps(obj))
        self.sock.sendall(struct.pack(">I", len(m)) + m)

    def _read_exact(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("eof")
            buf += chunk
        return buf

    def pump(self, timeout=1.0):
        """Read all messages for `timeout` seconds, return list of frames."""
        frames = list(self.recv)
        self.recv = []
        deadline = time.time() + timeout
        while time.time() < deadline:
            self.sock.settimeout(max(0.05, deadline - time.time()))
            try:
                hdr = self._read_exact(4)
            except (socket.timeout, TimeoutError):
                break
            except ConnectionError:
                break
            ln = struct.unpack(">I", hdr)[0]
            if ln > 2_000_000:
                break
            try:
                body = self._read_exact(ln)
            except Exception:
                break
            frames.append(_decode(body))
        return frames

    @staticmethod
    def _receiver_status(frames):
        for f in reversed(frames):
            j = f.get("json") or {}
            if j.get("type") == "RECEIVER_STATUS":
                return j.get("status", {}).get("applications", [])
        return None

    @staticmethod
    def _media_status(frames):
        for f in reversed(frames):
            j = f.get("json") or {}
            if j.get("type") == "MEDIA_STATUS":
                return j.get("status", [])
        return None

    # --- public API ---
    def status(self, wait=1.0):
        """Return dict: apps=[{appId,displayName,sessionId,transportId,names}], volume."""
        self.open()
        self._send_raw("sender-0", "receiver-0", NS_RECV, {"type": "GET_STATUS", "requestId": self._next_rid()})
        frames = self.pump(wait)
        apps = None
        vol = None
        for f in frames:
            j = f.get("json") or {}
            if j.get("type") == "RECEIVER_STATUS":
                st = j.get("status", {})
                apps = st.get("applications", [])
                vol = st.get("volume", {}).get("level")
        if apps is None:
            apps = []
        return {"apps": apps, "volume": vol}

    def launch(self, app_id):
        self.open()
        rid = self._next_rid()
        self._send_raw("sender-0", "receiver-0", NS_RECV,
                       {"type": "LAUNCH", "appId": app_id, "requestId": rid})
        frames = self.pump(1.5)
        for f in frames:
            j = f.get("json") or {}
            if j.get("type") == "LAUNCH_ERROR":
                raise RuntimeError("launch error: %s" % j.get("reason"))
        apps = self._receiver_status(frames)
        return apps

    def stop(self, session_id=None):
        self.open()
        self._send_raw("sender-0", "receiver-0", NS_RECV,
                       {"type": "STOP", "sessionId": session_id, "requestId": self._next_rid()})
        return self.pump(1.0)

    def set_volume(self, level):
        level = max(0.0, min(1.0, float(level)))
        self.open()
        self._send_raw("sender-0", "receiver-0", NS_RECV,
                       {"type": "SET_VOLUME", "volume": {"level": level}, "requestId": self._next_rid()})
        self.pump(0.8)
        return level

    def _app_transport(self, app_id, wait=8.0):
        """Ensure app is running, return (transportId, sessionId)."""
        deadline = time.time() + wait
        st = self.status(0.8)
        app = next((a for a in st["apps"] if a.get("appId") == app_id), None)
        if app is None:
            apps = self.launch(app_id) or []
            app = next((a for a in apps if a.get("appId") == app_id), None)
            while app is None and time.time() < deadline:
                time.sleep(0.6)
                st = self.status(0.6)
                app = next((a for a in st["apps"] if a.get("appId") == app_id), None)
        if app is None:
            raise RuntimeError("app %s did not start" % app_id)
        return app.get("transportId") or app_id, app.get("sessionId", "")

    def load_media(self, app_id, url, content_type="audio/mpeg", title="", autoplay=True, wait=2.0):
        tid, sid = self._app_transport(app_id)
        self._send_raw("sender-0", tid, NS_CONN, {"type": "CONNECT"})
        rid = self._next_rid()
        msg = {
            "type": "LOAD",
            "requestId": rid,
            "sessionId": sid,
            "media": {
                "contentId": url,
                "contentType": content_type,
                "streamType": "BUFFERED",
                "metadata": {"metadataType": 0, "title": title or "speaker-panel"},
            },
            "autoplay": bool(autoplay),
            "currentTime": 0,
        }
        self._send_raw("sender-0", tid, NS_MEDIA, msg)
        frames = self.pump(wait)
        for f in frames:
            j = f.get("json") or {}
            if j.get("type") in ("LOAD_FAILED", "LOAD_CANCELLED", "INVALID_REQUEST"):
                raise RuntimeError("load error: %s" % j)
            if j.get("type") == "MEDIA_STATUS":
                st = j.get("status") or []
                if st and st[0].get("playerState") in ("PLAYING", "BUFFERING", "PAUSED"):
                    return {"ok": True, "playerState": st[0].get("playerState")}
        return {"ok": True, "playerState": "unknown"}
