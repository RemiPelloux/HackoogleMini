"""Text-to-speech via Piper, served over HTTP for the Cast device to pull."""
import http.server
import io
import logging
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time
import uuid
import wave

from config import (PIPER_BINARY, PIPER_MODEL, TTS_CAST_URL_BASE,
                    TTS_SERVE_HOST, TTS_SERVE_PORT)

log = logging.getLogger(__name__)
_MAX_BYTES = 32 * 1024 * 1024
_MAX_FILES = 10
_TTL = 300
_files: dict[str, tuple[float, bytes]] = {}
_lock = threading.Lock()
_server_lock = threading.Lock()
_server_started = False


def _prune(now):
    for token, (created, _) in list(_files.items()):
        if now - created >= _TTL:
            del _files[token]


def _store(data):
    token = uuid.uuid4().hex
    with _lock:
        now = time.monotonic()
        _prune(now)
        _files[token] = (now, data)
        while len(_files) > _MAX_FILES or sum(len(v[1]) for v in _files.values()) > _MAX_BYTES:
            del _files[next(iter(_files))]
    return token


def _range(value, size):
    match = re.fullmatch(r"bytes=([0-9]{0,20})-([0-9]{0,20})", value)
    if not match or not any(match.groups()):
        raise ValueError("unsupported range")
    start, end = match.groups()
    if not start:
        count = int(end)
        if count == 0:
            raise ValueError("empty suffix")
        return max(0, size - count), size - 1
    first = int(start)
    last = min(int(end), size - 1) if end else size - 1
    if first > last:
        raise ValueError("unsatisfiable range")
    return first, last


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self._serve(True)

    def do_HEAD(self):
        self._serve(False)

    def _serve(self, body):
        token = self.path.split("?", 1)[0].lstrip("/")
        with _lock:
            _prune(time.monotonic())
            entry = _files.get(token)
        if entry is None:
            self.send_error(404)
            return
        data = entry[1]
        size = len(data)
        first, last = 0, size - 1
        status = 200
        range_header = self.headers.get("Range") if body else None
        if range_header is not None:
            try:
                first, last = _range(range_header, size)
            except ValueError:
                self.send_response(416)
                self.send_header("Content-Range", f"bytes */{size}")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            status = 206
        self.send_response(status)
        self.send_header("Content-Type", "audio/wav")
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(last - first + 1))
        if status == 206:
            self.send_header("Content-Range", f"bytes {first}-{last}/{size}")
        self.end_headers()
        if body:
            self.wfile.write(data[first:last + 1])

    def log_message(self, *_):
        pass  # Do not log audio access tokens.


def _start_server():
    srv = http.server.ThreadingHTTPServer((TTS_SERVE_HOST, TTS_SERVE_PORT), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    log.info("TTS HTTP server on :%d", srv.server_port)


def _ensure_server():
    global _server_started
    with _server_lock:
        if not _server_started:
            _start_server()
            _server_started = True


def _synthesise_wav(text):
    if not text.strip():
        raise ValueError("TTS text must not be empty")
    with tempfile.TemporaryDirectory(prefix="piper-") as directory:
        path = Path(directory) / "speech.wav"
        proc = subprocess.run(
            [PIPER_BINARY, "--model", PIPER_MODEL, "--output_file", str(path)],
            input=text.encode("utf-8"), capture_output=True, timeout=30,
        )
        if proc.returncode:
            raise RuntimeError(f"piper failed: {proc.stderr.decode(errors='replace')[:200]}")
        if not path.is_file() or path.stat().st_size > _MAX_BYTES:
            raise RuntimeError("Piper output missing or too large")
        data = path.read_bytes()
    try:
        with wave.open(io.BytesIO(data), "rb") as audio:
            expected = audio.getnframes() * audio.getnchannels() * audio.getsampwidth()
            if not expected or len(audio.readframes(audio.getnframes())) != expected:
                raise ValueError("empty or truncated PCM")
    except (wave.Error, EOFError, ValueError) as exc:
        raise RuntimeError("Piper produced invalid WAV audio") from exc
    return data


def synthesise(text: str) -> str:
    """Synthesise with Piper, retaining its native WAV format and sample rate."""
    data = _synthesise_wav(text)
    _ensure_server()
    token = _store(data)
    return f"{TTS_CAST_URL_BASE.rstrip('/')}/{token}"
