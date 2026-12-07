"""Offline tests for both copies of the local voice agent's TTS transport."""
import http.client
import http.server
import importlib.util
import io
from pathlib import Path
import subprocess
import sys
import threading
import types
import unittest
from unittest.mock import patch
import wave

ROOT = Path(__file__).resolve().parents[1]
PATHS = [ROOT / "reconstruction/agent/tts.py",
         ROOT / "googlehomemini/reconstruction/agent/tts.py"]


def load(path):
    config = types.SimpleNamespace(PIPER_BINARY="piper", PIPER_MODEL="voice.onnx",
                                   TTS_CAST_URL_BASE="http://localhost:8765",
                                   TTS_SERVE_HOST="127.0.0.1", TTS_SERVE_PORT=0)
    spec = importlib.util.spec_from_file_location("test_tts", path)
    module = importlib.util.module_from_spec(spec)
    with patch.dict(sys.modules, {"config": config}):
        spec.loader.exec_module(module)
    return module


def wav(rate):
    out = io.BytesIO()
    with wave.open(out, "wb") as audio:
        audio.setparams((1, 2, rate, 0, "NONE", "not compressed"))
        audio.writeframes(b"\x00\x01" * 10)
    return out.getvalue()


class TtsTests(unittest.TestCase):
    def test_native_sample_rates(self):
        for path in PATHS:
            for rate in (16000, 22050, 24000):
                with self.subTest(path=path, rate=rate):
                    tts = load(path)
                    data = wav(rate)

                    def fake(args, **kwargs):
                        Path(args[-1]).write_bytes(data)
                        return subprocess.CompletedProcess(args, 0, b"", b"")

                    with patch.object(tts.subprocess, "run", side_effect=fake), patch.object(tts, "_ensure_server"):
                        url = tts.synthesise("Hello")
                    result = tts._files[url.rsplit("/", 1)[1]][1]
                    self.assertEqual(data, result)
                    with wave.open(io.BytesIO(result)) as audio:
                        self.assertEqual(audio.getframerate(), rate)

    def test_invalid_wav(self):
        for path in PATHS:
            tts = load(path)
            for data in (b"garbage", wav(16000)[:-2]):
                with self.subTest(path=path, data=data):
                    def fake(args, **kwargs):
                        Path(args[-1]).write_bytes(data)
                        return subprocess.CompletedProcess(args, 0, b"", b"")
                    with patch.object(tts.subprocess, "run", side_effect=fake):
                        with self.assertRaises(RuntimeError):
                            tts._synthesise_wav("hello")

    def test_empty_text(self):
        for path in PATHS:
            with self.assertRaises(ValueError):
                load(path)._synthesise_wav("  ")

    def test_cache_count_limit(self):
        for path in PATHS:
            tts = load(path)
            first = tts._store(b"first")
            for _ in range(tts._MAX_FILES):
                tts._store(b"next")
            self.assertNotIn(first, tts._files)
            self.assertEqual(len(tts._files), tts._MAX_FILES)

    def test_cache_byte_limit(self):
        for path in PATHS:
            tts = load(path)
            tts._MAX_BYTES = 8
            first = tts._store(b"12345")
            last = tts._store(b"67890")
            self.assertNotIn(first, tts._files)
            self.assertIn(last, tts._files)

    def test_cache_expiry(self):
        for path in PATHS:
            tts = load(path)
            with patch.object(tts.time, "monotonic", return_value=10):
                token = tts._store(b"hello")
            tts._prune(10 + tts._TTL)
            self.assertNotIn(token, tts._files)

    def test_http_transport(self):
        for path in PATHS:
            tts = load(path)
            data = wav(16000)
            token = tts._store(data)
            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), tts._Handler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                cases = [("GET", None, 200, data), ("HEAD", None, 200, b""),
                         ("GET", "bytes=0-3", 206, data[:4]),
                         ("GET", "bytes=-4", 206, data[-4:]),
                         ("GET", "bytes=4-", 206, data[4:]),
                         ("GET", "bytes=9999-", 416, b"")]
                for method, header, status, body in cases:
                    with self.subTest(path=path, method=method, header=header):
                        conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=3)
                        try:
                            conn.request(method, "/" + token, headers={"Range": header} if header else {})
                            response = conn.getresponse()
                            self.assertEqual(response.status, status)
                            self.assertEqual(response.read(), body)
                            if method == "HEAD":
                                self.assertEqual(int(response.getheader("Content-Length")), len(data))
                        finally:
                            conn.close()
            finally:
                server.shutdown()
                server.server_close()
                thread.join()


if __name__ == "__main__":
    unittest.main()
