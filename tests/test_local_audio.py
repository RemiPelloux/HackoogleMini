"""Offline tests for local speaker transport and the voice-loop integration."""
import asyncio
import importlib.util
import os
from pathlib import Path
import queue
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
AGENTS = [ROOT / "reconstruction/agent", ROOT / "googlehomemini/reconstruction/agent"]


def load(agent, name):
    config = types.SimpleNamespace(PIPER_BINARY="piper", PIPER_MODEL="voice.onnx",
                                   MAX_RECORD_SEC=0.1, MIC_CHUNK=1280, MIC_DEVICE=None,
                                   MIC_SAMPLE_RATE=16000, VAD_SILENCE_SEC=0.01)
    spec = importlib.util.spec_from_file_location(name, agent / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    with patch.dict(sys.modules, {"config": config}):
        spec.loader.exec_module(module)
    return module


class LocalAudioTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.piper = self.root / "fake-piper"
        self.player = self.root / "fake-aplay"
        self.log = self.root / "played.txt"
        self.piper.write_text("#!/usr/bin/env python3\n"
                              "import sys, wave\n"
                              "text = sys.stdin.buffer.read()\n"
                              "assert text\n"
                              "with wave.open(sys.argv[-1], 'wb') as w:\n"
                              "    w.setparams((1, 2, 16000, 0, 'NONE', 'not compressed'))\n"
                              "    w.writeframes(b'\\x00\\x01' * 100)\n")
        self.player.write_text("#!/usr/bin/env python3\n"
                               "import os, sys, wave\n"
                               "from pathlib import Path\n"
                               "with wave.open(sys.argv[-1], 'rb') as w:\n"
                               "    assert w.getframerate() == 16000\n"
                               "    assert w.getnframes() == 100\n"
                               "Path(os.environ['PLAYBACK_LOG']).write_text(' '.join(sys.argv[1:-1]) + '\\n' + sys.argv[-1])\n")
        self.piper.chmod(0o755)
        self.player.chmod(0o755)

    def env(self):
        return {**os.environ, "PIPER_BIN": str(self.piper), "APLAY_BIN": str(self.player),
                "PLAYBACK_LOG": str(self.log), "ALSA_PLAYBACK_DEVICE": "hw:1,0"}

    def test_cli_local_audio_without_cast_dependencies(self):
        for agent in AGENTS:
            with self.subTest(agent=agent):
                result = subprocess.run([sys.executable, str(agent / "main.py"),
                                         "--audio-backend", "local", "--say", "Hello"],
                                        env=self.env(), capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                args, temporary = self.log.read_text().splitlines()
                self.assertEqual(args, "-q -D hw:1,0")
                self.assertFalse(Path(temporary).exists())

    def test_missing_player(self):
        for agent in AGENTS:
            mod = load(agent, "local_audio")
            mod.PIPER_BINARY = str(self.piper)
            with patch.dict(os.environ, {"APLAY_BIN": str(self.root / "missing")}):
                with self.assertRaisesRegex(RuntimeError, "unavailable"):
                    mod.speak("hello")

    def test_invalid_wav_no_playback(self):
        self.piper.write_text("#!/usr/bin/env python3\nimport sys\nfrom pathlib import Path\nPath(sys.argv[-1]).write_bytes(b'invalid')\n")
        for agent in AGENTS:
            mod = load(agent, "local_audio")
            mod.PIPER_BINARY = str(self.piper)
            with patch.dict(os.environ, self.env()):
                with self.assertRaisesRegex(RuntimeError, "invalid PCM"):
                    mod.speak("hello")
            self.assertFalse(self.log.exists())

    def test_empty_text_rejected(self):
        for agent in AGENTS:
            with self.assertRaises(ValueError):
                load(agent, "local_audio").speak("  ")

    def test_piper_failure(self):
        self.piper.write_text("#!/usr/bin/env python3\nimport sys\nprint('model failed', file=sys.stderr)\nsys.exit(7)\n")
        for agent in AGENTS:
            mod = load(agent, "local_audio")
            mod.PIPER_BINARY = str(self.piper)
            with self.assertRaisesRegex(RuntimeError, "exit 7.*model failed"):
                mod.speak("hello")


class VoiceLoopTests(unittest.IsolatedAsyncioTestCase):
    def test_queue_overflow_never_blocks_and_keeps_latest(self):
        for agent in AGENTS:
            mod = load(agent, "voice_loop")
            q = queue.Queue(maxsize=1)
            q.put_nowait(b"old")
            mod._offer_audio(q, b"new")
            self.assertEqual(q.get_nowait(), b"new")

    def test_recording_stall_is_bounded(self):
        for agent in AGENTS:
            mod = load(agent, "voice_loop")
            start = time.monotonic()
            self.assertEqual(mod._record_until_silence(queue.Queue(), threading.Event()), b"")
            self.assertLess(time.monotonic() - start, 0.5)

    def test_recording_max_samples(self):
        for agent in AGENTS:
            mod = load(agent, "voice_loop")
            q = queue.Queue()
            q.put(struct.pack("<h", 10000) * 4000)
            self.assertEqual(len(mod._record_until_silence(q, threading.Event())), 3200)

    def test_silence_and_stop(self):
        for agent in AGENTS:
            mod = load(agent, "voice_loop")
            q = queue.Queue()
            q.put(b"\0\0" * 160)
            q.put(b"\0\0" * 160)
            stop = threading.Event()
            self.assertEqual(len(mod._record_until_silence(q, stop)), 320)
            stop.set()
            self.assertEqual(mod._record_until_silence(q, stop), b"")

    async def test_full_turn_recovery_and_output_callback(self):
        for agent in AGENTS:
            mod = load(agent, "voice_loop")
            mod.MAX_RECORD_SEC = 0.4
            mod.VAD_SILENCE_SEC = 0.01
            turns = iter([True, True, False])
            heard = []
            spoken = []
            speech = struct.pack("<h", 10000) * 4000
            silence = b"\0\0" * 160

            def wake(q, stop):
                detected = next(turns)
                if detected:
                    q.put_nowait(speech)
                    q.put_nowait(silence)
                return detected

            def transcribe(pcm, rate):
                heard.append(pcm)
                self.assertEqual(rate, 16000)
                return "hello"

            async def respond(text, pool):
                self.assertEqual(text, "hello")
                return "hi"

            def speak(reply):
                spoken.append(reply)
                if len(spoken) == 1:
                    raise RuntimeError("simulated player failure")

            class Stream:
                def __init__(self, **kwargs):
                    self.kwargs = kwargs
                def __enter__(self):
                    return self
                def __exit__(self, *args):
                    pass

            modules = {"sounddevice": types.SimpleNamespace(RawInputStream=Stream),
                       "llm": types.SimpleNamespace(respond=respond),
                       "stt": types.SimpleNamespace(transcribe=transcribe),
                       "wake": types.SimpleNamespace(listen_for_wake=wake)}
            with patch.dict(sys.modules, modules):
                with self.assertLogs(mod.log, level="ERROR"):
                    await asyncio.wait_for(mod.run(object(), speak), timeout=3)
            self.assertEqual(heard, [speech + silence, speech + silence])
            self.assertEqual(spoken, ["hi", "hi"])


if __name__ == "__main__":
    unittest.main()
