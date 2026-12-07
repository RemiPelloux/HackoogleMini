"""Play Piper speech through standard ALSA on an owner-controlled Linux host."""
import os
from pathlib import Path
import subprocess
import tempfile
import wave

from config import PIPER_BINARY, PIPER_MODEL

MAX_WAV_BYTES = 32 * 1024 * 1024


def _run(args, *, timeout, input_data=None):
    try:
        result = subprocess.run(args, input=input_data, capture_output=True,
                                timeout=timeout, check=False)
    except FileNotFoundError as exc:
        raise RuntimeError(f"Audio executable unavailable: {args[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"Audio executable timed out: {args[0]}") from exc
    if result.returncode:
        detail = result.stderr.decode("utf-8", errors="replace")[:200].strip()
        raise RuntimeError(f"{args[0]} failed (exit {result.returncode}): {detail}")


def _validate_wav(path):
    if not path.is_file() or path.stat().st_size > MAX_WAV_BYTES:
        raise RuntimeError("Piper WAV output missing or too large")
    try:
        with wave.open(str(path), "rb") as audio:
            frames = audio.getnframes()
            frame_size = audio.getnchannels() * audio.getsampwidth()
            if not frames or frames * frame_size > MAX_WAV_BYTES:
                raise ValueError("empty or oversized audio")
            if len(audio.readframes(frames)) != frames * frame_size:
                raise ValueError("truncated audio")
    except (wave.Error, EOFError, ValueError) as exc:
        raise RuntimeError("Piper produced invalid PCM WAV audio") from exc


def speak(text: str) -> None:
    """Synthesize and play native WAV audio; return only after playback completes."""
    if not text.strip():
        raise ValueError("Text to speak must not be empty")
    with tempfile.TemporaryDirectory(prefix="hm-audio-") as directory:
        path = Path(directory) / "speech.wav"
        _run([PIPER_BINARY, "--model", PIPER_MODEL, "--output_file", str(path)],
             timeout=30, input_data=text.encode("utf-8"))
        _validate_wav(path)
        player = [os.getenv("APLAY_BIN", "aplay"), "-q"]
        device = os.getenv("ALSA_PLAYBACK_DEVICE")
        if device:
            player.extend(["-D", device])
        _run(player + [str(path)], timeout=180)
