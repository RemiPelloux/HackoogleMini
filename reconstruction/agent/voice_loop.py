"""Voice loop: wake, record, STT, LLM/MCP and an injectable speech output."""
import asyncio
import logging
import queue
import struct
import threading
import time
from typing import TYPE_CHECKING, Callable

from config import (MAX_RECORD_SEC, MIC_CHUNK, MIC_DEVICE, MIC_SAMPLE_RATE,
                    VAD_SILENCE_SEC)

if TYPE_CHECKING:
    from mcp_pool import MCPPool

log = logging.getLogger(__name__)
_VAD_ENERGY = 0.008


def _offer_audio(audio_q, chunk):
    """Never block the PortAudio callback; drop stale audio when overloaded."""
    try:
        audio_q.put_nowait(chunk)
    except queue.Full:
        try:
            audio_q.get_nowait()
        except queue.Empty:
            pass
        try:
            audio_q.put_nowait(chunk)
        except queue.Full:
            pass


def _drain_audio(audio_q):
    # Use public queue operations; don't mutate Queue's internals.
    for _ in range(audio_q.maxsize):
        try:
            audio_q.get_nowait()
        except queue.Empty:
            break


def _record_until_silence(audio_q: queue.Queue, stop_event: threading.Event) -> bytes:
    """Bound both PCM samples and wall time, even when the microphone stalls."""
    buf = bytearray()
    silence_limit = max(1, int(VAD_SILENCE_SEC * MIC_SAMPLE_RATE))
    max_samples = max(1, int(MAX_RECORD_SEC * MIC_SAMPLE_RATE))
    deadline = time.monotonic() + MAX_RECORD_SEC
    silent_samples = 0
    samples_read = 0
    while not stop_event.is_set() and samples_read < max_samples:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            chunk = audio_q.get(timeout=min(0.2, remaining))
        except queue.Empty:
            continue
        chunk = chunk[:min(len(chunk) // 2, max_samples - samples_read) * 2]
        count = len(chunk) // 2
        if not count:
            continue
        buf.extend(chunk)
        energy_sq = sum(sample * sample for sample, in struct.iter_unpack("<h", chunk)) / count
        if energy_sq < (_VAD_ENERGY * 32768) ** 2:
            silent_samples += count
        else:
            silent_samples = 0
        samples_read += count
        if silent_samples >= silence_limit:
            break
    return bytes(buf)


def _default_speak(text):
    import cast_out
    import tts
    cast_out.play(tts.synthesise(text))


async def run(pool: "MCPPool", speak: Callable[[str], None] = _default_speak) -> None:
    """Run the voice loop. The blocking speech callback owns playback."""
    import sounddevice as sd
    import llm as llm_mod
    import stt
    import wake as wake_mod

    audio_q: queue.Queue = queue.Queue(maxsize=200)
    stop_event = threading.Event()

    def mic_callback(indata, frames, time_info, status):
        _offer_audio(audio_q, bytes(indata))

    stream_kw = dict(samplerate=MIC_SAMPLE_RATE, channels=1, dtype="int16",
                     blocksize=MIC_CHUNK, callback=mic_callback)
    if MIC_DEVICE is not None:
        stream_kw["device"] = MIC_DEVICE

    log.info("Voice loop started — say the wake word to begin")
    try:
        with sd.RawInputStream(**stream_kw):
            while not stop_event.is_set():
                _drain_audio(audio_q)
                detected = await asyncio.to_thread(wake_mod.listen_for_wake, audio_q, stop_event)
                if not detected:
                    break
                # Keep queued audio following the wake word; clearing here clips speech.
                try:
                    pcm = await asyncio.to_thread(_record_until_silence, audio_q, stop_event)
                    if len(pcm) < 2 * MIC_SAMPLE_RATE // 4:
                        continue  # 0.25 seconds of 16-bit mono audio
                    t0 = time.monotonic()
                    text = await asyncio.to_thread(stt.transcribe, pcm, MIC_SAMPLE_RATE)
                    if not text:
                        continue
                    reply = await llm_mod.respond(text, pool)
                    if reply:
                        await asyncio.to_thread(speak, reply)
                        log.info("Utterance completed in %.1fs", time.monotonic() - t0)
                except Exception as exc:
                    log.error("Voice turn failed: %s", exc)
    finally:
        stop_event.set()
