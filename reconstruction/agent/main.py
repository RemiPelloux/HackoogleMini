#!/usr/bin/env python3
"""Run the voice agent with Cast or standard local Linux audio output."""
import argparse
import asyncio
import logging
import sys

from config import LOG_LEVEL

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL.upper(), logging.INFO),
    format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
)
log = logging.getLogger(__name__)


def _cast_speak(text):
    import cast_out
    import tts
    cast_out.play(tts.synthesise(text))


async def _main(args: argparse.Namespace) -> int:
    if args.list_cast:
        import cast_out
        devices = await asyncio.to_thread(cast_out.list_devices)
        if not devices:
            print("No Cast devices found on the LAN.")
            return 1
        for d in devices:
            print(f"{d['name']:30s} {d['host']}  model={d['model']}")
        return 0

    if args.audio_backend == "local":
        from local_audio import speak
    else:
        speak = _cast_speak

    if args.say is not None:
        await asyncio.to_thread(speak, args.say)
        if args.audio_backend == "cast":
            await asyncio.sleep(10)  # Preserve existing Cast one-shot behavior.
        return 0

    from mcp_pool import MCPPool
    from voice_loop import run

    pool = MCPPool()
    await pool.start()
    log.info("MCP pool ready (%d tools)", len(pool.tool_schemas()))
    await run(pool, speak=speak)
    return 0


def main():
    ap = argparse.ArgumentParser(description="Local LLM voice agent")
    group = ap.add_mutually_exclusive_group()
    group.add_argument("--list-cast", action="store_true", help="List Cast devices and exit")
    group.add_argument("--say", metavar="TEXT", help="Synthesize and play text, then exit")
    ap.add_argument("--audio-backend", choices=("cast", "local"), default="cast",
                    help="Cast speaker (default) or ALSA audio output on this Linux host")
    args = ap.parse_args()
    try:
        return asyncio.run(_main(args))
    except KeyboardInterrupt:
        log.info("Stopped.")
        return 130
    except (RuntimeError, ValueError) as exc:
        log.error("%s", exc)
        return 1


if __name__ == "__main__":
    sys.exit(main())
