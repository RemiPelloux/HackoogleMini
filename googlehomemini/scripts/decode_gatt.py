#!/usr/bin/env python3
"""Decode hex-encoded gzip and text in existing BLE GATT JSON dumps.

Truncated gzip streams are expected in some captures. Corrupt, oversized and
ambiguous streams are reported separately rather than treated as truncation.
This utility works offline and never communicates with a device.
"""
import argparse
import json
import sys
import zlib
from pathlib import Path

MAX_INPUT_BYTES = 16 * 1024 * 1024
MAX_OUTPUT_BYTES = 64 * 1024


def hexes(obj, path="", acc=None):
    """Collect (path, bytes) for every hex-looking string in a nested structure."""
    if acc is None:
        acc = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            hexes(v, f"{path}.{k}" if path else str(k), acc)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            hexes(v, f"{path}[{i}]", acc)
    elif isinstance(obj, str):
        s = obj.strip()
        if len(s) >= 16 and len(s) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in s):
            acc.append((path, bytes.fromhex(s)))
    return acc


def inflate_bounded(raw, limit=MAX_OUTPUT_BYTES):
    """Return decoded bytes and a status; do not accept unvalidated corrupt data."""
    if limit < 1:
        raise ValueError("output limit must be positive")
    decoder = zlib.decompressobj(31)
    try:
        data = decoder.decompress(raw, limit + 1)
    except zlib.error:
        return b"", "corrupt"
    if len(data) > limit or decoder.unconsumed_tail:
        return b"", "output-limit"
    if decoder.unused_data:
        return b"", "trailing-data"
    return data, "complete" if decoder.eof else "truncated"


def inflate_partial(raw):
    """Backward-compatible helper returning bytes and a complete-stream flag."""
    data, state = inflate_bounded(raw)
    return data, state == "complete"


def safe_text(value, multiline=False):
    """Prevent capture data from injecting terminal control sequences."""
    return "".join(
        char if char.isprintable() or (multiline and char in "\n\t")
        else f"\\u{ord(char):04x}" if ord(char) <= 0xffff
        else f"\\U{ord(char):08x}"
        for char in value
    )


def read_dump(path, limit=MAX_INPUT_BYTES):
    with Path(path).open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(f"JSON dump exceeds {limit} byte input limit")
    return json.loads(raw)


def decode_dump(doc):
    """Render the existing evidence format; return nonzero on invalid gzip data."""
    seen = set()
    status = 0
    labels = {
        "complete": "complete",
        "truncated": "TRUNCATED (partial inflate, unverified)",
        "corrupt": "CORRUPT (invalid gzip)",
        "output-limit": "OUTPUT LIMIT (not displayed)",
        "trailing-data": "TRAILING DATA (not displayed)",
    }
    for path, raw in hexes(doc):
        if raw in seen:
            continue
        path = safe_text(path)
        if raw[:2] != b"\x1f\x8b":
            if raw and len(raw) >= 4:
                txt = raw.decode("utf-8", "replace")
                printable = sum(c.isprintable() for c in txt) / len(txt)
                if printable > 0.85:
                    seen.add(raw)
                    print(f"\n--- {path}  ({len(raw)}B plain) ---")
                    print("   ", safe_text(txt[:300]))
            continue
        seen.add(raw)
        out, state = inflate_bounded(raw)
        print(f"\n--- {path}  ({len(raw)}B gz -> {len(out)}B, {labels[state]}) ---")
        if state in {"complete", "truncated"}:
            print(safe_text(out.decode("utf-8", "replace")[:4000], multiline=True))
        else:
            status = 1
    return status


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dump", nargs="+", type=Path, help="Existing GATT JSON file(s)")
    args = parser.parse_args(argv)
    status = 0
    for dump in args.dump:
        print(f"\n########## {safe_text(str(dump))}")
        try:
            status |= decode_dump(read_dump(dump))
        except (OSError, ValueError, RecursionError) as exc:
            print(f"Invalid dump: {safe_text(str(exc))}", file=sys.stderr)
            status = 1
    return status


if __name__ == "__main__":
    sys.exit(main())
