#!/usr/bin/env python3
"""Verify an Android-style signed OTA ZIP without extracting or modifying it."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import struct
import subprocess
import sys
import tempfile
import zipfile
import zlib

CERT_PATH = "META-INF/com/android/otacert"
METADATA_PATH = "META-INF/com/android/metadata"
PEM = re.compile(rb"-----BEGIN CERTIFICATE-----\s+.*?-----END CERTIFICATE-----", re.S)
CHUNK = 1024 * 1024
MAX_METADATA = 65536
IDENTITY_KEYS = {"board", "build-version", "pre-device", "release-track",
                 "post-build", "post-timestamp", "build-type"}
EXPECTED_KEYS = {"board", "build-version", "pre-device", "release-track"}


def fingerprint(data):
    certs = PEM.findall(data)
    if len(certs) != 1:
        raise ValueError("Expected exactly one PEM certificate")
    der = ssl.PEM_cert_to_DER_cert(certs[0].decode("ascii"))
    return hashlib.sha256(der).hexdigest()


def read_small_member(archive, name, required=False):
    matches = [entry for entry in archive.infolist() if entry.filename == name]
    if not matches and not required:
        return None
    if len(matches) != 1 or matches[0].file_size > MAX_METADATA:
        raise ValueError(f"Missing, duplicate or oversized ZIP member: {name}")
    with archive.open(matches[0]) as entry:
        data = entry.read(MAX_METADATA + 1)
    if len(data) > MAX_METADATA or len(data) != matches[0].file_size:
        raise ValueError(f"Invalid size for ZIP member: {name}")
    return data


def parse_metadata(data):
    """Parse literal key/value metadata without accepting ambiguous duplicate keys."""
    values = {}
    for line in data.decode("utf-8").split("\n"):
        line = line.removesuffix("\r")
        if not line:
            continue
        key, separator, value = line.partition("=")
        if (not separator or not re.fullmatch(r"[a-zA-Z0-9_.-]+", key) or
                any(ord(char) < 32 or ord(char) == 127 for char in value)):
            raise ValueError("Malformed OTA metadata")
        if key in values:
            raise ValueError(f"Duplicate OTA metadata key: {key}")
        values[key] = value
    return values


def check_identity(metadata, expected):
    checks = {}
    for key, value in sorted(expected.items()):
        actual = metadata.get(key)
        matches = (value in actual.split("|") if key == "pre-device" and actual
                   else actual == value)
        checks[key] = {"expected": value, "actual": actual, "matches": matches}
    return checks


def verify(path, pinned_sha256=None, expected_identity=None):
    """Check signature, signer pin and optional identity claims on a verified snapshot."""
    if pinned_sha256 is not None and not re.fullmatch(r"[0-9a-fA-F]{64}", pinned_sha256):
        raise ValueError("Expected a 64-character certificate SHA-256 pin")
    expected = expected_identity or {}
    if any(key not in EXPECTED_KEYS or not isinstance(value, str) or not value
           for key, value in expected.items()):
        raise ValueError("Invalid expected OTA identity")
    with Path(path).open("rb") as stream, tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        size = stream.seek(0, os.SEEK_END)
        if size < 28:
            raise ValueError("Archive too short for signature footer")
        stream.seek(-6, os.SEEK_END)
        sig_start, marker, comment_size = struct.unpack("<H2sH", stream.read(6))
        if marker != b"\xff\xff" or not 6 < sig_start <= comment_size <= size - 22:
            raise ValueError("Invalid or missing OTA signature footer")
        eocd = size - 22 - comment_size
        stream.seek(eocd)
        tail = stream.read(22 + comment_size)
        if (len(tail) != 22 + comment_size or tail[:4] != b"PK\x05\x06" or
                struct.unpack_from("<H", tail, 20)[0] != comment_size):
            raise ValueError("Invalid end-of-central-directory record")
        if b"PK\x05\x06" in tail[4:]:
            raise ValueError("Ambiguous end-of-central-directory record")
        signature = tail[len(tail) - sig_start:-6]
        (root / "signature.der").write_bytes(signature)
        signed_length = eocd + 20  # EOCD comment-length field is excluded.
        stream.seek(0)
        digest = hashlib.sha256()
        snapshot = root / "signed.bin"
        with snapshot.open("wb") as output:
            remaining = signed_length
            while remaining:
                chunk = stream.read(min(CHUNK, remaining))
                if not chunk:
                    raise ValueError("Unexpected EOF in signed bytes")
                output.write(chunk)
                digest.update(chunk)
                remaining -= len(chunk)
        result = subprocess.run([
            "openssl", "cms", "-verify", "-binary", "-inform", "DER",
            "-in", str(root / "signature.der"), "-content", str(snapshot),
            "-noverify", "-signer", str(root / "signer.pem"), "-out", os.devnull,
        ], capture_output=True, timeout=120)
        if result.returncode != 0:
            raise ValueError("CMS signature verification failed")
        # Parse only the verified bytes, not a second read of the source archive.
        # Restore the ZIP comment on the private snapshot after CMS verification.
        with snapshot.open("ab") as output:
            output.write(tail[20:])
        digest.update(tail[20:])
        signer_pin = fingerprint((root / "signer.pem").read_bytes())
        with zipfile.ZipFile(snapshot) as archive:
            if archive.comment != tail[22:]:
                raise ValueError("ZIP comment does not match signature footer")
            embedded_pin = fingerprint(read_small_member(archive, CERT_PATH, required=True))
            if signer_pin != embedded_pin:
                raise ValueError("Verified signer differs from the embedded OTA certificate")
            metadata_bytes = read_small_member(archive, METADATA_PATH)
        metadata = {} if metadata_bytes is None else parse_metadata(metadata_bytes)
        checks = check_identity(metadata, expected)
        pin_matches = None if pinned_sha256 is None else signer_pin == pinned_sha256.lower()
        return {
            "archive_sha256": digest.hexdigest(),
            "archive_size": size,
            "signed_bytes": signed_length,
            "signature_valid": True,
            "signer_certificate_sha256": signer_pin,
            "embedded_certificate_matches": True,
            "trusted_pin_matches": pin_matches,
            "trust": ("not established" if pin_matches is None else
                      "matches supplied pin" if pin_matches else "pin mismatch"),
            "metadata_sha256": None if metadata_bytes is None else hashlib.sha256(metadata_bytes).hexdigest(),
            "signed_identity_claims": {key: metadata[key] for key in sorted(IDENTITY_KEYS & metadata.keys())},
            "identity_checks": checks,
            "identity_matches": all(check["matches"] for check in checks.values()) if checks else None,
            "device_installability": "not assessed",
        }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--trusted-cert-sha256", help="Independently trusted signer certificate fingerprint")
    parser.add_argument("--expected-board")
    parser.add_argument("--expected-build")
    parser.add_argument("--expected-device")
    parser.add_argument("--expected-channel")
    args = parser.parse_args(argv)
    expected = {key: value for key, value in {
        "board": args.expected_board, "build-version": args.expected_build,
        "pre-device": args.expected_device, "release-track": args.expected_channel,
    }.items() if value is not None}
    try:
        report = verify(args.archive, args.trusted_cert_sha256, expected)
    except (OSError, ValueError, zipfile.BadZipFile, RuntimeError, EOFError,
            struct.error, zlib.error, subprocess.SubprocessError) as exc:
        print(f"OTA signature verification failed: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return int(report["trusted_pin_matches"] is False or report["identity_matches"] is False)


if __name__ == "__main__":
    sys.exit(main())
