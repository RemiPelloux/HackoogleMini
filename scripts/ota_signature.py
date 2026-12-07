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

CERT_PATH = "META-INF/com/android/otacert"
PEM = re.compile(rb"-----BEGIN CERTIFICATE-----\s+.*?-----END CERTIFICATE-----", re.S)
CHUNK = 1024 * 1024


def fingerprint(data):
    certs = PEM.findall(data)
    if len(certs) != 1:
        raise ValueError("Expected exactly one PEM certificate")
    der = ssl.PEM_cert_to_DER_cert(certs[0].decode("ascii"))
    return hashlib.sha256(der).hexdigest()


def verify(path, pinned_sha256=None):
    """Check signed bytes and included certificate; optionally pin signer SHA-256."""
    if pinned_sha256 is not None and not re.fullmatch(r"[0-9a-fA-F]{64}", pinned_sha256):
        raise ValueError("Expected a 64-character certificate SHA-256 pin")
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
        tail = stream.read()
        if tail[:4] != b"PK\x05\x06" or struct.unpack_from("<H", tail, 20)[0] != comment_size:
            raise ValueError("Invalid end-of-central-directory record")
        if b"PK\x05\x06" in tail[4:]:
            raise ValueError("Ambiguous end-of-central-directory record")
        signature = tail[len(tail) - sig_start:-6]
        (root / "signature.der").write_bytes(signature)
        with zipfile.ZipFile(stream) as archive:
            if archive.comment != tail[22:]:
                raise ValueError("ZIP comment does not match signature footer")
            matches = [entry for entry in archive.infolist() if entry.filename == CERT_PATH]
            if len(matches) != 1 or matches[0].file_size > 65536:
                raise ValueError("Missing, duplicate or oversized embedded certificate")
            embedded_pin = fingerprint(archive.read(matches[0]))
        signed_length = eocd + 20  # EOCD comment-length field is excluded.
        stream.seek(0)
        digest = hashlib.sha256()
        with (root / "signed.bin").open("wb") as output:
            remaining = signed_length
            while remaining:
                chunk = stream.read(min(CHUNK, remaining))
                if not chunk:
                    raise ValueError("Unexpected EOF in signed bytes")
                output.write(chunk)
                digest.update(chunk)
                remaining -= len(chunk)
        digest.update(tail[20:])
        result = subprocess.run([
            "openssl", "cms", "-verify", "-binary", "-inform", "DER",
            "-in", str(root / "signature.der"), "-content", str(root / "signed.bin"),
            "-noverify", "-signer", str(root / "signer.pem"), "-out", os.devnull,
        ], capture_output=True, timeout=120)
        if result.returncode != 0:
            raise ValueError("CMS signature verification failed")
        signer_pin = fingerprint((root / "signer.pem").read_bytes())
        if signer_pin != embedded_pin:
            raise ValueError("Verified signer differs from the embedded OTA certificate")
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
            "device_installability": "not assessed",
        }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--trusted-cert-sha256", help="Independently trusted signer certificate fingerprint")
    args = parser.parse_args(argv)
    try:
        report = verify(args.archive, args.trusted_cert_sha256)
    except (OSError, ValueError, zipfile.BadZipFile, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"OTA signature verification failed: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return 1 if report["trusted_pin_matches"] is False else 0


if __name__ == "__main__":
    sys.exit(main())
