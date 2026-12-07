#!/usr/bin/env python3
"""Read-only ZIP firmware inventory and integrity report; never extracts or flashes."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import zipfile
import zlib


CHUNK = 1024 * 1024
OTA_NAME = re.compile(r"ota\.(\d+)\.(?:tz_)?([\w-]+)\.([\w-]+)\.([0-9a-fA-F]+)\.zip$")


def sha256(stream):
    digest = hashlib.sha256()
    for chunk in iter(lambda: stream.read(CHUNK), b""):
        digest.update(chunk)
    return digest.hexdigest()


def filename_claims(name):
    match = OTA_NAME.fullmatch(name)
    if not match:
        return None
    build, channel, board, label = match.groups()
    return dict(build=build, channel=channel, board=board, url_label=label)


def unsafe_name(name):
    return (name.startswith(("/", "\\")) or "\\" in name or
            ".." in PurePosixPath(name).parts or bool(re.match(r"^[A-Za-z]:", name)))


def inspect(path, *, expected_sha=None, board=None, build=None,
            verify=False, limit=1024 * CHUNK):
    path = Path(path)
    claims = filename_claims(path.name)
    issues = []
    with path.open("rb") as stream:
        digest = sha256(stream)
        size = stream.tell()
        stream.seek(0)
        if expected_sha and digest != expected_sha.lower():
            issues.append("SHA-256 mismatch")
        for key, expected in (("board", board), ("build", build)):
            if expected is not None and (not claims or claims[key] != expected):
                issues.append(f"Filename {key} claim missing or mismatched")
        entries = []
        total = 0
        verification = "not requested"
        with zipfile.ZipFile(stream) as archive:
            seen = set()
            for member in archive.infolist():
                name = member.filename
                if name in seen:
                    issues.append(f"Duplicate member: {name}")
                seen.add(name)
                if unsafe_name(name):
                    issues.append(f"Unsafe member name: {name}")
                if stat.S_ISLNK(member.external_attr >> 16):
                    issues.append(f"Symbolic link member: {name}")
                if member.flag_bits & 1:
                    issues.append(f"Encrypted member: {name}")
                total += member.file_size
                entries.append(dict(name=name, size=member.file_size,
                                    compressed_size=member.compress_size,
                                    crc32=f"{member.CRC:08x}"))
            if verify:
                if issues:
                    verification = "skipped: preflight failed"
                elif total > limit:
                    issues.append("Uncompressed size exceeds verification budget")
                    verification = "skipped: budget exceeded"
                else:
                    try:
                        remaining = limit
                        for member, record in zip(archive.infolist(), entries):
                            if member.is_dir():
                                continue
                            member_digest = hashlib.sha256()
                            count = 0
                            with archive.open(member) as entry:
                                while chunk := entry.read(CHUNK):
                                    count += len(chunk)
                                    remaining -= len(chunk)
                                    if remaining < 0:
                                        raise ValueError("Verification budget exceeded")
                                    member_digest.update(chunk)
                            if count != member.file_size:
                                raise ValueError(f"Member size mismatch: {member.filename}")
                            record["sha256"] = member_digest.hexdigest()
                        verification = "passed"
                    except (zipfile.BadZipFile, RuntimeError, NotImplementedError,
                            ValueError, OSError, EOFError, zlib.error) as exc:
                        issues.append(f"Member verification failed: {exc}")
                        verification = "failed"
    return dict(schema_version=1, filename=path.name, size=size, sha256=digest,
                filename_claims=claims, entries=entries, total_uncompressed=total,
                member_verification=verification, issues=issues,
                authenticity="not verified; filename claims and ZIP integrity are not signatures")



def compare_reports(current, reference):
    """Compare reported digests; the reference is a claim, not a trust anchor."""
    def index(report):
        if not isinstance(report, dict) or report.get("schema_version") != 1:
            raise ValueError("Unsupported manifest schema")
        if report.get("member_verification") != "passed" or report.get("issues") != []:
            raise ValueError("Comparison requires two reports with successful member verification")
        digest = report.get("sha256")
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("Invalid archive digest")
        entries = report.get("entries")
        if not isinstance(entries, list):
            raise ValueError("Missing member inventory")
        hashes = {}
        seen = set()
        for entry in entries:
            if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
                raise ValueError("Invalid member entry")
            name = entry["name"]
            if unsafe_name(name) or name in seen:
                raise ValueError("Unsafe or duplicate member in report")
            seen.add(name)
            if name.endswith("/"):
                continue
            checksum = entry.get("sha256")
            if not isinstance(checksum, str) or not re.fullmatch(r"[0-9a-f]{64}", checksum):
                raise ValueError(f"Missing or invalid member digest: {name}")
            hashes[name] = checksum
        return digest, hashes

    actual_digest, actual = index(current)
    ref_digest, expected = index(reference)
    added = sorted(actual.keys() - expected.keys())
    removed = sorted(expected.keys() - actual.keys())
    changed = sorted(name for name in actual.keys() & expected.keys()
                     if actual[name] != expected[name])
    same_members = not (added or removed or changed)
    return dict(archive_sha256_matches=actual_digest == ref_digest,
                member_contents_match=same_members, added=added, removed=removed,
                changed=changed, unchanged_count=len(actual.keys() & expected.keys()) - len(changed),
                reference_authenticity="not established; reference report is externally supplied")

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--expected-sha256", type=str)
    parser.add_argument("--board", help="Expected board claim in original filename")
    parser.add_argument("--build", help="Expected build claim in original filename")
    parser.add_argument("--verify", action="store_true", help="Read members to check ZIP CRCs")
    parser.add_argument("--compare-report", type=Path, help="Compare with a prior verified JSON report")
    parser.add_argument("--max-mib", type=int, default=1024, help="Verification budget in MiB")
    args = parser.parse_args(argv)
    if args.max_mib <= 0:
        parser.error("--max-mib must be positive")
    if args.expected_sha256 and not re.fullmatch(r"[0-9a-fA-F]{64}", args.expected_sha256):
        parser.error("--expected-sha256 must contain 64 hexadecimal characters")
    try:
        report = inspect(args.archive, expected_sha=args.expected_sha256,
                         board=args.board, build=args.build, verify=args.verify or args.compare_report is not None,
                         limit=args.max_mib * CHUNK)
        if args.compare_report and not report["issues"]:
            with args.compare_report.open(encoding="utf-8") as reference:
                report["comparison"] = compare_reports(report, json.load(reference))
            if not report["comparison"]["archive_sha256_matches"]:
                report["issues"].append("Archive digest differs from reference report")
            if not report["comparison"]["member_contents_match"]:
                report["issues"].append("Member contents differ from reference report")
    except (OSError, zipfile.BadZipFile, ValueError) as exc:
        print(f"Firmware inspection failed: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return int(bool(report["issues"]))


if __name__ == "__main__":
    sys.exit(main())
