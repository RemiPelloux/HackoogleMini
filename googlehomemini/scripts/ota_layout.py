#!/usr/bin/env python3
"""Read-only inventory of local OTA ZIP image formats; no extraction or flashing."""
import argparse
import json
from pathlib import Path
import struct
import sys
import tempfile
import zipfile
import zlib

from squashfs_adb import SquashFS

HEADER = struct.Struct('<5I6H8Q')
IMAGE_NAMES = {'boot.img', 'system.img', 'vendor.img', 'recovery.img', 'payload.bin'}
COMPRESSIONS = {1: 'gzip', 2: 'lzma', 3: 'lzo', 4: 'xz', 5: 'lz4', 6: 'zstd'}


def describe_image(header, size):
    """Recognize standard image headers. Never guess unknown vendor formats."""
    if header.startswith(b'hsqs'):
        if len(header) < HEADER.size:
            raise ValueError('Truncated SquashFS superblock')
        (_, inodes, _, block_size, _, compression, block_log, _, _, major,
         minor, _, used, *_) = HEADER.unpack_from(header)
        if (major != 4 or minor != 0 or not 12 <= block_log <= 20 or
                block_size != 1 << block_log or inodes < 1 or
                not HEADER.size <= used <= size):
            raise ValueError('Invalid or unsupported SquashFS superblock')
        return {'format': 'squashfs', 'version': f'{major}.{minor}',
                'compression': COMPRESSIONS.get(compression, 'unknown'),
                'block_size': block_size, 'filesystem_bytes': used,
                'inode_count': inodes}
    if header.startswith(b'ANDROID!'):
        if len(header) < 48:
            raise ValueError('Truncated Android boot image header')
        return {'format': 'android-boot'}
    if header.startswith(b'CrAU'):
        if len(header) < 20:
            raise ValueError('Truncated update_engine payload header')
        return {'format': 'update-engine-payload'}
    if header.startswith(b'\x3a\xff\x26\xed'):
        if len(header) < 28:
            raise ValueError('Truncated Android sparse image header')
        return {'format': 'android-sparse'}
    if len(header) >= 1082 and header[1080:1082] == b'\x53\xef':
        return {'format': 'ext-filesystem'}
    return {'format': 'unrecognized'}


def inspect(path, check_adb=False):
    """Inspect bounded header samples from explicitly named ZIP image members."""
    with zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
        names = [entry.filename for entry in entries]
        selected = [entry for entry in entries if entry.filename in IMAGE_NAMES]
        if len({entry.filename for entry in selected}) != len(selected):
            raise ValueError('Duplicate image member')
        direct = any(entry.filename != 'payload.bin' for entry in selected)
        payload = 'payload.bin' in names
        layout = ('mixed' if direct and payload else 'direct-images' if direct else
                  'update-engine' if payload else 'unrecognized')
        images = []
        for entry in sorted(selected, key=lambda item: item.filename):
            if entry.flag_bits & 1:
                raise ValueError(f'Encrypted image member: {entry.filename}')
            with archive.open(entry) as stream:
                header = stream.read(4096)
            try:
                details = describe_image(header, entry.file_size)
            except ValueError as exc:
                raise ValueError(f'{entry.filename}: {exc}') from exc
            images.append({'name': entry.filename, 'size': entry.file_size, **details})
        adb = None
        if check_adb:
            system = next((entry for entry in selected if entry.filename == 'system.img'), None)
            if system is None or system.file_size > 256 * 1024 * 1024:
                raise ValueError('ADB name check requires a system.img of at most 256 MiB')
            with archive.open(system) as source, tempfile.TemporaryFile() as image:
                copied = 0
                while chunk := source.read(1024 * 1024):
                    copied += len(chunk)
                    if copied > system.file_size:
                        raise ValueError('Image exceeds declared size')
                    image.write(chunk)
                if copied != system.file_size:
                    raise ValueError('Incomplete system image')
                adb = SquashFS(image).adb_presence()
        return {'schema_version': 1, 'archive_layout': layout,
                'images': images, 'member_count': len(entries),
                'adb_presence': adb,
                'payload_properties_present': 'payload_properties.txt' in names,
                'scope': 'header identification only; not a compatibility or trust verdict'}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', type=Path)
    parser.add_argument('--check-adb', action='store_true', help='Check standard ADB names in gzip SquashFS system.img')
    args = parser.parse_args(argv)
    try:
        report = inspect(args.archive, args.check_adb)
    except (OSError, ValueError, zipfile.BadZipFile, RuntimeError,
            NotImplementedError, EOFError, zlib.error) as exc:
        print(f'OTA layout inspection failed: {exc}', file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return int(report['archive_layout'] == 'unrecognized')


if __name__ == '__main__':
    sys.exit(main())
