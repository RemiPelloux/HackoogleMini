"""Synthetic directory metadata tests for the read-only ADB presence check."""
import io
import struct
import sys
from pathlib import Path
import tempfile
import unittest
import zipfile
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from squashfs_adb import SquashFS, SUPER
from ota_layout import inspect


def metadata(data, compress):
    if compress:
        encoded = zlib.compress(data)
        return struct.pack('<H', len(encoded)) + encoded
    return struct.pack('<H', 0x8000 | len(data)) + data


def directory(entries):
    result = struct.pack('<III', len(entries) - 1, 0, 1)
    for name, kind, offset in entries:
        result += struct.pack('<HhHH', offset, 0, kind, len(name) - 1) + name
    return result


def inode(directory_offset, size):
    return struct.pack('<4H2I', 1, 0o755, 0, 0, 0, 1) + struct.pack(
        '<IIHHI', 0, 2, size + 3, directory_offset, 1)


def image(*, compress=True, cycle=False, bad_name=False, missing=False):
    root_dir = directory([(b'bin', 1, 0 if cycle else 32)])
    names = [(b'adbd' if not missing else b'other', 2, 64),
             (b'adb', 3, 64), (b'adbd.bak', 2, 64)]
    if bad_name:
        names.append((b'bad/name', 2, 64))
    child_dir = directory(names)
    inodes = metadata(inode(0, len(root_dir)) + inode(len(root_dir), len(child_dir)), compress)
    dirs = metadata(root_dir + child_dir, compress)
    start = SUPER.size
    directory_start = start + len(inodes)
    used = directory_start + len(dirs)
    header = SUPER.pack(0x73717368, 5, 0, 4096, 0, 1, 12, 0, 1, 4, 0, 0,
                        used, used, 0xffffffffffffffff, start, directory_start, used, used)
    return header + inodes + dirs


class PresenceTests(unittest.TestCase):
    def test_compressed_and_uncompressed(self):
        for compressed in (True, False):
            with self.subTest(compressed=compressed):
                report = SquashFS(io.BytesIO(image(compress=compressed))).adb_presence()
                self.assertEqual(report['adbd_regular_entries'], 1)
                self.assertEqual(report['adb_symlink_entries'], 1)
                self.assertEqual(report['adb_regular_entries'], 0)
                self.assertEqual(report['directory_entries_examined'], 4)

    def test_not_present_and_exact_name_matching(self):
        report = SquashFS(io.BytesIO(image(missing=True))).adb_presence()
        self.assertEqual(report['adbd_regular_entries'], 0)
        self.assertEqual(report['adbd_symlink_entries'], 0)

    def test_cycle_rejected(self):
        with self.assertRaisesRegex(ValueError, 'Repeated directory'):
            SquashFS(io.BytesIO(image(cycle=True))).adb_presence()

    def test_invalid_directory_name(self):
        with self.assertRaisesRegex(ValueError, 'Invalid directory name'):
            SquashFS(io.BytesIO(image(bad_name=True))).adb_presence()

    def test_unsupported_compression(self):
        data = bytearray(image())
        struct.pack_into('<H', data, 20, 4)
        with self.assertRaisesRegex(ValueError, 'Unsupported'):
            SquashFS(io.BytesIO(data))

    def test_truncation(self):
        with self.assertRaisesRegex(ValueError, 'Unsupported'):
            SquashFS(io.BytesIO(image()[:-1]))

    def test_bad_metadata_header(self):
        data = bytearray(image())
        struct.pack_into('<H', data, SUPER.size, 0x7fff)
        with self.assertRaisesRegex(ValueError, 'Invalid metadata block size'):
            SquashFS(io.BytesIO(data)).adb_presence()

    def test_zip_integration(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'sample.zip'
            with zipfile.ZipFile(path, 'w') as archive:
                archive.writestr('system.img', image())
            original = path.read_bytes()
            self.assertIsNone(inspect(path)['adb_presence'])
            self.assertEqual(inspect(path, check_adb=True)['adb_presence']['adbd_regular_entries'], 1)
            self.assertEqual(path.read_bytes(), original)


if __name__ == '__main__':
    unittest.main()
