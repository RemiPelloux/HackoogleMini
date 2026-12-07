"""Exercise format detection with synthetic images; no vendor binaries required."""
from contextlib import redirect_stdout, redirect_stderr
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import subprocess
import sys
import shutil
import unittest
import warnings
import zipfile

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('ota_layout', ROOT / 'scripts/ota_layout.py')
layout = importlib.util.module_from_spec(spec)
sys.path.insert(0, str(ROOT / 'scripts'))
spec.loader.exec_module(layout)


def squashfs(**overrides):
    values = {'magic': 0x73717368, 'inodes': 5, 'time': 0, 'block_size': 4096,
              'fragments': 0, 'compression': 4, 'block_log': 12, 'flags': 0,
              'ids': 1, 'major': 4, 'minor': 0, 'root': 0, 'used': 128,
              'id_table': 0, 'xattr_table': 0, 'inode_table': 0,
              'directory_table': 0, 'fragment_table': 0, 'lookup_table': 0}
    values.update(overrides)
    return layout.HEADER.pack(*values.values()).ljust(128, b'\0')


class LayoutTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / 'firmware.zip'

    def make_zip(self, images):
        with zipfile.ZipFile(self.path, 'w') as archive:
            for name, data in images:
                archive.writestr(name, data)

    def test_direct_layout_and_unchanged_archive(self):
        self.make_zip([('system.img', squashfs()), ('boot.img', b'unknown'),
                       ('META-INF/metadata', b'not an image')])
        before = hashlib.sha256(self.path.read_bytes()).digest()
        report = layout.inspect(self.path)
        self.assertEqual(report['archive_layout'], 'direct-images')
        self.assertEqual(report['member_count'], 3)
        self.assertEqual(report['images'][0]['format'], 'unrecognized')
        self.assertEqual(report['images'][1]['format'], 'squashfs')
        self.assertEqual(report['images'][1]['compression'], 'xz')
        self.assertEqual(hashlib.sha256(self.path.read_bytes()).digest(), before)

    def test_payload_layout(self):
        self.make_zip([('payload.bin', b'CrAU' + bytes(20)),
                       ('payload_properties.txt', b'FILE_SIZE=24')])
        report = layout.inspect(self.path)
        self.assertEqual(report['archive_layout'], 'update-engine')
        self.assertTrue(report['payload_properties_present'])
        self.assertEqual(report['images'][0]['format'], 'update-engine-payload')

    def test_mixed_layout(self):
        self.make_zip([('payload.bin', b'CrAU' + bytes(20)), ('system.img', squashfs())])
        self.assertEqual(layout.inspect(self.path)['archive_layout'], 'mixed')

    def test_android_boot_header(self):
        self.assertEqual(layout.describe_image(b'ANDROID!' + bytes(64), 72)['format'], 'android-boot')

    def test_sparse_and_ext_headers(self):
        sparse = b'\x3a\xff\x26\xed' + bytes(24)
        self.assertEqual(layout.describe_image(sparse, len(sparse))['format'], 'android-sparse')
        ext = bytes(1080) + b'\x53\xef'
        self.assertEqual(layout.describe_image(ext, len(ext))['format'], 'ext-filesystem')

    def test_truncated_known_headers(self):
        for header in (b'hsqs', b'ANDROID!', b'CrAU', b'\x3a\xff\x26\xed'):
            with self.subTest(header=header), self.assertRaisesRegex(ValueError, 'Truncated'):
                layout.describe_image(header, len(header))

    def test_invalid_squashfs(self):
        for overrides in ({'used': 129}, {'block_log': 31}, {'block_size': 8192}, {'major': 3}, {'inodes': 0}):
            with self.subTest(overrides=overrides), self.assertRaisesRegex(ValueError, 'Invalid'):
                layout.describe_image(squashfs(**overrides), 128)

    def test_duplicate_member_rejected(self):
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', UserWarning)
            self.make_zip([('system.img', squashfs()), ('system.img', squashfs())])
        with self.assertRaisesRegex(ValueError, 'Duplicate'):
            layout.inspect(self.path)

    def test_unrecognized_and_malformed_exit_codes(self):
        self.make_zip([('nested/system.img', squashfs())])
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(layout.main([str(self.path)]), 1)
        self.assertEqual(json.loads(output.getvalue())['images'], [])
        self.path.write_bytes(b'not a zip')
        with redirect_stderr(io.StringIO()):
            self.assertEqual(layout.main([str(self.path)]), 2)

    def test_pipeline_routes_zip_without_rea(self):
        self.make_zip([('system.img', squashfs())])
        renamed = self.path.with_suffix('.bin')
        shutil.copyfile(self.path, renamed)
        invalid = self.path.with_name('invalid.ZIP')
        invalid.write_bytes(b'not a zip')
        for folder in (ROOT, ROOT / 'googlehomemini'):
            with tempfile.TemporaryDirectory() as directory:
                scripts = Path(directory) / 'scripts'
                scripts.mkdir()
                for filename in ('fw-analyze.sh', 'ota_layout.py', 'squashfs_adb.py'):
                    shutil.copyfile(folder / 'scripts' / filename, scripts / filename)
                (scripts / 'rea-env.sh').write_text('exit 99\n')
                for archive in (self.path, renamed, invalid):
                    with self.subTest(folder=folder, archive=archive):
                        result = subprocess.run(['bash', str(scripts / 'fw-analyze.sh'), str(archive)],
                                                capture_output=True, text=True, timeout=5)
                        if archive == invalid:
                            self.assertEqual(result.returncode, 2, result.stderr)
                        else:
                            self.assertEqual(result.returncode, 0, result.stderr)
                            self.assertEqual(json.loads(result.stdout)['archive_layout'], 'direct-images')

    def test_corrupt_header_member(self):
        self.make_zip([('system.img', squashfs())])
        self.path.write_bytes(self.path.read_bytes().replace(b'hsqs', b'bad!'))
        with redirect_stderr(io.StringIO()):
            self.assertEqual(layout.main([str(self.path)]), 2)


if __name__ == '__main__':
    unittest.main()
