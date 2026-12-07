import hashlib
import importlib.util
import io
import json
from pathlib import Path
import stat
import tempfile
import unittest
import warnings
import zipfile
from contextlib import redirect_stdout, redirect_stderr

spec = importlib.util.spec_from_file_location(
    "firmware_manifest", Path(__file__).resolve().parents[1] / "scripts/firmware_manifest.py")
fm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fm)


class ManifestTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "ota.123.tz_stable-channel.example-b4.abc123.zip"
        with zipfile.ZipFile(self.path, "w") as z:
            z.writestr("image.bin", b"test firmware data")

    def test_read_only_and_digest(self):
        original = self.path.read_bytes()
        report = fm.inspect(self.path, verify=True)
        self.assertEqual(report["sha256"], hashlib.sha256(original).hexdigest())
        self.assertEqual(report["member_verification"], "passed")
        self.assertEqual(report["issues"], [])
        self.assertEqual(self.path.read_bytes(), original)
        self.assertIn("not verified", report["authenticity"])

    def test_filename_claims(self):
        report = fm.inspect(self.path, board="example-b4", build="123")
        self.assertEqual(report["filename_claims"]["channel"], "stable-channel")
        self.assertEqual(report["issues"], [])
        self.assertEqual(len(fm.inspect(self.path, board="wrong", build="456")["issues"]), 2)

    def test_digest_mismatch(self):
        self.assertIn("SHA-256 mismatch", fm.inspect(self.path, expected_sha="0" * 64)["issues"])

    def test_budget(self):
        report = fm.inspect(self.path, verify=True, limit=1)
        self.assertIn("budget exceeded", report["member_verification"])

    def test_unsafe_names(self):
        with zipfile.ZipFile(self.path, "a") as z:
            z.writestr("../outside", b"bad")
            z.writestr("/absolute", b"bad")
            z.writestr("C:\\drive", b"bad")
        self.assertEqual(len(fm.inspect(self.path)["issues"]), 3)

    def test_duplicate_and_symlink(self):
        with zipfile.ZipFile(self.path, "a") as z, warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            z.writestr("image.bin", b"other")
            link = zipfile.ZipInfo("link")
            link.create_system = 3
            link.external_attr = (stat.S_IFLNK | 0o777) << 16
            z.writestr(link, "image.bin")
        self.assertEqual(len(fm.inspect(self.path)["issues"]), 2)

    def test_corrupt_member(self):
        data = self.path.read_bytes().replace(b"test firmware data", b"TEST firmware data")
        self.path.write_bytes(data)
        report = fm.inspect(self.path, verify=True)
        self.assertEqual(report["member_verification"], "failed")
        self.assertTrue(report["issues"])

    def test_cli_status_and_json(self):
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(fm.main([str(self.path), "--verify"]), 0)
        self.assertEqual(json.loads(output.getvalue())["member_verification"], "passed")
        with redirect_stdout(io.StringIO()):
            self.assertEqual(fm.main([str(self.path), "--board", "wrong"]), 1)
        self.path.write_bytes(b"not a zip")
        with redirect_stderr(io.StringIO()):
            self.assertEqual(fm.main([str(self.path)]), 2)


if __name__ == "__main__":
    unittest.main()
