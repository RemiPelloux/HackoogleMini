"""Generate and verify synthetic signed ZIPs; no vendor firmware required."""
from contextlib import redirect_stdout, redirect_stderr
import hashlib
import importlib.util
import io
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest
import warnings
import zipfile

spec = importlib.util.spec_from_file_location(
    "ota_signature", Path(__file__).resolve().parents[1] / "scripts/ota_signature.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL required")
class SignatureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        cls.cert = cls.root / "cert.pem"
        cls.key = cls.root / "key.pem"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-subj", "/CN=Synthetic test certificate/", "-days", "1",
            "-keyout", str(cls.key), "-out", str(cls.cert),
        ], check=True, capture_output=True)
        cls.pin = verify.fingerprint(cls.cert.read_bytes())

    def setUp(self):
        self.path = self.root / "test.zip"
        self.sign_archive()

    def sign_archive(self, *, certificate=None, duplicate=False):
        with zipfile.ZipFile(self.path, "w") as archive:
            archive.writestr("sample.txt", b"synthetic test payload")
            archive.writestr(verify.CERT_PATH, certificate or self.cert.read_bytes())
            if duplicate:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", UserWarning)
                    archive.writestr(verify.CERT_PATH, self.cert.read_bytes())
        signed = self.root / "signed.bin"
        signed.write_bytes(self.path.read_bytes()[:-2])
        signature = self.root / "signature.der"
        subprocess.run([
            "openssl", "cms", "-sign", "-binary", "-in", str(signed),
            "-signer", str(self.cert), "-inkey", str(self.key),
            "-outform", "DER", "-out", str(signature),
        ], check=True, capture_output=True)
        der = signature.read_bytes()
        comment = b"synthetic\x00" + der
        comment += struct.pack("<H2sH", len(der) + 6, b"\xff\xff", len(comment) + 6)
        self.path.write_bytes(signed.read_bytes() + struct.pack("<H", len(comment)) + comment)

    def test_signature_and_original(self):
        original = self.path.read_bytes()
        result = verify.verify(self.path)
        self.assertTrue(result["signature_valid"])
        self.assertEqual(result["archive_sha256"], hashlib.sha256(original).hexdigest())
        self.assertEqual(result["signer_certificate_sha256"], self.pin)
        self.assertIsNone(result["trusted_pin_matches"])
        self.assertEqual(result["trust"], "not established")
        self.assertEqual(self.path.read_bytes(), original)

    def test_pin_match(self):
        self.assertTrue(verify.verify(self.path, self.pin.upper())["trusted_pin_matches"])

    def test_pin_mismatch(self):
        self.assertFalse(verify.verify(self.path, "0" * 64)["trusted_pin_matches"])
        with redirect_stdout(io.StringIO()):
            self.assertEqual(verify.main([str(self.path), "--trusted-cert-sha256", "0" * 64]), 1)

    def test_invalid_pin(self):
        with self.assertRaises(ValueError):
            verify.verify(self.path, "invalid")

    def test_tampered_content(self):
        self.path.write_bytes(self.path.read_bytes().replace(b"synthetic test payload", b"tampered! test payload"))
        with self.assertRaisesRegex(ValueError, "CMS signature verification failed"):
            verify.verify(self.path)

    def test_unsigned_zip(self):
        with zipfile.ZipFile(self.path, "w") as archive:
            archive.writestr("test", b"content")
        with self.assertRaisesRegex(ValueError, "signature footer"):
            verify.verify(self.path)

    def test_duplicate_cert(self):
        self.sign_archive(duplicate=True)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            verify.verify(self.path)

    def test_wrong_embedded_cert(self):
        other = self.root / "other.pem"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-subj", "/CN=Other synthetic certificate/", "-days", "1",
            "-keyout", str(self.root / "other.key"), "-out", str(other),
        ], check=True, capture_output=True)
        self.sign_archive(certificate=other.read_bytes())
        with self.assertRaisesRegex(ValueError, "differs from"):
            verify.verify(self.path)

    def test_malformed_footer(self):
        data = self.path.read_bytes()
        self.path.write_bytes(data[:-4] + b"\x00\x00" + data[-2:])
        with redirect_stderr(io.StringIO()):
            self.assertEqual(verify.main([str(self.path)]), 2)


if __name__ == "__main__":
    unittest.main()
