"""Offline regression tests: synthetic capture data only."""
from contextlib import redirect_stdout, redirect_stderr
import gzip
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PATHS = [ROOT / "scripts/decode_gatt.py",
         ROOT / "googlehomemini/scripts/decode_gatt.py"]


def load(path):
    spec = importlib.util.spec_from_file_location("decode_gatt", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DecoderTests(unittest.TestCase):
    def test_complete(self):
        for path in PATHS:
            mod = load(path)
            self.assertEqual(mod.inflate_bounded(gzip.compress(b"sample")), (b"sample", "complete"))

    def test_truncated(self):
        for path in PATHS:
            mod = load(path)
            data = b"sample text" * 100
            raw = gzip.compress(data)[:-4]
            self.assertEqual(mod.inflate_bounded(raw), (data, "truncated"))
            self.assertEqual(mod.inflate_partial(raw), (data, False))

    def test_corrupt_crc(self):
        for path in PATHS:
            raw = bytearray(gzip.compress(b"sample"))
            raw[-8] ^= 1
            self.assertEqual(load(path).inflate_bounded(bytes(raw)), (b"", "corrupt"))

    def test_output_limit(self):
        for path in PATHS:
            mod = load(path)
            raw = gzip.compress(b"a" * (mod.MAX_OUTPUT_BYTES * 16))
            self.assertEqual(mod.inflate_bounded(raw), (b"", "output-limit"))

    def test_exact_limit(self):
        for path in PATHS:
            mod = load(path)
            data = b"a" * 32
            self.assertEqual(mod.inflate_bounded(gzip.compress(data), 32), (data, "complete"))
            self.assertEqual(mod.inflate_bounded(gzip.compress(data), 31), (b"", "output-limit"))

    def test_trailing_data(self):
        for path in PATHS:
            raw = gzip.compress(b"sample") + b"unexpected"
            self.assertEqual(load(path).inflate_bounded(raw), (b"", "trailing-data"))

    def test_capture_input_limit(self):
        for path in PATHS:
            mod = load(path)
            with tempfile.TemporaryDirectory() as directory:
                dump = Path(directory) / "input.json"
                dump.write_text('{"sample": "some value"}', encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "input limit"):
                    mod.read_dump(dump, 5)

    def test_terminal_controls(self):
        for path in PATHS:
            mod = load(path)
            raw = gzip.compress(b"sample\x1b[2J\r\n")
            with redirect_stdout(io.StringIO()) as output:
                self.assertEqual(mod.decode_dump({"key\x1b": raw.hex()}), 0)
            result = output.getvalue()
            self.assertNotIn("\x1b", result)
            self.assertNotIn("\r", result)
            self.assertIn(r"\u001b", result)
            self.assertIn(r"\u000d", result)

    def test_existing_duplicate_behavior(self):
        for path in PATHS:
            mod = load(path)
            raw = gzip.compress(b"sample").hex()
            with redirect_stdout(io.StringIO()) as output:
                self.assertEqual(mod.decode_dump({"first": raw, "second": [raw]}), 0)
            self.assertEqual(output.getvalue().count("B gz"), 1)

    def test_invalid_file_does_not_stop_batch(self):
        for path in PATHS:
            mod = load(path)
            with tempfile.TemporaryDirectory() as directory:
                bad, good = Path(directory) / "bad.json", Path(directory) / "good.json"
                bad.write_text("not json")
                good.write_text(json.dumps({"value": gzip.compress(b"sample").hex()}))
                with redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as errors:
                    self.assertEqual(mod.main([str(bad), str(good)]), 1)
                self.assertIn("sample", output.getvalue())
                self.assertIn("Invalid dump", errors.getvalue())

    def test_corruption_exit_status(self):
        for path in PATHS:
            mod = load(path)
            raw = gzip.compress(b"sample") + b"extra"
            with redirect_stdout(io.StringIO()) as output:
                self.assertEqual(mod.decode_dump({"value": raw.hex()}), 1)
            self.assertIn("TRAILING DATA", output.getvalue())
            self.assertNotIn("sample", output.getvalue())


if __name__ == "__main__":
    unittest.main()
