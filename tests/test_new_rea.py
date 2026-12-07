"""Offline regression tests for the investigation-folder generator."""
import datetime
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


class NewReaTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.script = self.root / "new-rea.sh"
        shutil.copy2(Path(__file__).resolve().parents[1] / "new-rea.sh", self.script)
        self.template = self.root / "_template"
        self.template.mkdir()
        (self.template / "with spaces.md").write_text("{{NAME}} | {{DATE}}\n")
        (self.template / "binary.dat").write_bytes(b"\x00{{NAME}}")
        (self.template / "plain.txt").write_bytes(b"unchanged\r\n")

    def run_generator(self, *args):
        return subprocess.run(["bash", str(self.script), *args], cwd=self.root,
                              capture_output=True, text=True)

    def test_normal_name(self):
        result = self.run_generator("Lab", "Notes")
        self.assertEqual(result.returncode, 0, result.stderr)
        dest = self.root / "lab-notes"
        self.assertEqual(result.stdout.strip(), str(dest))
        date = datetime.date.today().isoformat()
        self.assertEqual((dest / "with spaces.md").read_text(), f"Lab Notes | {date}\n")
        self.assertEqual((dest / "plain.txt").read_bytes(), b"unchanged\r\n")
        self.assertEqual((dest / "binary.dat").read_bytes(), b"\x00{{NAME}}")
        self.assertEqual((self.template / "with spaces.md").read_text(), "{{NAME}} | {{DATE}}\n")

    def test_literal_special_characters(self):
        name = r"Lab A&B | C\D {{DATE}}"
        result = self.run_generator(name)
        self.assertEqual(result.returncode, 0, result.stderr)
        actual = (Path(result.stdout.strip()) / "with spaces.md").read_text()
        self.assertEqual(actual, f"{name} | {datetime.date.today().isoformat()}\n")

    def test_no_placeholders(self):
        (self.template / "with spaces.md").unlink()
        (self.template / "binary.dat").unlink()
        result = self.run_generator("Empty")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_reject_invalid_names(self):
        for name in ("", ".", "..", "rea", "_template", "!!!", "line\nbreak"):
            with self.subTest(name=name):
                self.assertNotEqual(self.run_generator(name).returncode, 0)
        self.assertEqual({p.name for p in self.root.iterdir()}, {"new-rea.sh", "_template"})

    def test_existing_destination(self):
        dest = self.root / "existing"
        dest.mkdir()
        marker = dest / "marker"
        marker.write_text("keep")
        self.assertNotEqual(self.run_generator("Existing").returncode, 0)
        self.assertEqual(marker.read_text(), "keep")
        self.assertEqual(list(dest.iterdir()), [marker])

    def test_dangling_destination_symlink(self):
        dest = self.root / "existing"
        target = self.root / "missing"
        dest.symlink_to(target)
        self.assertNotEqual(self.run_generator("Existing").returncode, 0)
        self.assertTrue(dest.is_symlink())
        self.assertFalse(target.exists())

    def test_template_symlink_not_modified(self):
        outside = self.root / "outside.txt"
        outside.write_text("{{NAME}}")
        (self.template / "link.txt").symlink_to(outside)
        result = self.run_generator("Sample")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.root / "sample" / "link.txt").is_symlink())
        self.assertEqual(outside.read_text(), "{{NAME}}")


if __name__ == "__main__":
    unittest.main()
