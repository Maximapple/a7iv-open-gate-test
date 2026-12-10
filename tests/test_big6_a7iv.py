import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
HELPER = CT6 / "helper"
DESIGNS = ROOT / "windows/tools/modding/designs"

sys.path.insert(0, str(CT6.parent / "CT1_usb_first_contact"))
sys.path.insert(0, str(CT6))
import ct6_level1_run as R  # noqa: E402
import open_gate_apply as A  # noqa: E402


class Big6A7IVTests(unittest.TestCase):
    def test_libraries_present_pinned_and_within_size_limit(self):
        for lvl, apply_sha in ((37, A.BIG6[2]), (38, A.BIG6_PB[2])):
            fname, run_sha = R.DESIGN_LIBS["big6_v1"][lvl]
            self.assertEqual(run_sha, apply_sha)
            so_path = HELPER / fname
            self.assertTrue(so_path.is_file(), f"missing {so_path}")
            raw = so_path.read_bytes()
            self.assertLessEqual(len(raw), 65520, f"{fname} exceeds 65520 bytes")
            self.assertEqual(hashlib.sha256(raw).hexdigest(), run_sha)

    def test_design_json_and_docs_cover_persistence_and_exit(self):
        design = json.loads((DESIGNS / "big6_v1.json").read_text(encoding="utf-8"))
        self.assertEqual(design["design"], "big6_v1")
        self.assertEqual(len(design["patches"]), 3)
        notes = "\n".join(A.BIG6_NOTES)
        self.assertIn("swipe UP", notes)
        self.assertIn("Backup.bin", notes)
        self.assertIn("DISP does not exit Big 6", notes)

        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("Backup.bin", readme)
        self.assertIn("swipe <strong>up</strong> on the touchscreen", readme)
        self.assertIn("Close Big 6 before removing the battery or running <em>big6_putback</em>", readme)

    def test_cli_selftest_and_dry_run(self):
        for args in (("--big6-only", "--selftest"), ("--big6-putback", "--selftest"), ("--big6-only", "--dry-run")):
            r = subprocess.run(
                [sys.executable, "-I", "-B", str(CT6 / "open_gate_apply.py"), *args],
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertEqual(r.returncode, 0, r.stderr or r.stdout)
        dry = subprocess.run(
            [sys.executable, "-I", "-B", str(CT6 / "open_gate_apply.py"), "--big6-putback"],
            input="6.02\nNO\n",
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertIn("close the Big 6 screen", dry.stdout)
