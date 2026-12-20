import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
sys.path.insert(0, str(CT6))
import ct6_level1_run as R
import open_gate_apply as A

LEAK_TOKS = (b"/Us" + b"ers/", b".par" + b"adev", b"D08D60" + b"1F53D9")


def _dt_needed(so_bytes: bytes) -> int:
    e_phoff = struct.unpack_from("<Q", so_bytes, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", so_bytes, 0x36)
    needed = 0
    for i in range(e_phnum):
        pt, _, po, _, _, fs, _, _ = struct.unpack_from("<IIQQQQQQ", so_bytes, e_phoff + i * e_phentsize)
        if pt == 2:
            for off in range(po, po + fs, 16):
                tag, _ = struct.unpack_from("<qQ", so_bytes, off)
                if tag == 0:
                    break
                if tag == 1:
                    needed += 1
    return needed


class Wave24BA7ivTests(unittest.TestCase):
    def test_histlvl_pinned_clean_and_wired(self):
        entries = [
            (16, "libJit_level16_histlvl_a7iv_v1.so", "061a9793a1a5535cb25b13f602b46783405ed823b2a6a489fff855c8dab59f97"),
            (17, "libJit_level17_histlvl_a7iv_v1.so", "e8893a2c27486464c9f7697c8c2afbc67973b43934d9486102b82c045456f7a2"),
        ]
        for lvl, fn, want_sha in entries:
            b = (CT6 / "helper" / fn).read_bytes()
            self.assertLessEqual(len(b), 65520)
            self.assertEqual(hashlib.sha256(b).hexdigest(), want_sha)
            self.assertEqual(struct.unpack_from("<H", b, 18)[0], 183)
            self.assertEqual(_dt_needed(b), 0)
            for tok in LEAK_TOKS:
                self.assertNotIn(tok, b)
            self.assertEqual(R.DESIGN_LIBS["histlvl_a7iv_v1"][lvl], (fn, want_sha))
        self.assertEqual(A.HISTLVL[1], "histlvl_a7iv_v1")
        self.assertEqual(A.HISTLVL_PB[1], "histlvl_a7iv_v1")
        d = json.loads((ROOT / "windows/tools/modding/designs/histlvl_a7iv_v1.json").read_text())
        self.assertTrue(d["ram_only"])
        self.assertEqual(len(d["writes"]), 2)
        self.assertIn("OFFLINE-EMULATED ONLY", d["status"])

    def test_video_nr_off_overlap_honored(self):
        # a7iv already ships nrvoff_v1, nrsoff_v1, nrslim28off_v1
        for name in ("nrvoff_v1.json", "nrsoff_v1.json", "nrslim28off_v1.json"):
            self.assertTrue((ROOT / "windows/tools/modding/designs" / name).is_file())
        self.assertNotIn("vnroff_a7iv_v1", R.DESIGN_LIBS)


if __name__ == "__main__":
    unittest.main()
