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
    n = 0
    for i in range(e_phnum):
        pt, _, po, _, _, fs, _, _ = struct.unpack_from("<IIQQQQQQ", so_bytes, e_phoff + i * e_phentsize)
        if pt == 2:
            for off in range(po, po + fs, 16):
                tag, _ = struct.unpack_from("<qQ", so_bytes, off)
                if tag == 0:
                    break
                if tag == 1:
                    n += 1
    return n


class Wave28FA7ivTests(unittest.TestCase):
    def test_hfr_fallback_pinned_clean_and_wired(self):
        entries = [
            (16, "hfr_cp_a7iv_v1", "libJit_level16_hfr_cp_a7iv_v1.so", "86f625882170090e10a6f92596b641b561fae91393c7901165c3dbb989e3c1e3", 1),
            (17, "hfr_cp_a7iv_v1", "libJit_level17_hfr_cp_a7iv_v1.so", "2735926e26cc1d4dc20b75d26f70e82df2cf38a6e5419847c07f5c2673269567", 1),
            (16, "hfr_mpr_a7iv_v1", "libJit_level16_hfr_mpr_a7iv_v1.so", "cb90cf1e280e6dbc1915da4266a06bc7b8feba035b15e7373989804b10dec3a6", 0),
            (17, "hfr_mpr_a7iv_v1", "libJit_level17_hfr_mpr_a7iv_v1.so", "79e8ccb6b7d618f5d02e64f0fb90e2ce90b29ba6bf450c54e1018896f41ef513", 0),
        ]
        for lvl, design, fn, want_sha, want_needed in entries:
            b = (CT6 / "helper" / fn).read_bytes()
            self.assertLessEqual(len(b), 65520)
            self.assertEqual(hashlib.sha256(b).hexdigest(), want_sha)
            self.assertEqual(struct.unpack_from("<H", b, 18)[0], 183)
            self.assertEqual(_dt_needed(b), want_needed)
            for tok in LEAK_TOKS:
                self.assertNotIn(tok, b)
            self.assertEqual(R.DESIGN_LIBS[design][lvl], (fn, want_sha))
            d = json.loads((ROOT / "windows/tools/modding/designs" / f"{design}.json").read_text())
            self.assertTrue(d["ram_only"])
            self.assertIn("OFFLINE-EMULATED ONLY", d["status"])
            self.assertEqual(d["sites"], d["writes"])
        self.assertEqual(A.HFR_CP[1], "hfr_cp_a7iv_v1")
        self.assertEqual(A.HFR_CP_PB[1], "hfr_cp_a7iv_v1")
        self.assertEqual(A.HFR_MPR[1], "hfr_mpr_a7iv_v1")
        self.assertEqual(A.HFR_MPR_PB[1], "hfr_mpr_a7iv_v1")


if __name__ == "__main__":
    unittest.main()
