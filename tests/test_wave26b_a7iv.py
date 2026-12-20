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


class Wave26BA7ivTests(unittest.TestCase):
    def test_wave26b_libs_pinned_clean_and_wired(self):
        entries = [
            (16, "og_rt300_a7iv_v1", "libJit_level16_og_rt300_a7iv_v1.so", "8729cccd9d1af97db102469ab6dfff58d9bb89c5cfa7c6ecbd83932a5f2b8ce7", 0),
            (17, "og_rt300_a7iv_v1", "libJit_level17_og_rt300_a7iv_v1.so", "f1c886f05ab65bb9460df060d2284e64fbb75a6b53a1bcd1ef9bf88c955c44da", 0),
            (16, "lcddcal_a7iv_v1", "libJit_level16_lcddcal_a7iv_v1.so", "7a02fd5b2d610cc4a767bee42456f054bbc255df20476abdc44e5d45e8d4320f", 1),
            (17, "lcddcal_a7iv_v1", "libJit_level17_lcddcal_a7iv_v1.so", "fbf4df28ef37ce1bf2a5aa2951f89ce7d3bcbec21960995f9ce6ae4f1bdc56bf", 1),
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

        self.assertEqual(A.OG_RT300[1], "og_rt300_a7iv_v1")
        self.assertEqual(A.OG_RT300_PB[1], "og_rt300_a7iv_v1")
        self.assertEqual(A.LCDDCAL[1], "lcddcal_a7iv_v1")
        self.assertEqual(A.LCDDCAL_PB[1], "lcddcal_a7iv_v1")


if __name__ == "__main__":
    unittest.main()
