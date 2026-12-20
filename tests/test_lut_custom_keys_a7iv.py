import hashlib, json, struct, sys, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / 'windows/tools/camera_tests/CT6_memory_read_check'
sys.path.insert(0, str(CT6))
import ct6_level1_run as R
import open_gate_apply as A
class LutCustomKeysTests(unittest.TestCase):
    def test_libs_pinned_size_arch_dt_needed_and_clean(self):
        entries = [('libJit_level16_lutck_a7iv_v1.so', '4df3b80eb905814ae5e7d51d1541026ffc3cca49daebee1393d494ceb097fec9', 'lutck_a7iv_v1'), ('libJit_level17_lutck_a7iv_v1.so', '8da0864a9730252212971fcb6769e9a24865a16491206044b8d638da4a5730b4', 'lutck_a7iv_v1')]
        for fn, want_sha, design in entries:
            p = CT6 / 'helper' / fn
            self.assertTrue(p.is_file(), str(p))
            b = p.read_bytes()
            self.assertLessEqual(len(b), 65520)
            self.assertEqual(hashlib.sha256(b).hexdigest(), want_sha)
            self.assertEqual(struct.unpack_from('<H', b, 18)[0], 183)
            e_phoff = struct.unpack_from('<Q', b, 0x20)[0]
            e_phentsize, e_phnum = struct.unpack_from('<HH', b, 0x36)
            needed = 0
            for i in range(e_phnum):
                pt, _, po, _, _, fs, _, _ = struct.unpack_from('<IIQQQQQQ', b, e_phoff + i * e_phentsize)
                if pt == 2:
                    for off in range(po, po + fs, 16):
                        tag, _ = struct.unpack_from('<qQ', b, off)
                        if tag == 0: break
                        if tag == 1: needed += 1
            self.assertEqual(needed, 0)
            for tok in (b'/Users/', b'.paradev', b'D08D601F53D9'):
                self.assertNotIn(tok, b)
            d = json.loads((ROOT / 'windows/tools/modding/designs' / f'{design}.json').read_text())
            self.assertTrue(d['ram_only'])
            self.assertTrue(d['still_flags_zero'])
            self.assertIn('OFFLINE-EMULATED ONLY', d['status'])
    def test_design_libs_and_overlap_documented(self):
        self.assertEqual(R.DESIGN_LIBS['lutck_a7iv_v1'][16], ('libJit_level16_lutck_a7iv_v1.so', '4df3b80eb905814ae5e7d51d1541026ffc3cca49daebee1393d494ceb097fec9'))
        self.assertEqual(R.DESIGN_LIBS['lutck_a7iv_v1'][17], ('libJit_level17_lutck_a7iv_v1.so', '8da0864a9730252212971fcb6769e9a24865a16491206044b8d638da4a5730b4'))
        d = json.loads((ROOT / 'windows/tools/modding/designs/lutck_a7iv_v1.json').read_text())
        self.assertTrue(d['overlaps_native_3dlut'])
        # Verify exact overlap with lut3d_a7iv_v1.json
        l3 = json.loads((ROOT / 'windows/tools/modding/designs/lut3d_a7iv_v1.json').read_text())
        vas = {r['va'] for r in l3['rx_runs']}
        for va in ('0x3f44fa4', '0x3f44fa9', '0x3f9e6d0', '0x3f9e6d5'):
            self.assertIn(va, vas)
        self.assertEqual(A.LUTCK[1], 'lutck_a7iv_v1')
if __name__ == '__main__': unittest.main()
