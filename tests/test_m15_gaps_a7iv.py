"""Tests for A7 IV 6.02 additive Erlla M15 RAM-only gap companions.

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

import hashlib
import json
import re
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
M15 = ROOT / "contrib/a7iv/ff4k60_58k50/m15_gaps/built"
MAX_SO_BYTES = 65520
LEAK_RE = re.compile(
    b"(" + b"/" + b"Users/|\\." + b"para" + b"dev|camera_" + b"private|"
    + b"D08D60" + b"1F53D9|/log/ext_fmt|Backup\\.bin|/dev/mtd|sdboot)"
)


def _parse_dyn(raw: bytes):
    off, es, num = struct.unpack_from("<Q", raw, 0x20)[0], *struct.unpack_from("<HH", raw, 0x36)
    ph = [struct.unpack_from("<IIQQQQQQ", raw, off + k * es) for k in range(num)]
    va2off = lambda va: next(p[2] + va - p[3] for p in ph if p[0] == 1 and p[3] <= va < p[3] + p[5])
    dyn = next(p for p in ph if p[0] == 2)
    tags, needed = {}, []
    for o in range(dyn[2], dyn[2] + dyn[5], 16):
        t, v = struct.unpack_from("<qQ", raw, o)
        if t == 0:
            break
        needed.append(v) if t == 1 else tags.__setitem__(t, v)
    cstr = lambda o: raw[o:raw.index(b"\0", o)].decode()
    return cstr(va2off(tags[5]) + tags[14]), [cstr(va2off(tags[5]) + n) for n in needed]


class TestM15GapsA7IV(unittest.TestCase):
    def test_libraries_abi_sha_leaks_and_zero_overlaps(self):
        mp = json.loads((M15 / "m15_gaps_mp_a7iv_v1.json").read_text("utf-8"))
        cp = json.loads((M15 / "m15_t47_cp_a7iv_v1.json").read_text("utf-8"))
        rep = json.loads((M15 / "unicorn_verify_report.json").read_text("utf-8"))
        self.assertTrue(rep["zero_overlaps_vs_existing_ff4k60"])
        self.assertEqual(rep["mp_unicorn"]["m1_m8_pass"], 8)
        self.assertTrue(rep["mp_unicorn"]["h13_h16_pass"])
        self.assertTrue(rep["mp_unicorn"]["src0_abcd_pass"])
        self.assertAlmostEqual(cp["fps_exact"], 48000 / 1001, places=6)
        self.assertIn("OFFLINE-EMULATED ONLY", mp["status"])
        for doc, exp_needed in ((mp, []), (cp, ["libsencore.so"])):
            for info in doc["libraries"].values():
                so = M15 / info["file"]
                raw = so.read_bytes()
                self.assertLessEqual(len(raw), MAX_SO_BYTES)
                self.assertEqual(hashlib.sha256(raw).hexdigest(), info["sha256"])
                soname, needed = _parse_dyn(raw)
                self.assertEqual(soname, "libJit.so")
                self.assertEqual(needed, exp_needed)
                for s in re.findall(rb"[ -~]{4,}", raw):
                    self.assertIsNone(LEAK_RE.search(s))

        ex_mp = json.loads((ROOT / "windows/tools/modding/designs/og35k_mpr_av_a7iv_v1.json").read_text("utf-8"))
        ex_spans = [(p["binary"], int(p["va"], 16), int(p["va"], 16) + len(bytes.fromhex(p["new"]))) for p in ex_mp["patches"]]
        for p in mp["patches"]:
            a0 = int(p["va"], 16)
            a1 = a0 + len(bytes.fromhex(p["new"]))
            for b, b0, b1 in ex_spans:
                if b == p["binary"]:
                    self.assertFalse(a0 < b1 and b0 < a1)


if __name__ == "__main__":
    unittest.main()
