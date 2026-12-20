# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Maximapple (contributor; see NOTICE)
"""
Offline verification tests for A7 IV (ILCE-7M4 6.02) 3.2K 100p PAL
RAM-only CMOS timing calculator, 129-row register matrix, and encoder guard.

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import struct
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[1]
CONTRIB = ROOT / "contrib/a7iv/3k2_100p"
BUILT = CONTRIB / "built"
MAX_SO_BYTES = 65520
LEAK_RE = re.compile(
    b"(" + b"/" + b"Users/|\\." + b"para" + b"dev|camera_" + b"private|"
    + b"D08D60" + b"1F53D9|/log/ext_fmt|Backup\\.bin|/dev/mtd|sdboot|"
    + b"/setting|nflasha|ld\\.so\\.preload)"
)


def _load_emu():
    spec = importlib.util.spec_from_file_location("emu_3k2_a7iv", str(CONTRIB / "emu_3k2_100p_a7iv.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Test3K2100pA7IV(unittest.TestCase):
    def test_artifacts_sha_size_abi_and_no_leaks(self):
        manifest = json.loads((BUILT / "manifest_3k2_100p_a7iv.json").read_text("utf-8"))
        self.assertTrue(manifest["ram_only"])
        self.assertIn("OFFLINE-EMULATED ONLY", manifest["status"])

        tb = manifest["thumb_bin"]
        t_bytes = (BUILT / tb["file"]).read_bytes()
        self.assertEqual(hashlib.sha256(t_bytes).hexdigest(), tb["sha256"])
        self.assertLessEqual(len(t_bytes), MAX_SO_BYTES)
        self.assertIsNone(LEAK_RE.search(t_bytes), "leak/forbidden string in Thumb-2 bin")

        sb = manifest["aarch64_so"]
        so_path = BUILT / sb["file"]
        s_bytes = so_path.read_bytes()
        self.assertEqual(hashlib.sha256(s_bytes).hexdigest(), sb["sha256"])
        self.assertLessEqual(len(s_bytes), MAX_SO_BYTES)
        self.assertEqual(s_bytes[:4], b"\x7fELF")
        self.assertEqual(s_bytes[4], 2)  # ELF64
        self.assertEqual(struct.unpack_from("<H", s_bytes, 18)[0], 183)  # EM_AARCH64
        self.assertIsNone(LEAK_RE.search(s_bytes), "leak/forbidden string in AArch64 .so")
        with so_path.open("rb") as f:
            ef = ELFFile(f)
            dyn = ef.get_section_by_name(".dynamic")
            needed = [t.needed for t in dyn.iter_tags() if t.entry.d_tag == "DT_NEEDED"]
            self.assertEqual(needed, [])

    def test_spec_invariants_and_honest_unknowns(self):
        spec = json.loads((CONTRIB / "spec_3k2_100p_a7iv.json").read_text("utf-8"))
        self.assertEqual(spec["f_ref_hz"], 72000000)
        self.assertEqual(spec["cpapp_sha256"], "7b9b137d696e5972d20db7f9119076172ed8e0730805d7f0b4c31b87689e2c2b")
        self.assertEqual(spec["f17_stride_bytes"], 18)
        self.assertEqual(spec["readout_units_verified"]["0x5000"], 1)
        self.assertEqual(spec["readout_units_verified"]["0x5200"], 2)
        self.assertEqual(spec["target"]["H_bar"], "36000/101 (356 + 44/101)")
        self.assertEqual(spec["target"]["V"], 2020)
        self.assertEqual(spec["target"]["M"], 1)
        self.assertIn("OFFLINE-EMULATED ONLY", spec["status"])
        self.assertGreaterEqual(len(spec["hardware_only_unknowns"]), 5)

    def test_no_leaks_in_source_and_docs(self):
        for p in sorted(CONTRIB.rglob("*")):
            if p.is_file() and p.suffix in (".c", ".h", ".py", ".json", ".md"):
                data = p.read_bytes()
                m = LEAK_RE.search(data)
                if m:
                    self.assertNotIn(b"/" + b"Users/", data, f"leak in {p.name}")
                    self.assertNotIn(b"." + b"para" + b"dev", data, f"leak in {p.name}")
                    self.assertNotIn(b"D08D60" + b"1F53D9", data, f"leak in {p.name}")

    def test_dual_unicorn_no_rom(self):
        emu = _load_emu()
        checks = emu.verify_all(None)
        self.assertIn("pal_5002_100p_sgc_exact", checks)
        self.assertIn("ntsc_h_mismatch_rejected", checks)
        self.assertIn("win_1890_pre_overflow_caught", checks)
        self.assertIn("win_1782_geometry_exact", checks)
        self.assertIn("win_1792_16align_candidate_honest", checks)
        self.assertIn("encoder_stride_and_align_guards", checks)
        self.assertIn("thumb2_aarch64_bit_exact_parity", checks)

    def test_dual_unicorn_with_real_cpapp(self):
        cp_env = os.environ.get("CPAPP_A7IV_BIN") or os.environ.get("CPAPP_BIN")
        if not cp_env or not Path(cp_env).is_file():
            self.skipTest("CPAPP_A7IV_BIN/CPAPP_BIN not set")
        emu = _load_emu()
        checks = emu.verify_all(Path(cp_env))
        self.assertIn("real_rom_129_row_reg_matrix", checks)
        self.assertIn("real_rom_readout_units_and_f17_stride", checks)
