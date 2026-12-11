# SPDX-License-Identifier: GPL-3.0-only
"""Tests for lens_af_bypass_a7iv_v1 (Erlla Method 05 non-Sony lens AF capability bypass on Sony A7 IV 6.02).

Covers:
  - Design JSON sync, header consistency, ELF size <= 65520 B, DT_NEEDED=[libsencore.so], leak scan.
  - CLI/runner/launcher/desktop UI wiring + --selftest / --dry-run.
  - AArch64 Unicorn DMA helper emulation: apply, idempotence, putback, refusals, rollback.
  - ARM32 Thumb-2 Unicorn execution of real cpapp-b.bin Erlla Method 05 path
    (0x3b3c88 info7 -> 0x9975d6 setter -> 0x997618 getter -> 0x997624 capability filter).
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import struct
import subprocess
import sys
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parent.parent
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
sys.path.insert(0, str(CT6))
sys.path.insert(0, str(CT6.parent / "CT1_usb_first_contact"))
import ct6_level1_run as R  # noqa: E402
from test_awb_fx2_a7iv import _emulate_dma_elf  # noqa: E402

DESIGN = ROOT / "windows/tools/modding/designs/lens_af_bypass_a7iv_v1.json"
CONTRIB_DESIGN = ROOT / "contrib/a7iv/lens_af_bypass/lens_af_bypass_a7iv_v1.json"
HEADER = ROOT / "contrib/a7iv/lens_af_bypass/expected_words_lens_af_bypass_a7iv_v1.h"
HAS_UNICORN = importlib.util.find_spec("unicorn") is not None

CP_BASE = 0x108000


def _load_cp_mem(design: dict) -> bytearray:
    cp_env = os.environ.get("A7IV_CPAPP_B")
    if cp_env and Path(cp_env).is_file():
        return bytearray(Path(cp_env).read_bytes())
    buf = bytearray(0xA00000)
    for g in design["guards"]:
        off = int(g["ram_address"], 16) - CP_BASE
        b = bytes.fromhex(g["bytes"])
        buf[off:off + len(b)] = b
    for s in design["sites"]:
        off = int(s["ram_address"], 16) - CP_BASE
        buf[off:off + 4] = bytes.fromhex(s["old"])
    return buf


def _thumb_run_erlla_info7(ram: bytearray, lens_id: int, cap_in: bytes) -> tuple[int, int, bytes]:
    """Run real cpapp-b.bin 0x3b3c88 (info7) up to 0x3b3cc2 with stubbed table lookup 0x98ed0e."""
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, Uc
    from unicorn import arm_const as A32

    assert len(cap_in) == 0x28
    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    img_base, img_size = 0x100000, 0x1420000  # covers 0x108000..0x1520000 (0x104c730 & 0x14f3774)
    lens_buf = 0x2000000
    stack_base = 0x3000000
    stop = 0x3B3CC2
    mu.mem_map(img_base, img_size)
    mu.mem_write(CP_BASE, bytes(ram))
    mu.mem_map(lens_buf, 0x1000)
    mu.mem_map(stack_base, 0x4000)

    buf_data = bytearray(cap_in)
    buf_data[0x0A] = lens_id & 0xFF
    buf_data[0x0B] = (lens_id >> 8) & 0xFF
    mu.mem_write(lens_buf, bytes(buf_data))

    # Zero flag [0x104c730 + 0x17] so setter classifies by (lens_id >> 14) > 2
    mu.mem_write(0x104C747, b"\x00")
    mu.mem_write(0x14F3774, b"\x00")

    # Stub 0x98ed0e with bx lr + hook to write sp[0]=1 (found), sp[4]=lens_buf
    mu.mem_write(0x98ED0E, b"\x70\x47")

    def hook_lookup(uc, addr, _sz, _):
        sp = uc.reg_read(A32.UC_ARM_REG_SP)
        uc.mem_write(sp, struct.pack("<II", 1, lens_buf))
        uc.reg_write(A32.UC_ARM_REG_R0, 1)

    mu.hook_add(UC_HOOK_CODE, hook_lookup, None, 0x98ED0E, 0x98ED0F)
    mu.reg_write(A32.UC_ARM_REG_SP, stack_base + 0x200)
    mu.reg_write(A32.UC_ARM_REG_R0, 0)
    mu.reg_write(A32.UC_ARM_REG_LR, stop | 1)
    mu.emu_start(0x3B3C88 | 1, stop, count=500)

    r0_getter = mu.reg_read(A32.UC_ARM_REG_R0)
    flag = mu.mem_read(0x14F3774, 1)[0]
    cap_out = bytes(mu.mem_read(lens_buf, 0x28))
    return r0_getter, flag, cap_out


class LensAfBypassA7ivTests(unittest.TestCase):
    def test_design_header_and_elf_pins(self):
        design = json.loads(DESIGN.read_text(encoding="utf8"))
        self.assertEqual(design, json.loads(CONTRIB_DESIGN.read_text(encoding="utf8")))
        self.assertEqual(design["design"], "lens_af_bypass_a7iv_v1")
        self.assertFalse(design["persistent_writes"])
        self.assertEqual(design["apply_order"], ["0x997618"])
        hdr = HEADER.read_text(encoding="utf8")
        self.assertIn('#define WORDS_DESIGN "lens_af_bypass_a7iv_v1"', hdr)
        self.assertIn("0x997618", hdr)
        for lvl in (16, 17):
            name, sha = R.DESIGN_LIBS["lens_af_bypass_a7iv_v1"][lvl]
            p = CT6 / "helper" / name
            blob = p.read_bytes()
            self.assertLessEqual(len(blob), 65520)
            self.assertEqual(hashlib.sha256(blob).hexdigest(), sha)
            ef = ELFFile(p.open("rb"))
            dyn = ef.get_section_by_name(".dynamic")
            needed = [t.needed for t in dyn.iter_tags() if t.entry.d_tag == "DT_NEEDED"]
            self.assertEqual(needed, ["libsencore.so"])
            for marker in (b"/" b"Users" b"/", b"." b"paradev", b"camera_" b"private", b"D08D601F" b"53D9", b"/" b"tmp" b"/"):
                self.assertNotIn(marker, blob)

    def test_cli_launchers_kit_options_and_selftest(self):
        ui = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf8"))
        self.assertIn("--lens-af-bypass", ui["extra"])
        act_args = [tuple(a["args"]) for a in ui["actions"]]
        self.assertIn(("--lens-af-bypass-only",), act_args)
        self.assertIn(("--lens-af-bypass-putback",), act_args)
        for rel in ("macos/lens_af_bypass_apply.command", "macos/lens_af_bypass_putback.command",
                    "windows/lens_af_bypass_apply.cmd", "windows/lens_af_bypass_putback.cmd"):
            self.assertTrue((ROOT / rel).is_file(), rel)
        for cmd in (["--lens-af-bypass-only", "--selftest"], ["--lens-af-bypass-putback", "--selftest"],
                    ["--lens-af-bypass-only", "--dry-run"], ["--nr-on", "--no-ddx-fix", "--lens-af-bypass", "--selftest"]):
            r = subprocess.run([sys.executable, "-I", "-B", str(CT6 / "open_gate_apply.py"), *cmd],
                               capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, f"{cmd}: {r.stderr}")

    @unittest.skipUnless(HAS_UNICORN, "unicorn missing")
    def test_unicorn_dma_lifecycle_refusals_and_erlla_method05(self):
        design = json.loads(DESIGN.read_text(encoding="utf8"))
        ram = _load_cp_mem(design)
        stock_snap = bytes(ram)
        lib16 = CT6 / "helper" / R.DESIGN_LIBS["lens_af_bypass_a7iv_v1"][16][0]
        lib17 = CT6 / "helper" / R.DESIGN_LIBS["lens_af_bypass_a7iv_v1"][17][0]

        out16, w16, alloc16 = _emulate_dma_elf(lib16, ram)
        self.assertEqual(alloc16, 0)
        self.assertIn("DONE: every site holds the target bytes (apply)", out16)
        self.assertEqual(len(w16), 1)
        off = int("0x997618", 16) - CP_BASE
        self.assertEqual(bytes(ram[off:off + 4]).hex(), "00207047")

        # Idempotent apply
        out16b, w16b, _ = _emulate_dma_elf(lib16, ram)
        self.assertIn("NOTHING TO DO:", out16b)
        self.assertEqual(w16b, [])

        # Putback restores exact stock bytes
        out17, w17, alloc17 = _emulate_dma_elf(lib17, ram)
        self.assertEqual(alloc17, 0)
        self.assertIn("DONE: every site holds the target bytes (put back)", out17)
        self.assertEqual(len(w17), 1)
        self.assertEqual(bytes(ram), stock_snap)

        # Guard/site refusals & rollback
        bad_g = bytearray(stock_snap)
        g0 = int(design["guards"][0]["ram_address"], 16) - CP_BASE
        bad_g[g0] ^= 0xFF
        out_bg, w_bg, a_bg = _emulate_dma_elf(lib16, bad_g)
        self.assertEqual((a_bg, w_bg), (0, []))
        self.assertIn("not as expected; nothing is written", out_bg)

        rb = bytearray(stock_snap)
        out_rb, _, a_rb = _emulate_dma_elf(lib16, rb, fail_readback_after=1)
        self.assertEqual(a_rb, 0)
        self.assertIn("NOT DONE:", out_rb)
        self.assertEqual(bytes(rb), stock_snap)

        # Real cpapp-b.bin Thumb-2 Erlla Method 05 proof
        if os.environ.get("A7IV_CPAPP_B") and Path(os.environ["A7IV_CPAPP_B"]).is_file():
            cap_in = bytes([0xAA] * 0x28)
            # Non-Sony lens: (3 << 14) | 0x100 = 0xC100 (> 2 after >> 14)
            r0_s_ns, flag_s_ns, cap_s_ns = _thumb_run_erlla_info7(bytearray(stock_snap), 0xC100, cap_in)
            self.assertEqual(flag_s_ns, 1)
            self.assertEqual(cap_s_ns[8], 0x00)
            self.assertEqual(cap_s_ns[9], 0xA0)
            self.assertEqual(cap_s_ns[0x0C:0x10], b"\x00\x00\x00\x00")
            self.assertEqual(cap_s_ns[0x1A], 0xAA & 0x64)
            self.assertEqual(cap_s_ns[0x1E:0x23], b"\x00\x00\x00\x00\x00")
            self.assertNotEqual(r0_s_ns, 0xAA)  # r0 overwritten by 0x997624

            # Sony lens: (2 << 14) | 0x100 = 0x8100 (<= 2 after >> 14)
            _, flag_s_so, cap_s_so = _thumb_run_erlla_info7(bytearray(stock_snap), 0x8100, cap_in)
            self.assertEqual(flag_s_so, 0)
            self.assertEqual(cap_s_so[8:10], b"\xAA\xAA")
            self.assertEqual(cap_s_so[0x1E:0x23], b"\xAA" * 5)

            # Patched via level 16: non-Sony lens 0xC100 is NOT filtered!
            patched = bytearray(stock_snap)
            _emulate_dma_elf(lib16, patched)
            r0_p_ns, flag_p_ns, cap_p_ns = _thumb_run_erlla_info7(patched, 0xC100, cap_in)
            self.assertEqual(flag_p_ns, 1)   # setter still writes 1 to 0x14f3774
            self.assertEqual(r0_p_ns, 0)     # getter 0x997618 forced to return 0
            self.assertEqual(cap_p_ns[8:10], b"\xAA\xAA")
            self.assertEqual(cap_p_ns[0x0C:0x10], b"\xAA" * 4)
            self.assertEqual(cap_p_ns[0x1A], 0xAA)
            self.assertEqual(cap_p_ns[0x1E:0x23], b"\xAA" * 5)

            # Restored via level 17: stock filtering returns
            _emulate_dma_elf(lib17, patched)
            _, flag_r_ns, cap_r_ns = _thumb_run_erlla_info7(patched, 0xC100, cap_in)
            self.assertEqual(flag_r_ns, 1)
            self.assertEqual(cap_r_ns[8], 0x00)
            self.assertEqual(cap_r_ns[0x1E:0x23], b"\x00\x00\x00\x00\x00")
