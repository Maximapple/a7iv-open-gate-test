# SPDX-License-Identifier: GPL-3.0-only
"""Tests for awb_fx2_a7iv_v1 (FX2 AWB Priority tuning on Sony A7 IV 6.02).

Covers:
  - Design JSON sync, header consistency, ELF size <= 65520 B, DT_NEEDED=[libsencore.so], leak scan.
  - CLI/runner/launcher/desktop UI wiring + --selftest / --dry-run.
  - AArch64 Unicorn DMA helper emulation: apply order, idempotence, reverse-order putback,
    refusals on tampered guards/sites, rollback on readback failure.
  - ARM32 Thumb-2 Unicorn execution of real cpapp-b.bin consumer 0x23a92c..0x23a956
    (Standard 0, Ambience -1, White +97) plus intermediate write safety.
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
import open_gate_apply as app  # noqa: E402

DESIGN = ROOT / "windows/tools/modding/designs/awb_fx2_a7iv_v1.json"
CONTRIB_DESIGN = ROOT / "contrib/a7iv/awb_fx2/awb_fx2_a7iv_v1.json"
HEADER = ROOT / "contrib/a7iv/awb_fx2/expected_words_awb_fx2_a7iv_v1.h"
HAS_UNICORN = importlib.util.find_spec("unicorn") is not None

CP_BASE = 0x108000


def _load_cp_mem(design: dict) -> bytearray:
    cp_env = os.environ.get("A7IV_CPAPP_B")
    if cp_env and Path(cp_env).is_file():
        return bytearray(Path(cp_env).read_bytes())
    buf = bytearray(0x300000)
    for g in design["guards"]:
        off = int(g["ram_address"], 16) - CP_BASE
        b = bytes.fromhex(g["bytes"])
        buf[off:off + len(b)] = b
    for s in design["sites"]:
        off = int(s["ram_address"], 16) - CP_BASE
        buf[off:off + 4] = bytes.fromhex(s["old"])
    return buf


def _emulate_dma_elf(so_path: Path, ram: bytearray, fail_readback_after: int | None = None) -> tuple[str, list[tuple[int, list[int]]], int]:
    from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM, Uc
    from unicorn import arm64_const as A

    elf = so_path.read_bytes()
    off, es, num = struct.unpack_from("<Q", elf, 0x20)[0], *struct.unpack_from("<HH", elf, 0x36)
    ph = [struct.unpack_from("<IIQQQQQQ", elf, off + k * es) for k in range(num)]
    SOB, STUB, BUF, PHYS, STACK, STOP = 0x10000000, 0x20000000, 0x30000000, 0x410000000, 0x40000000, 0x50000000
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(A.UC_ARM64_REG_CPACR_EL1, mu.reg_read(A.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    for base, size in ((SOB, 0x100000), (STUB, 0x1000), (BUF, 0x2000), (STACK, 0x100000), (STOP, 0x1000)):
        mu.mem_map(base, size)
    for p in ph:
        if p[0] == 1:
            mu.mem_write(SOB + p[3], elf[p[2]:p[2] + p[5]])
    va2off = lambda va: next(p[2] + va - p[3] for p in ph if p[0] == 1 and p[3] <= va < p[3] + p[5])
    dyn = next(p for p in ph if p[0] == 2)
    tags = {}
    for o in range(dyn[2], dyn[2] + dyn[5], 16):
        t, v = struct.unpack_from("<qQ", elf, o)
        if t == 0:
            break
        if t != 1:
            tags[t] = v
    cstr = lambda o: elf[o:elf.index(b"\0", o)].decode()
    name = lambda i: cstr(va2off(tags[5]) + struct.unpack_from("<I", elf, va2off(tags[6]) + 24 * i)[0])
    stubs = {"_Z9dmm_allocjPj": STUB, "_Z8dmm_freej": STUB + 16, "sen_dma_transfer": STUB + 32}
    for a in stubs.values():
        mu.mem_write(a, struct.pack("<I", 0xD65F03C0))
    for t, s in ((7, 8), (23, 2)):
        for o in range(va2off(tags[t]), va2off(tags[t]) + tags[s], 24) if t in tags else ():
            where, info, add = struct.unpack_from("<QQq", elf, o)
            val = SOB + add if info & 0xFFFFFFFF == 1027 else stubs[name(info >> 32)]
            mu.mem_write(SOB + where, struct.pack("<Q", val))
    init = [struct.unpack("<Q", mu.mem_read(SOB + tags[25] + o, 8))[0] for o in range(0, tags[27], 8)]

    st = {"out": bytearray(), "writes": [], "alloc": 0, "n_writes": 0, "corrupt_next": False, "fds": {}}
    X = lambda n: getattr(A, f"UC_ARM64_REG_X{n}")

    def hook_code(uc, addr, _sz, _):
        if addr == STUB:
            uc.mem_write(uc.reg_read(X(1)), struct.pack("<I", 0x42))
            uc.reg_write(X(0), PHYS)
            st["alloc"] += 1
        elif addr == STUB + 16:
            assert uc.reg_read(X(0)) == 0x42
            uc.reg_write(X(0), 0)
            st["alloc"] -= 1
        elif addr == STUB + 32:
            d, src, dst, n = (uc.reg_read(X(i)) for i in range(4))
            if d == 0:
                assert dst == PHYS and src >= CP_BASE and src + n <= CP_BASE + len(ram)
                data = bytearray(ram[src - CP_BASE:src - CP_BASE + n])
                if st["corrupt_next"]:
                    for i in range(len(data)):
                        data[i] ^= 0x55
                    st["corrupt_next"] = False
                uc.mem_write(BUF, bytes(data))
            elif d == 1:
                assert src == PHYS and n == 64 and (dst & 63) == 0
                old_line = bytes(ram[dst - CP_BASE:dst - CP_BASE + 64])
                new_line = bytes(uc.mem_read(BUF, 64))
                diffs = [i for i in range(64) if old_line[i] != new_line[i]]
                ram[dst - CP_BASE:dst - CP_BASE + 64] = new_line
                st["writes"].append((dst, diffs))
                st["n_writes"] += 1
                if fail_readback_after is not None and st["n_writes"] == fail_readback_after:
                    st["corrupt_next"] = True
            else:
                raise AssertionError(f"bad DMA direction {d}")
            uc.reg_write(X(0), 0)

    def hook_svc(uc, _i, _):
        nr, a0, a1, a2, a3, a4, a5 = (uc.reg_read(X(i)) for i in (8, 0, 1, 2, 3, 4, 5))
        if nr == 56:
            raw = uc.mem_read(a1, 128)
            path = raw[:raw.index(0)].decode()
            if path == "/dev/mem":
                r = 4
            elif path.endswith("readcheck_result.txt"):
                r = 3
            elif path.startswith("/proc/"):
                r = 5
                st["fds"][5] = [b"im.elf\x00", 0]
            else:
                r = -2
        elif nr == 63:
            if a0 in st["fds"]:
                b_arr, pos = st["fds"][a0]
                chunk = b_arr[pos:pos + a2]
                if chunk:
                    uc.mem_write(a1, chunk)
                st["fds"][a0][1] = pos + len(chunk)
                r = len(chunk)
            else:
                r = 0
        elif nr == 64:
            if a0 == 3:
                st["out"].extend(uc.mem_read(a1, a2))
            r = a2
        elif nr == 222:
            assert a4 == 4 and a5 == PHYS
            r = BUF
        elif nr in (57, 61, 78, 160, 215, 172, 173, 174, 175, 176, 177):
            r = 0 if nr != 172 else 100
        else:
            r = -38
        uc.reg_write(X(0), r & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_CODE, hook_code, STUB, STUB + 48)
    mu.hook_add(UC_HOOK_INTR, hook_svc)
    for fn in init:
        mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0x80000)
        mu.reg_write(A.UC_ARM64_REG_LR, STOP)
        mu.emu_start(fn, STOP, count=20_000_000)
    return st["out"].decode("utf8", "replace"), st["writes"], st["alloc"]


def _thumb_run_awb_consumer(ram: bytearray, fp_mode: int, amb_bias: int = 13, wh_bias: int = 13) -> tuple[int, int, int]:
    """Run real cpapp-b.bin Thumb-2 consumer 0x23a92c..0x23a956."""
    from unicorn import UC_ARCH_ARM, UC_MODE_THUMB, Uc
    from unicorn import arm_const as A32

    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    img_base, img_size = 0x100000, 0x300000
    r6_base, stack_base, stop = 0x2000000, 0x3000000, 0x23A956
    mu.mem_map(img_base, img_size)
    mu.mem_write(CP_BASE, bytes(ram[0:0x200000]))
    mu.mem_map(r6_base, 0x2000)
    mu.mem_map(stack_base, 0x4000)

    mu.mem_write(r6_base + 0x161, b"\x55")
    mu.mem_write(r6_base + 0x930, bytes([wh_bias & 0xFF, amb_bias & 0xFF, 0x19, 0x22]))

    mu.reg_write(A32.UC_ARM_REG_SP, stack_base + 0x100)
    mu.reg_write(A32.UC_ARM_REG_R6, r6_base)
    mu.reg_write(A32.UC_ARM_REG_R8, r6_base + 0x400)
    mu.reg_write(A32.UC_ARM_REG_R11, fp_mode)
    mu.reg_write(A32.UC_ARM_REG_R0, 0)
    mu.reg_write(A32.UC_ARM_REG_R1, 0x77)
    mu.reg_write(A32.UC_ARM_REG_R3, 0x88)

    mu.emu_start(0x23A92C | 1, stop, count=100)
    r0 = mu.reg_read(A32.UC_ARM_REG_R0)
    r1 = mu.reg_read(A32.UC_ARM_REG_R1)
    r3 = mu.reg_read(A32.UC_ARM_REG_R3)
    return r0, r1, r3


class AwbFx2A7ivTests(unittest.TestCase):
    def test_design_header_and_elf_pins(self):
        design = json.loads(DESIGN.read_text(encoding="utf8"))
        self.assertEqual(design, json.loads(CONTRIB_DESIGN.read_text(encoding="utf8")))
        self.assertEqual(design["design"], "awb_fx2_a7iv_v1")
        self.assertFalse(design["persistent_writes"])
        self.assertEqual(design["apply_order"], ["0x23a940", "0x23a93c", "0x23a948"])
        self.assertEqual(design["putback_order"], ["0x23a948", "0x23a93c", "0x23a940"])
        hdr = HEADER.read_text(encoding="utf8")
        self.assertIn('#define WORDS_DESIGN "awb_fx2_a7iv_v1"', hdr)
        for s in design["sites"]:
            self.assertIn(s["ram_address"], hdr)
        for lvl in (16, 17):
            name, sha = R.DESIGN_LIBS["awb_fx2_a7iv_v1"][lvl]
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
        self.assertIn("--awb", ui["extra"])
        act_args = [tuple(a["args"]) for a in ui["actions"]]
        self.assertIn(("--awb-only",), act_args)
        self.assertIn(("--awb-putback",), act_args)
        for rel in ("macos/awb_fx2_apply.command", "macos/awb_fx2_putback.command",
                    "windows/awb_fx2_apply.cmd", "windows/awb_fx2_putback.cmd"):
            self.assertTrue((ROOT / rel).is_file(), rel)
        for cmd in (["--awb-only", "--selftest"], ["--awb-putback", "--selftest"],
                    ["--awb-only", "--dry-run"], ["--nr-on", "--no-ddx-fix", "--awb", "--selftest"]):
            r = subprocess.run([sys.executable, "-I", "-B", str(CT6 / "open_gate_apply.py"), *cmd],
                               capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, f"{cmd}: {r.stderr}")

    @unittest.skipUnless(HAS_UNICORN, "unicorn missing")
    def test_unicorn_dma_lifecycle_refusals_and_consumer(self):
        design = json.loads(DESIGN.read_text(encoding="utf8"))
        ram = _load_cp_mem(design)
        stock_snap = bytes(ram)
        lib16 = CT6 / "helper" / R.DESIGN_LIBS["awb_fx2_a7iv_v1"][16][0]
        lib17 = CT6 / "helper" / R.DESIGN_LIBS["awb_fx2_a7iv_v1"][17][0]

        # Write order on apply matches design["apply_order"] (3 distinct cache lines)
        out16, w16, alloc16 = _emulate_dma_elf(lib16, ram)
        self.assertEqual(alloc16, 0)
        self.assertIn("DONE: every site holds the target bytes (apply)", out16)
        self.assertEqual([w[0] for w in w16], [int(x, 16) & ~63 for x in design["apply_order"]])
        for s in design["sites"]:
            off = int(s["ram_address"], 16) - CP_BASE
            self.assertEqual(bytes(ram[off:off + 4]).hex(), s["new"])

        # Idempotent apply
        out16b, w16b, alloc16b = _emulate_dma_elf(lib16, ram)
        self.assertEqual(alloc16b, 0)
        self.assertIn("NOTHING TO DO:", out16b)
        self.assertEqual(w16b, [])

        # Reverse order on putback restores exact stock bytes
        out17, w17, alloc17 = _emulate_dma_elf(lib17, ram)
        self.assertEqual(alloc17, 0)
        self.assertIn("DONE: every site holds the target bytes (put back)", out17)
        self.assertEqual([w[0] for w in w17], [int(x, 16) & ~63 for x in design["putback_order"]])
        self.assertEqual(bytes(ram), stock_snap)

        # Idempotent putback
        out17b, w17b, _ = _emulate_dma_elf(lib17, ram)
        self.assertIn("NOTHING TO DO:", out17b)
        self.assertEqual(w17b, [])

        # Tampered guard and tampered site refusals
        bad_guard = bytearray(stock_snap)
        g0 = int(design["guards"][0]["ram_address"], 16) - CP_BASE
        bad_guard[g0] ^= 0xFF
        out_bg, w_bg, a_bg = _emulate_dma_elf(lib16, bad_guard)
        self.assertEqual(a_bg, 0)
        self.assertIn("not as expected; nothing is written", out_bg)
        self.assertEqual(w_bg, [])

        bad_site = bytearray(stock_snap)
        s0 = int(design["sites"][0]["ram_address"], 16) - CP_BASE
        bad_site[s0] ^= 0xFF
        out_bs, w_bs, a_bs = _emulate_dma_elf(lib16, bad_site)
        self.assertEqual(a_bs, 0)
        self.assertIn("holds neither", out_bs)
        self.assertEqual(w_bs, [])

        # Rollback on mid-apply readback failure
        rb_ram = bytearray(stock_snap)
        out_rb, w_rb, a_rb = _emulate_dma_elf(lib16, rb_ram, fail_readback_after=2)
        self.assertEqual(a_rb, 0)
        self.assertIn("NOT DONE:", out_rb)
        self.assertGreaterEqual(len(w_rb), 2)
        self.assertEqual(bytes(rb_ram), stock_snap)

        # Real cpapp-b.bin Thumb-2 consumer behavior
        if os.environ.get("A7IV_CPAPP_B") and Path(os.environ["A7IV_CPAPP_B"]).is_file():
            # Stock
            _, r1_s0, r3_s0 = _thumb_run_awb_consumer(bytearray(stock_snap), 0, amb_bias=13, wh_bias=21)
            _, r1_s1, r3_s1 = _thumb_run_awb_consumer(bytearray(stock_snap), 1, amb_bias=13, wh_bias=21)
            _, r1_s2, r3_s2 = _thumb_run_awb_consumer(bytearray(stock_snap), 2, amb_bias=13, wh_bias=21)
            self.assertEqual((r1_s0, r3_s0), (0, 0))
            self.assertEqual((r1_s1, r3_s1), (13, 0x22))
            self.assertEqual((r1_s2, r3_s2), (21, 0x19))

            # Intermediate state after ONLY 0x23a940 written: fp=2 runs without crashing, r1/r3 still valid
            mid_ram = bytearray(stock_snap)
            off0 = int("0x23a940", 16) - CP_BASE
            mid_ram[off0:off0 + 4] = bytes.fromhex(design["sites"][0]["new"])
            r0_mid, _, r3_mid = _thumb_run_awb_consumer(mid_ram, 2, amb_bias=13, wh_bias=21)
            self.assertEqual((r0_mid, r3_mid), (0x55, 0x19))

            # Patched via level 16
            patched_ram = bytearray(stock_snap)
            _emulate_dma_elf(lib16, patched_ram)
            _, r1_p0, r3_p0 = _thumb_run_awb_consumer(patched_ram, 0, amb_bias=13, wh_bias=21)
            _, r1_p1, r3_p1 = _thumb_run_awb_consumer(patched_ram, 1, amb_bias=13, wh_bias=21)
            _, r1_p2, r3_p2 = _thumb_run_awb_consumer(patched_ram, 2, amb_bias=13, wh_bias=21)
            self.assertEqual((r1_p0, r3_p0), (0, 0))
            self.assertEqual((r1_p1, r3_p1), (0xFF, 0x22))   # -1 via sxtab
            self.assertEqual((r1_p2, r3_p2), (0x61, 0x19))   # +97 via sxtab

            # Restored via level 17
            _emulate_dma_elf(lib17, patched_ram)
            _, r1_r2, r3_r2 = _thumb_run_awb_consumer(patched_ram, 2, amb_bias=13, wh_bias=21)
            self.assertEqual((r1_r2, r3_r2), (21, 0x19))
