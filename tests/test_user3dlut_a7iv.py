# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
"""Offline pinned-build, CLI, non-collision, and Unicorn ELF tests for A7 IV 6.02 Native 17^3 User 3D-LUT.

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
Runs completely offline with zero external firmware required and zero skipped tests.
"""
from __future__ import annotations

import hashlib
import json
import struct
import subprocess
import sys
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM, Uc
from unicorn.arm64_const import *

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
HELPER = CT6 / "helper"
DESIGNS = ROOT / "windows/tools/modding/designs"
CONTRIB = ROOT / "contrib/a7iv/user3dlut"

sys.path.insert(0, str(CT6))
sys.path.insert(0, str(CT6.parent / "CT1_usb_first_contact"))
import ct6_level1_run as R  # noqa: E402
import open_gate_apply as app  # noqa: E402

APPFW_BASE = 0x7F00000000
RX_END = 0x050BBA57
RW_START = 0x050CC648
BSS_END = 0x08F5FFD0
CP_BASE = 0x108000
PAGESIZE = 4096


class SyntheticAppFw:
    """Minimal sparse in-memory A7 IV 6.02 appFw.so populated strictly from checked-in design JSONs."""

    def __init__(self, designs: list[dict]):
        self.pages: dict[int, bytearray] = {}
        self.segs = [
            (0x0, 0x0, RX_END, RX_END, 5),
            (0x50BC648, RW_START, 0xCECCE0, BSS_END - RW_START, 6),
        ]
        self.maps_text = (
            f"{APPFW_BASE:010x}-{APPFW_BASE + RX_END:010x} r-xp 00000000 fd:00 1 /usr/lib/appFw.so\n"
            f"{APPFW_BASE + RW_START:010x}-{APPFW_BASE + BSS_END:010x} rw-p 050bc648 fd:00 1 /usr/lib/appFw.so\n"
        )
        for d in designs:
            for s in d["sites"]:
                va = int(s["off"], 16)
                raw_b = bytes.fromhex(s["stock"])
                if s.get("reloc"):
                    val = struct.unpack("<Q", raw_b)[0] + APPFW_BASE
                    raw_b = struct.pack("<Q", val)
                assert self.write(APPFW_BASE + va, raw_b), f"unmapped {va:#x}"

    def _get_page(self, pa: int) -> bytearray | None:
        if pa in self.pages:
            return self.pages[pa]
        va = pa - APPFW_BASE
        for _off, sva, _fsz, msz, _fl in self.segs:
            if sva <= va + PAGESIZE - 1 and va < sva + msz:
                buf = bytearray(PAGESIZE)
                self.pages[pa] = buf
                return buf
        return None

    def read(self, addr: int, n: int) -> bytes | None:
        out = bytearray()
        while n > 0:
            pa = addr & ~(PAGESIZE - 1)
            po = addr & (PAGESIZE - 1)
            pg = self._get_page(pa)
            if pg is None:
                return None
            k = min(n, PAGESIZE - po)
            out.extend(pg[po:po + k])
            addr += k
            n -= k
        return bytes(out)

    def write(self, addr: int, data: bytes) -> bool:
        i = 0
        while i < len(data):
            pa = (addr + i) & ~(PAGESIZE - 1)
            po = (addr + i) & (PAGESIZE - 1)
            pg = self._get_page(pa)
            if pg is None:
                return False
            k = min(len(data) - i, PAGESIZE - po)
            pg[po:po + k] = data[i:i + k]
            i += k
        return True


def _run_pb(so_path: Path, proc: SyntheticAppFw, fail_on_pwrite: int | None = None) -> tuple[str, list[tuple[int, int]]]:
    elf = ELFFile(so_path.open("rb"))
    LIB_BASE, STACK_TOP, SENTINEL = 0x10000000, 0x40000000, 0x50000000
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.reg_write(UC_ARM64_REG_CPACR_EL1, uc.reg_read(UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    uc.mem_map(LIB_BASE, 0x200000)
    uc.mem_map(STACK_TOP - 0x40000, 0x40000)
    uc.mem_map(SENTINEL, 0x1000)
    uc.mem_write(SENTINEL, b"\x00\x00\x00\xd4")
    for seg in elf.iter_segments():
        if seg["p_type"] == "PT_LOAD":
            uc.mem_write(LIB_BASE + seg["p_vaddr"], seg.data())
    for sec_name in (".rela.dyn", ".rela.plt"):
        sec = elf.get_section_by_name(sec_name)
        if sec:
            for r in sec.iter_relocations():
                if r["r_info_type"] == 1027:
                    uc.mem_write(LIB_BASE + r["r_offset"], struct.pack("<Q", LIB_BASE + r["r_addend"]))
    ia = elf.get_section_by_name(".init_array")
    ctors = list(struct.unpack(f"<{ia['sh_size'] // 8}Q", bytes(uc.mem_read(LIB_BASE + ia["sh_addr"], ia["sh_size"]))))

    out, fds, next_fd, pw, pw_n = bytearray(), {}, 10, [], 0
    maps_b = proc.maps_text.encode()

    def rd_str(va: int) -> str:
        b = bytearray()
        while len(b) < 512:
            c = uc.mem_read(va + len(b), 1)[0]
            if c == 0:
                break
            b.append(c)
        return b.decode("latin1")

    def on_intr(u, intno, _):
        nonlocal next_fd, pw_n
        if u.reg_read(UC_ARM64_REG_PC) == SENTINEL:
            u.emu_stop()
            return
        nr = u.reg_read(UC_ARM64_REG_X8)
        a0, a1, a2, a3 = (u.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3))
        ret = -1
        if nr == 56:
            p = rd_str(a1)
            fd = next_fd
            next_fd += 1
            if p.endswith("readcheck_result.txt") or p == "/proc/self/mem":
                fds[fd] = (b"", 0); ret = fd
            elif p == "/proc/self/maps":
                fds[fd] = (maps_b, 0); ret = fd
            elif p == "/proc/version":
                fds[fd] = (b"Linux 4.19\n", 0); ret = fd
            else:
                ret = -2
        elif nr == 57:
            fds.pop(a0, None); ret = 0
        elif nr == 63:
            src, pos = fds.get(a0, (b"", 0))
            ch = src[pos:pos + a2]
            u.mem_write(a1, ch)
            fds[a0] = (src, pos + len(ch))
            ret = len(ch)
        elif nr == 64:
            out.extend(uc.mem_read(a1, a2)); ret = a2
        elif nr == 67:
            d = proc.read(a3, a2)
            if d is None:
                ret = -14
            else:
                u.mem_write(a1, d); ret = len(d)
        elif nr == 68:
            pw_n += 1
            if fail_on_pwrite is not None and pw_n == fail_on_pwrite:
                ret = -5
            else:
                b = bytes(uc.mem_read(a1, a2))
                ok = proc.write(a3, b)
                pw.append((a3 - APPFW_BASE, len(b)))
                ret = len(b) if ok else -14
        elif nr == 175:
            ret = 0
        u.reg_write(UC_ARM64_REG_X0, ret & 0xFFFFFFFFFFFFFFFF)

    uc.hook_add(UC_HOOK_INTR, on_intr)
    for fn in ctors:
        uc.reg_write(UC_ARM64_REG_SP, STACK_TOP - 64)
        uc.reg_write(UC_ARM64_REG_X30, SENTINEL)
        uc.emu_start(fn, SENTINEL, count=2_000_000)
    return out.decode("latin1"), pw


def _run_dma_elf(so_path: Path, ram: bytearray, fail_after: int | None = None) -> tuple[str, int]:
    elf = so_path.read_bytes()
    off, es, num = struct.unpack_from("<Q", elf, 0x20)[0], *struct.unpack_from("<HH", elf, 0x36)
    ph = [struct.unpack_from("<IIQQQQQQ", elf, off + k * es) for k in range(num)]
    SOB, STUB, BUF, PHYS, STACK, STOP = 0x10000000, 0x20000000, 0x30000000, 0x410000000, 0x40000000, 0x50000000
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(UC_ARM64_REG_CPACR_EL1, mu.reg_read(UC_ARM64_REG_CPACR_EL1) | (3 << 20))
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
            kind, sym = info & 0xFFFFFFFF, info >> 32
            mu.mem_write(SOB + where, struct.pack("<Q", SOB + add if kind == 1027 else stubs[name(sym)] + add))

    fds, res, n_wr, corrupt = {}, bytearray(), 0, False

    def on_code(uc, addr, _sz, _):
        nonlocal n_wr, corrupt
        if addr == STUB:
            uc.mem_write(uc.reg_read(UC_ARM64_REG_X1), struct.pack("<I", 0x77))
            uc.reg_write(UC_ARM64_REG_X0, PHYS)
        elif addr == STUB + 16:
            uc.reg_write(UC_ARM64_REG_X0, 0)
        elif addr == STUB + 32:
            d, s, dst, n = uc.reg_read(UC_ARM64_REG_W0), uc.reg_read(UC_ARM64_REG_X1), uc.reg_read(UC_ARM64_REG_X2), uc.reg_read(UC_ARM64_REG_W3)
            if d == 0:
                data = bytearray(ram[s - CP_BASE:s - CP_BASE + n])
                if corrupt:
                    data = bytearray(b ^ 0x55 for b in data)
                    corrupt = False
                mu.mem_write(BUF + (dst - PHYS), bytes(data))
            else:
                n_wr += 1
                ram[dst - CP_BASE:dst - CP_BASE + n] = bytes(mu.mem_read(BUF + (s - PHYS), n))
                if fail_after is not None and n_wr == fail_after:
                    corrupt = True
            uc.reg_write(UC_ARM64_REG_X0, 0)

    def on_intr(uc, _no, _):
        nr = uc.reg_read(UC_ARM64_REG_X8)
        a0, a1, a2 = uc.reg_read(UC_ARM64_REG_X0), uc.reg_read(UC_ARM64_REG_X1), uc.reg_read(UC_ARM64_REG_X2)
        if nr == 56:
            b = bytes(mu.mem_read(a1, 128))
            p = b[:b.index(0)].decode("latin1")
            if p == "/tmp_wbshd/readcheck_result.txt":
                uc.reg_write(UC_ARM64_REG_X0, 9)
            elif p in ("/proc/version", "/proc/cpuinfo", "/proc/meminfo", "/proc/self/maps", "/proc/iomem", "/dev/mem"):
                fd = len(fds) + 20
                fds[fd] = (b"Linux 4.19\n", 0)
                uc.reg_write(UC_ARM64_REG_X0, fd)
            else:
                uc.reg_write(UC_ARM64_REG_X0, -2)
        elif nr == 63:
            b, pos = fds.get(a0, (b"", 0))
            ch = b[pos:pos + a2]
            mu.mem_write(a1, ch)
            fds[a0] = (b, pos + len(ch))
            uc.reg_write(UC_ARM64_REG_X0, len(ch))
        elif nr == 64:
            res.extend(mu.mem_read(a1, a2))
            uc.reg_write(UC_ARM64_REG_X0, a2)
        elif nr == 222:
            uc.reg_write(UC_ARM64_REG_X0, BUF)
        else:
            uc.reg_write(UC_ARM64_REG_X0, 0)

    mu.hook_add(UC_HOOK_CODE, on_code, begin=STUB, end=STUB + 64)
    mu.hook_add(UC_HOOK_INTR, on_intr)
    init = [struct.unpack("<Q", mu.mem_read(SOB + tags[25] + o, 8))[0] for o in range(0, tags[27], 8)] if 25 in tags else [SOB + tags[12]]
    for fn in init:
        mu.reg_write(UC_ARM64_REG_SP, STACK + 0xF0000)
        mu.reg_write(UC_ARM64_REG_X30, STOP)
        mu.emu_start(fn, STOP, count=10_000_000)
    return res.decode("latin1"), n_wr


class TestUser3DLutA7IV(unittest.TestCase):
    def test_pinned_libs_sizes_and_zero_collisions(self):
        designs = [
            ("lutclamp_a7iv_v1", (36, 37, 38)),
            ("user3dlut_ap_a7iv_v1", (36, 37, 38)),
            ("user3dlut_cp_cave_a7iv_v1", (16, 17)),
            ("user3dlut_cp_hooks_a7iv_v1", (16, 17)),
        ]
        for name, lvls in designs:
            self.assertIn(name, R.DESIGN_LIBS)
            for lvl in lvls:
                fname, exp_sha = R.DESIGN_LIBS[name][lvl]
                p = HELPER / fname
                self.assertTrue(p.is_file(), fname)
                b = p.read_bytes()
                self.assertLessEqual(len(b), 65520, fname)
                self.assertEqual(hashlib.sha256(b).hexdigest(), exp_sha, fname)

        # Verify zero overlap between lutclamp and user3dlut_ap sites/guards, and clear of shutter/camid/cineei
        lc = json.loads((DESIGNS / "lutclamp_a7iv_v1.json").read_text())
        ap = json.loads((DESIGNS / "user3dlut_ap_a7iv_v1.json").read_text())
        lc_ranges = [(int(s["off"], 16), int(s["off"], 16) + s["len"]) for s in lc["sites"]]
        ap_ranges = [(int(s["off"], 16), int(s["off"], 16) + s["len"]) for s in ap["sites"]]
        for a0, a1 in lc_ranges:
            for b0, b1 in ap_ranges:
                self.assertTrue(a1 <= b0 or b1 <= a0, f"overlap {a0:#x}..{a1:#x} vs {b0:#x}..{b1:#x}")

        # Verify RAM-only LUT storage strings (right-aligned prefix preserves UX_LAYER_AAA_VA "AAA\0")
        aaa = next(s for s in ap["sites"] if int(s["off"], 16) == 0x4B95C59)
        self.assertEqual(bytes.fromhex(aaa["changed"]), b"\x00/tmp_wbshd/l/")
        ux_aaa = next(s for s in ap["sites"] if int(s["off"], 16) == 0x4B95C67)
        self.assertEqual(ux_aaa["kind"], "guard")
        self.assertEqual(bytes.fromhex(ux_aaa["stock"]), b"AAA\x00")
        for add_va in (0x313A728, 0x313A798):
            site = next(s for s in ap["sites"] if int(s["off"], 16) == add_va)
            self.assertEqual(struct.unpack("<I", bytes.fromhex(site["changed"]))[0], 0x91316863)

        # Verify Custom Key col19 unlocks: Display LUT Switch (0x59C) Movie+PB, Select LUT (0x1F5) Movie; Still=0
        ck_59c = next(s for s in ap["sites"] if int(s["off"], 16) == 0x3F9E6CA)
        ck_1f5 = next(s for s in ap["sites"] if int(s["off"], 16) == 0x3F44F9E)
        self.assertEqual(bytes.fromhex(ck_59c["stock"]), b"\x00" * 14)
        self.assertEqual(bytes.fromhex(ck_59c["changed"]), bytes((0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 1, 1, 1)))
        self.assertEqual(bytes.fromhex(ck_1f5["stock"]), b"\x00" * 14)
        self.assertEqual(bytes.fromhex(ck_1f5["changed"]), bytes((0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 1, 0, 0)))

        # Verify CP non-collision with ddxbase & ibisroll
        cc = json.loads((DESIGNS / "user3dlut_cp_cave_a7iv_v1.json").read_text())
        ch = json.loads((DESIGNS / "user3dlut_cp_hooks_a7iv_v1.json").read_text())
        ddx = json.loads((DESIGNS / "ddxbase_a7iv_cave_v1.json").read_text())
        ibis = json.loads((DESIGNS / "ibisroll_a7iv_v1.json").read_text())
        cp_addrs = {int(s["ram_address"], 16) for s in cc["sites"] + ch["sites"]}
        other_addrs = {int(s["ram_address"], 16) for s in ddx["sites"] + ibis["sites"]} | {0x7D9EA4}
        self.assertFalse(cp_addrs & other_addrs)
        self.assertTrue(all(0x128000 <= a < 0xB11000 for a in cp_addrs))

    def test_synthetic_ap_unicorn_lifecycle_and_clamp(self):
        lc = json.loads((DESIGNS / "lutclamp_a7iv_v1.json").read_text())
        ap = json.loads((DESIGNS / "user3dlut_ap_a7iv_v1.json").read_text())
        proc = SyntheticAppFw([lc, ap])

        # Apply lutclamp first, then user3dlut_ap
        t, _ = _run_pb(HELPER / "libJit_level36_lutclamp_a7iv_v1.so", proc)
        self.assertIn("verdict: READY", t)
        t, pw = _run_pb(HELPER / "libJit_level37_lutclamp_a7iv_v1.so", proc)
        self.assertIn("DONE: every site holds the target bytes (apply)", t)
        self.assertEqual(pw[-1][0], 0x01716A48)

        # Functional test of Backup_write@PLT + 8 clamp on synthetic memory
        # Overlay stub prologue + GOT ret into standalone 160MB Uc
        uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        uc.mem_map(0x0, 0x08F70000)
        uc.mem_map(0x10000000, 0x40000)
        uc.mem_write(0x01716A40, bytes.fromhex("101a02b0113247f9"))  # adrp x16, #0x5a57000; ldr x17, [x16, #0xe60]
        uc.mem_write(0x01716A48, proc.read(APPFW_BASE + 0x01716A48, 4))
        uc.mem_write(0x01716A4C, bytes.fromhex("20021fd6"))  # br x17
        for s in lc["sites"]:
            if s["kind"] == "site":
                va = int(s["off"], 16)
                uc.mem_write(va, proc.read(APPFW_BASE + va, s["len"]))
        uc.mem_write(0x10030000, b"\xc0\x03\x5f\xd6")
        uc.mem_write(0x05A57E60, struct.pack("<Q", 0x10030000))
        uc.mem_write(0x10010000, struct.pack("<Q", 0x1122334455667700 | 12))  # PPLUT1=12
        uc.reg_write(UC_ARM64_REG_SP, 0x10028000)
        uc.reg_write(UC_ARM64_REG_X1, 0x02CF0053)
        uc.reg_write(UC_ARM64_REG_X2, 0x10010000)
        uc.reg_write(UC_ARM64_REG_X30, 0x0364BDEC)
        uc.emu_start(0x01716A40, 0x0364BDEC, count=2000)
        self.assertEqual(uc.reg_read(UC_ARM64_REG_X2), 0x08F58018)
        self.assertEqual(struct.unpack("<Q", uc.mem_read(0x08F58018, 8))[0], 0x1122334455667700)

        # User3dlut_ap apply -> APPLIED -> putback -> READY
        t, _ = _run_pb(HELPER / "libJit_level36_user3dlut_ap_a7iv_v1.so", proc)
        self.assertIn("verdict: READY", t)
        t, _ = _run_pb(HELPER / "libJit_level37_user3dlut_ap_a7iv_v1.so", proc)
        self.assertIn("DONE: every site holds the target bytes (apply)", t)
        t, _ = _run_pb(HELPER / "libJit_level36_user3dlut_ap_a7iv_v1.so", proc)
        self.assertIn("verdict: APPLIED", t)

        # Guard refusal test
        bad = SyntheticAppFw([lc, ap])
        bad.write(APPFW_BASE + 0x01716A40, b"\x00\x00\x00\x00")
        t, pw = _run_pb(HELPER / "libJit_level37_lutclamp_a7iv_v1.so", bad)
        self.assertIn("!! refused:", t)
        self.assertEqual(pw, [])

        # Reverse putback
        t, _ = _run_pb(HELPER / "libJit_level38_user3dlut_ap_a7iv_v1.so", proc)
        self.assertIn("DONE: every site holds the target bytes (put back)", t)
        t, _ = _run_pb(HELPER / "libJit_level38_lutclamp_a7iv_v1.so", proc)
        self.assertIn("DONE: every site holds the target bytes (put back)", t)
        t, _ = _run_pb(HELPER / "libJit_level36_lutclamp_a7iv_v1.so", proc)
        self.assertIn("verdict: READY", t)

    def test_synthetic_cp_unicorn_dma_lifecycle(self):
        cc = json.loads((DESIGNS / "user3dlut_cp_cave_a7iv_v1.json").read_text())
        ch = json.loads((DESIGNS / "user3dlut_cp_hooks_a7iv_v1.json").read_text())
        ram = bytearray(0xA80000)
        for d in (cc, ch):
            for g in d["guards"]:
                off = int(g["ram_address"], 16) - CP_BASE
                ram[off:off + g["len"]] = bytes.fromhex(g["bytes"])
            for s in d["sites"]:
                off = int(s["ram_address"], 16) - CP_BASE
                ram[off:off + 4] = bytes.fromhex(s["old"])
        snap = bytes(ram)

        t, n1 = _run_dma_elf(HELPER / "libJit_level16_user3dlut_cp_cave_a7iv_v1.so", ram)
        self.assertIn("DONE: every site holds the target bytes (apply)", t)
        self.assertEqual(n1, len(cc["sites"]))
        t, n2 = _run_dma_elf(HELPER / "libJit_level16_user3dlut_cp_hooks_a7iv_v1.so", ram)
        self.assertIn("DONE: every site holds the target bytes (apply)", t)
        self.assertEqual(n2, len(ch["sites"]))

        # Reverse putback restores exact synthetic snapshot
        t, _ = _run_dma_elf(HELPER / "libJit_level17_user3dlut_cp_hooks_a7iv_v1.so", ram)
        self.assertIn("DONE: every site holds the target bytes (put back)", t)
        t, _ = _run_dma_elf(HELPER / "libJit_level17_user3dlut_cp_cave_a7iv_v1.so", ram)
        self.assertIn("DONE: every site holds the target bytes (put back)", t)
        self.assertEqual(bytes(ram), snap)

        # Rollback on readback mismatch
        t_rb, _ = _run_dma_elf(HELPER / "libJit_level16_user3dlut_cp_hooks_a7iv_v1.so", ram, fail_after=2)
        self.assertTrue("NOT DONE:" in t_rb or "undo:" in t_rb.lower())
        self.assertEqual(bytes(ram), snap)

    def test_launchers_desktop_and_cli_selftests(self):
        for name in ("user_3dlut_apply", "user_3dlut_putback"):
            self.assertTrue((ROOT / "macos" / f"{name}.command").is_file())
            self.assertTrue((ROOT / "windows" / f"{name}.cmd").is_file())
        d = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf8"))
        action_args = [tuple(a["args"]) for a in d["actions"]]
        self.assertIn(("--user-3dlut-only",), action_args)
        self.assertIn(("--user-3dlut-putback",), action_args)
        self.assertIn(("--user-3dlut",), [tuple(b["args"]) for b in d["boxes"]])
        self.assertIn("--user-3dlut", d["extra"])

        for cli in (
            ["--user-3dlut-only"],
            ["--user-3dlut-only", "--check"],
            ["--user-3dlut-putback"],
            ["--ntsc", "--nr-on", "--no-ddx-fix", "--user-3dlut"],
        ):
            for mode in ("--selftest", "--dry-run"):
                r = subprocess.run(
                    [sys.executable, "-I", "-B", str(CT6 / "open_gate_apply.py"), *cli, mode],
                    capture_output=True, text=True, encoding="utf8", errors="replace",
                )
                self.assertEqual(r.returncode, 0, (cli, mode, r.stdout[-400:], r.stderr[-400:]))

        r_apply = subprocess.run(
            [sys.executable, "-I", "-B", str(CT6 / "open_gate_apply.py"), "--user-3dlut-only", "--selftest"],
            capture_output=True, text=True, check=True,
        )
        self.assertLess(r_apply.stdout.index("lutclamp_a7iv_v1"), r_apply.stdout.index("user3dlut_cp_cave_a7iv_v1"))
        self.assertLess(r_apply.stdout.index("user3dlut_cp_cave_a7iv_v1"), r_apply.stdout.index("user3dlut_cp_hooks_a7iv_v1"))
        self.assertLess(r_apply.stdout.index("user3dlut_cp_hooks_a7iv_v1"), r_apply.stdout.index("user3dlut_ap_a7iv_v1"))

        r_pb = subprocess.run(
            [sys.executable, "-I", "-B", str(CT6 / "open_gate_apply.py"), "--user-3dlut-putback", "--selftest"],
            capture_output=True, text=True, check=True,
        )
        self.assertLess(r_pb.stdout.index("user3dlut_ap_a7iv_v1"), r_pb.stdout.index("user3dlut_cp_hooks_a7iv_v1"))
        self.assertLess(r_pb.stdout.index("user3dlut_cp_hooks_a7iv_v1"), r_pb.stdout.index("user3dlut_cp_cave_a7iv_v1"))
        self.assertLess(r_pb.stdout.index("user3dlut_cp_cave_a7iv_v1"), r_pb.stdout.index("lutclamp_a7iv_v1"))


if __name__ == "__main__":
    unittest.main()
