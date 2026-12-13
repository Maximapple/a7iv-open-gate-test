# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
"""AArch64 Unicorn real-binary hook + ELF lifecycle verification for lutclamp_a7iv_v1.

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

import hashlib
import struct
import sys
import os
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM64, UC_HOOK_INTR, UC_MODE_ARM, Uc
from unicorn.arm64_const import *

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
HELPER = REPO / "windows" / "tools" / "camera_tests" / "CT6_memory_read_check" / "helper"

A7IV_SHA = "1e1b9202eaa69198f20df03dbfdab2f103b206cc4ebcd2e7bd817e6a710018a2"
APPFW_BASE = 0x7F00000000
RX_END = 0x050BBA57
RW_OFF = 0x50BC648
RW_VA = 0x050CC648
RW_FSZ = 0x00CECCE0
RW_END = 0x08F5FFD0

STUB = 0x01716A40
HOOK_VA = STUB + 8
STUB_GOT = 0x05A57E60
THREAD_RET = 0x0364BDEC
WRAPPER = 0x0364BE28
WRAPPER_RETS = (0x0308BE94, 0x030A27A4, 0x030A3358, 0x030B7BD8, 0x030B7F4C)

CAVE = 0x016ED010
SLOT_PP_WRK = 0x08F58010
SLOT_PP_THR = 0x08F58018
SLOT_ZERO_WRK = 0x08F58020
SLOT_ZERO_THR = 0x08F58028

PAGESIZE = 4096


class SparseAppFw:
    def __init__(self, raw: bytes | None = None):
        self.pages: dict[int, bytearray] = {}
        self.raw = raw
        self.maps_text = (
            f"{APPFW_BASE:010x}-{APPFW_BASE + RX_END:010x} r-xp 00000000 fd:00 1 /usr/lib/appFw.so\n"
            f"{APPFW_BASE + RW_VA:010x}-{APPFW_BASE + RW_END:010x} rw-p 050bc648 fd:00 1 /usr/lib/appFw.so\n"
        )

    def _page(self, pa: int) -> bytearray | None:
        if pa in self.pages:
            return self.pages[pa]
        va = pa - APPFW_BASE
        if not ((0 <= va < RX_END) or (RW_VA <= va < RW_END)):
            return None
        buf = bytearray(PAGESIZE)
        if self.raw is not None:
            for c in range(PAGESIZE):
                v = va + c
                if 0 <= v < RX_END:
                    buf[c] = self.raw[v]
                elif RW_VA <= v < RW_VA + RW_FSZ:
                    buf[c] = self.raw[RW_OFF + (v - RW_VA)]
        self.pages[pa] = buf
        return buf

    def read(self, addr: int, n: int) -> bytes | None:
        out = bytearray()
        while n > 0:
            pa = addr & ~(PAGESIZE - 1)
            po = addr & (PAGESIZE - 1)
            pg = self._page(pa)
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
            pg = self._page(pa)
            if pg is None:
                return False
            k = min(len(data) - i, PAGESIZE - po)
            pg[po:po + k] = data[i:i + k]
            i += k
        return True


def run_pb_elf(so_path: Path, proc: SparseAppFw, fail_on_pwrite: int | None = None) -> tuple[str, list[tuple[int, int]]]:
    data = so_path.read_bytes()
    elf = ELFFile(so_path.open("rb"))
    assert elf.get_section_by_name(".dynamic") is None or True

    LIB_BASE = 0x10000000
    STACK_TOP = 0x40000000
    SENTINEL = 0x50000000
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.reg_write(UC_ARM64_REG_CPACR_EL1, uc.reg_read(UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    uc.mem_map(LIB_BASE, 0x200000)
    uc.mem_map(STACK_TOP - 0x40000, 0x40000)
    uc.mem_map(SENTINEL, 0x1000)
    uc.mem_write(SENTINEL, b"\x00\x00\x00\xd4")  # svc #0 stop fallback

    for seg in elf.iter_segments():
        if seg["p_type"] == "PT_LOAD":
            uc.mem_write(LIB_BASE + seg["p_vaddr"], seg.data())

    # Apply relative relocations
    for sec_name in (".rela.dyn", ".rela.plt"):
        sec = elf.get_section_by_name(sec_name)
        if sec:
            for r in sec.iter_relocations():
                if r["r_info_type"] == 1027:  # R_AARCH64_RELATIVE
                    uc.mem_write(LIB_BASE + r["r_offset"], struct.pack("<Q", LIB_BASE + r["r_addend"]))

    init_arr = elf.get_section_by_name(".init_array")
    ia_bytes = bytes(uc.mem_read(LIB_BASE + init_arr["sh_addr"], init_arr["sh_size"]))
    ctors = list(struct.unpack(f"<{init_arr['sh_size'] // 8}Q", ia_bytes))

    out_buf = bytearray()
    maps_b = proc.maps_text.encode()
    ver_b = b"Linux version 4.19 emu\n"
    fds: dict[int, tuple[str, int]] = {}
    next_fd = 10
    pwrites: list[tuple[int, int]] = []
    pw_count = 0

    def rd_str(va: int) -> str:
        b = bytearray()
        while len(b) < 512:
            c = uc.mem_read(va + len(b), 1)[0]
            if c == 0:
                break
            b.append(c)
        return b.decode("latin1")

    def on_intr(u, intno, _):
        nonlocal next_fd, pw_count
        if u.reg_read(UC_ARM64_REG_PC) == SENTINEL:
            u.emu_stop()
            return
        nr = u.reg_read(UC_ARM64_REG_X8)
        a0 = u.reg_read(UC_ARM64_REG_X0)
        a1 = u.reg_read(UC_ARM64_REG_X1)
        a2 = u.reg_read(UC_ARM64_REG_X2)
        a3 = u.reg_read(UC_ARM64_REG_X3)
        ret = -1
        if nr == 56:  # openat
            p = rd_str(a1)
            fd = next_fd
            next_fd += 1
            if p.endswith("readcheck_result.txt"):
                fds[fd] = ("res", 0)
                ret = fd
            elif p == "/proc/self/maps":
                fds[fd] = ("maps", 0)
                ret = fd
            elif p == "/proc/version":
                fds[fd] = ("ver", 0)
                ret = fd
            elif p == "/proc/self/mem":
                fds[fd] = ("mem", 0)
                ret = fd
            else:
                ret = -2
        elif nr == 57:  # close
            fds.pop(a0, None)
            ret = 0
        elif nr == 63:  # read
            kind, pos = fds.get(a0, ("", 0))
            src = maps_b if kind == "maps" else ver_b if kind == "ver" else b""
            chunk = src[pos:pos + a2]
            u.mem_write(a1, chunk)
            fds[a0] = (kind, pos + len(chunk))
            ret = len(chunk)
        elif nr == 64:  # write
            out_buf.extend(uc.mem_read(a1, a2))
            ret = a2
        elif nr == 67:  # pread64
            d = proc.read(a3, a2)
            if d is None:
                ret = -14
            else:
                u.mem_write(a1, d)
                ret = len(d)
        elif nr == 68:  # pwrite64
            pw_count += 1
            if fail_on_pwrite is not None and pw_count == fail_on_pwrite:
                ret = -5
            else:
                buf = bytes(uc.mem_read(a1, a2))
                ok = proc.write(a3, buf)
                pwrites.append((a3 - APPFW_BASE, len(buf)))
                ret = len(buf) if ok else -14
        elif nr == 175:  # geteuid
            ret = 0
        u.reg_write(UC_ARM64_REG_X0, ret & 0xFFFFFFFFFFFFFFFF)

    uc.hook_add(UC_HOOK_INTR, on_intr)
    for fn in ctors:
        target = fn if fn >= LIB_BASE else LIB_BASE + fn
        uc.reg_write(UC_ARM64_REG_SP, STACK_TOP - 64)
        uc.reg_write(UC_ARM64_REG_X30, SENTINEL)
        uc.emu_start(target, SENTINEL, count=2_000_000)

    return out_buf.decode("latin1"), pwrites


def run_hook_suite(raw: bytes, applied_proc: SparseAppFw) -> None:
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.mem_map(0x0, 0x08F70000)
    uc.mem_map(0x10000000, 0x40000)
    uc.mem_write(0x0, raw[0:RX_END])
    uc.mem_write(RW_VA, raw[RW_OFF:RW_OFF + RW_FSZ])
    # Overlay cave + hook from SparseAppFw
    cave_bytes = applied_proc.read(APPFW_BASE + CAVE, 352)
    hook_bytes = applied_proc.read(APPFW_BASE + HOOK_VA, 4)
    assert cave_bytes is not None and hook_bytes is not None
    uc.mem_write(CAVE, cave_bytes)
    uc.mem_write(HOOK_VA, hook_bytes)

    FAKE_BK_WRITE = 0x10030000
    uc.mem_write(FAKE_BK_WRITE, b"\xc0\x03\x5f\xd6")  # ret
    uc.mem_write(STUB_GOT, struct.pack("<Q", FAKE_BK_WRITE))

    BUF = 0x10010000
    STACK = 0x10028000
    UPPER = 0x1122334455667700

    def invoke(ret_va: int, bkid: int, val: int | None):
        for s in (SLOT_PP_WRK, SLOT_PP_THR, SLOT_ZERO_WRK, SLOT_ZERO_THR):
            uc.mem_write(s, b"\x00" * 8)
        if val is not None:
            uc.mem_write(BUF, struct.pack("<Q", UPPER | val))
            x2_in = BUF
        else:
            x2_in = 0
        uc.reg_write(UC_ARM64_REG_SP, STACK)
        uc.reg_write(UC_ARM64_REG_X30, ret_va)
        if ret_va == THREAD_RET:
            uc.reg_write(UC_ARM64_REG_X0, bkid >> 16)
            uc.reg_write(UC_ARM64_REG_X1, bkid)
            uc.reg_write(UC_ARM64_REG_X2, x2_in)
            entry = STUB
        else:
            uc.reg_write(UC_ARM64_REG_X0, bkid)
            uc.reg_write(UC_ARM64_REG_X1, x2_in)
            uc.reg_write(UC_ARM64_REG_X2, 1)
            entry = WRAPPER
        uc.emu_start(entry, ret_va, count=5000)
        x2_out = uc.reg_read(UC_ARM64_REG_X2)
        seen = struct.unpack("<Q", uc.mem_read(x2_out, 8))[0] if x2_out else None
        orig = struct.unpack("<Q", uc.mem_read(BUF, 8))[0] if val is not None else None
        return x2_out, seen, orig

    # 1. Picture Profile 0x02CF0053/4: 0..11 pass untouched, 12..15 clamp -> 0
    for bkid in (0x02CF0053, 0x02CF0054):
        for pp in range(0, 12):
            x2_out, seen, orig = invoke(WRAPPER_RETS[0], bkid, pp)
            assert x2_out == BUF and seen == (UPPER | pp) and orig == (UPPER | pp)
        for pp in (12, 13, 14, 15, 99):
            x2_out, seen, orig = invoke(WRAPPER_RETS[2], bkid, pp)
            assert x2_out == SLOT_PP_WRK and seen == UPPER and orig == (UPPER | pp)
            x2_out, seen, orig = invoke(THREAD_RET, bkid, pp)
            assert x2_out == SLOT_PP_THR and seen == UPPER and orig == (UPPER | pp)

    # 2. All zero-clamped LUT / Log / PPLUT / UserLUT BKIDs across all 6 callers
    zero_bkids = (
        list(range(0x02CF10F7, 0x02CF111B))
        + list(range(0x02CF134A, 0x02CF134E))
        + list(range(0x02CF1350, 0x02CF1354))
        + list(range(0x02CF1356, 0x02CF135A))
        + list(range(0x02CF1443, 0x02CF1449))
        + [0x02CF1453, 0x02CF1454, 0x02CF1456, 0x02CF158C, 0x02CF158D]
        + list(range(0x02CF153B, 0x02CF1543))
        + list(range(0x02CF1C9B, 0x02CF1C9F))
    )
    assert len(zero_bkids) == 71
    for idx, bkid in enumerate(zero_bkids):
        ret_va = WRAPPER_RETS[idx % len(WRAPPER_RETS)]
        x2_out, seen, _ = invoke(ret_va, bkid, 0)
        assert x2_out == BUF and seen == UPPER
        x2_out, seen, orig = invoke(ret_va, bkid, 3)
        assert x2_out == SLOT_ZERO_WRK and seen == UPPER and orig == (UPPER | 3)
        x2_out, seen, orig = invoke(THREAD_RET, bkid, 7)
        assert x2_out == SLOT_ZERO_THR and seen == UPPER and orig == (UPPER | 7)

    # 3. Unrelated BKIDs, NULL pointer, unknown caller pass untouched
    for bkid in (0x02CF0055, 0x02CF134E, 0x02CF1354, 0x02CF111B, 0x02CF1449):
        x2_out, seen, _ = invoke(WRAPPER_RETS[0], bkid, 5)
        assert x2_out == BUF and seen == (UPPER | 5)
    x2_out, seen, _ = invoke(THREAD_RET, 0x02CF1443, None)
    assert x2_out == 0 and seen is None
    # Direct unknown caller (bypass WRAPPER, call STUB directly with non-whitelisted LR)
    uc.mem_write(BUF, struct.pack("<Q", UPPER | 9))
    uc.reg_write(UC_ARM64_REG_SP, STACK)
    uc.reg_write(UC_ARM64_REG_X1, 0x02CF1443)
    uc.reg_write(UC_ARM64_REG_X2, BUF)
    uc.reg_write(UC_ARM64_REG_X30, 0x01234568)
    uc.emu_start(STUB, 0x01234568, count=5000)
    assert uc.reg_read(UC_ARM64_REG_X2) == BUF

    # 4. Also verify chaining after STUB+0 (bkclamp3 / camid style jump to STUB+4)
    # Emulate entering at STUB+4 with x16/x17 already set as STUB+0 does
    uc.mem_write(BUF, struct.pack("<Q", UPPER | 1))
    uc.reg_write(UC_ARM64_REG_SP, STACK)
    uc.reg_write(UC_ARM64_REG_X1, 0x02CF1443)
    uc.reg_write(UC_ARM64_REG_X2, BUF)
    uc.reg_write(UC_ARM64_REG_X30, THREAD_RET)
    uc.reg_write(UC_ARM64_REG_X16, 0x05A57000)
    uc.emu_start(STUB + 4, THREAD_RET, count=5000)
    assert uc.reg_read(UC_ARM64_REG_X2) == SLOT_ZERO_THR
    assert struct.unpack("<Q", uc.mem_read(SLOT_ZERO_THR, 8))[0] == UPPER

    print(f"lutclamp hook suite PASS ({len(zero_bkids)} zero-clamped + 2 PP BKIDs, 6 callers, chain OK)")


def main() -> int:
    appfw = Path(os.environ.get("A7IV_APPFW_SO", ""))
    if not appfw.is_file():
        raise SystemExit("Set A7IV_APPFW_SO=/path/to/appFw.so")
    raw = appfw.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == A7IV_SHA
    proc = SparseAppFw(raw)

    l36 = HELPER / "libJit_level36_lutclamp_a7iv_v1.so"
    l37 = HELPER / "libJit_level37_lutclamp_a7iv_v1.so"
    l38 = HELPER / "libJit_level38_lutclamp_a7iv_v1.so"

    t, pw = run_pb_elf(l36, proc)
    assert "verdict: READY" in t and not pw
    t, pw = run_pb_elf(l37, proc)
    assert "DONE: every site holds the target bytes (apply)" in t
    assert pw[-1][0] == HOOK_VA, f"hook must be written last: {pw[-1]}"
    t, pw = run_pb_elf(l36, proc)
    assert "verdict: APPLIED" in t and not pw

    # Run full Backup_write hook proof against real appFw.so
    run_hook_suite(raw, proc)

    # Guard mismatch & write failure rollback proofs
    bad_proc = SparseAppFw(raw)
    bad_proc.write(APPFW_BASE + STUB, b"\x00\x00\x00\x00")
    t, pw = run_pb_elf(l37, bad_proc)
    assert "!! refused:" in t and not pw

    rb_proc = SparseAppFw(raw)
    t, _ = run_pb_elf(l37, rb_proc, fail_on_pwrite=4)
    assert "NOT DONE: a step failed; every site this run touched was put back" in t
    assert rb_proc.read(APPFW_BASE + HOOK_VA, 4) == raw[HOOK_VA:HOOK_VA + 4]
    assert rb_proc.read(APPFW_BASE + CAVE, 16) == raw[CAVE:CAVE + 16]

    # Putback restores exact stock bytes
    t, pw = run_pb_elf(l38, proc)
    assert "DONE: every site holds the target bytes (put back)" in t
    assert pw[0][0] == HOOK_VA, f"hook must be restored first: {pw[0]}"
    assert proc.read(APPFW_BASE + HOOK_VA, 4) == raw[HOOK_VA:HOOK_VA + 4]
    assert proc.read(APPFW_BASE + CAVE, 352) == raw[CAVE:CAVE + 352]
    t, _ = run_pb_elf(l36, proc)
    assert "verdict: READY" in t
    print("lutclamp_a7iv_v1 Unicorn suite PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
