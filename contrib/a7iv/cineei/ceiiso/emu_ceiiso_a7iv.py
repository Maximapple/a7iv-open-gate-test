# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
"""AArch64 Unicorn ELF lifecycle + refusal + rollback harness for ceiiso_a7iv_v1.

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.

Loads the compiled helper shared libraries (levels 36/37/38) into Unicorn, executes
their ELF constructors against a relocated in-memory image of A7 IV 6.02 appFw.so,
and proves:
  * level 36 opens /proc/self/mem read-only, verifies 11 guards + empty col 19 slot -> READY;
  * level 37 writes 8 bytes at 0x05B28C70 = live DOC col 18 pointer (base + 0x051FD750);
  * level 36 -> APPLIED; level 37 again -> NOTHING TO DO; level 38 -> puts back bit-for-bit;
  * level 38 at stock -> NOTHING TO DO;
  * refusals write nothing (88 single-byte guard corruptions + bad slot values + bad maps +
    unopenable /proc/self/mem + pre-existing result file);
  * pwrite failure & unseen write trigger full rollback ("NOT DONE ... put back"),
    and failed rollback reports "!! UNDO INCOMPLETE";
  * output passes ct6_level1_run.parse_result().
"""
from __future__ import annotations

import hashlib
import os
import re
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM64, UC_HOOK_INTR, UC_MODE_ARM, Uc
from unicorn.arm64_const import *

A7IV_SHA = "1e1b9202eaa69198f20df03dbfdab2f103b206cc4ebcd2e7bd817e6a710018a2"
HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
HELPER = REPO / "windows" / "tools" / "camera_tests" / "CT6_memory_read_check" / "helper"
sys.path.insert(0, str(REPO / "windows" / "tools" / "camera_tests" / "CT6_memory_read_check"))
import ct6_level1_run  # noqa: E402

BASE = 0x7F60000000
LIB_BASE = 0x7F90000000
STACK_TOP = 0x7FA0000000
STOP_LR = 0x7F9FF00000

DST_VA = 0x05B28C70
SRC_VA = 0x05B28C68
SRC_ADD = 0x051FD750
COL1_ADD = 0x051FD760

MAPS_TEXT = (
    f"{BASE:x}-{BASE + 0x50BC000:x} r-xp 00000000 b3:0f 1234 /lib/appFw.so\n"
    f"{BASE + 0x50CC000:x}-{BASE + 0x5DC0000:x} rw-p 050bc000 b3:0f 1234 /lib/appFw.so\n"
    f"{BASE + 0x5DC0000:x}-{BASE + 0x8F70000:x} rw-p 00000000 00:00 0 \n"
)

AT_FDCWD = -100
NR_OPENAT = 56
NR_CLOSE = 57
NR_READ = 63
NR_WRITE = 64
NR_PREAD64 = 67
NR_PWRITE64 = 68
NR_GETEUID = 175
O_RDONLY = 0
O_RDWR = 2
O_CREAT = 0x40
O_EXCL = 0x80
RESULT_PATH = "/tmp_wbshd/readcheck_result.txt"
MAPS_PATH = "/proc/self/maps"
MEM_PATH = "/proc/self/mem"


class SparseProcess:
    """Simulated appFw.so memory backed by sparse 4KB pages over file + relocations."""

    PAGE = 4096

    def __init__(self, fw_bytes: bytes, maps_text: str = MAPS_TEXT):
        self.fw = fw_bytes
        self.maps_text = maps_text
        self.pages: dict[int, bytearray] = {}
        self.segs = self._parse_segs(fw_bytes)
        self._apply_relocs(fw_bytes)

    @staticmethod
    def _parse_segs(z: bytes):
        phoff = struct.unpack_from("<Q", z, 0x20)[0]
        es, n = struct.unpack_from("<HH", z, 0x36)
        out = []
        for i in range(n):
            t, fl, off, va, _pa, fsz, msz, _al = struct.unpack_from("<IIQQQQQQ", z, phoff + i * es)
            if t == 1:
                out.append((off, va, fsz, msz, fl))
        return out

    def _apply_relocs(self, z: bytes):
        shoff = struct.unpack_from("<Q", z, 0x28)[0]
        es, n, si = struct.unpack_from("<HHH", z, 0x3A)
        secs = [struct.unpack_from("<IIQQQQIIQQ", z, shoff + i * es) for i in range(n)]
        shstr = secs[si][4]

        def nm(s):
            end = z.find(b"\x00", shstr + s, shstr + s + 128)
            return z[shstr + s:end].decode()

        rd = [s for s in secs if nm(s[0]) == ".rela.dyn"][0]
        for k in range(rd[5] // 24):
            off, info, add = struct.unpack_from("<QQq", z, rd[4] + 24 * k)
            if (info & 0xFFFFFFFF) == 1027:
                self.write(BASE + off, struct.pack("<Q", BASE + add))

    def raw_page(self, pa: int) -> bytes:
        va = pa - BASE
        for off, sva, fsz, msz, _fl in self.segs:
            if sva <= va + self.PAGE - 1 and va < sva + msz:
                buf = bytearray(self.PAGE)
                lo_va = max(va, sva)
                hi_va = min(va + self.PAGE, sva + fsz)
                if hi_va > lo_va:
                    fo = off + (lo_va - sva)
                    buf[lo_va - va:hi_va - va] = self.fw[fo:fo + (hi_va - lo_va)]
                return bytes(buf)
        return bytes(self.PAGE)

    def _get_page(self, pa: int) -> bytearray | None:
        if pa in self.pages:
            return self.pages[pa]
        va = pa - BASE
        for off, sva, fsz, msz, _fl in self.segs:
            if sva <= va + self.PAGE - 1 and va < sva + msz:
                buf = bytearray(self.PAGE)
                lo_va = max(va, sva)
                hi_va = min(va + self.PAGE, sva + fsz)
                if hi_va > lo_va:
                    fo = off + (lo_va - sva)
                    buf[lo_va - va:hi_va - va] = self.fw[fo:fo + (hi_va - lo_va)]
                self.pages[pa] = buf
                return buf
        return None

    def read(self, addr: int, n: int) -> bytes | None:
        out = bytearray()
        cur = 0
        while cur < n:
            a = addr + cur
            pa = a & ~(self.PAGE - 1)
            po = a & (self.PAGE - 1)
            take = min(n - cur, self.PAGE - po)
            pg = self._get_page(pa)
            if pg is None:
                return None
            out.extend(pg[po:po + take])
            cur += take
        return bytes(out)

    def write(self, addr: int, data: bytes) -> bool:
        cur = 0
        while cur < len(data):
            a = addr + cur
            pa = a & ~(self.PAGE - 1)
            po = a & (self.PAGE - 1)
            take = min(len(data) - cur, self.PAGE - po)
            pg = self._get_page(pa)
            if pg is None:
                return False
            pg[po:po + take] = data[cur:cur + take]
            cur += take
        return True

    def clone(self) -> "SparseProcess":
        c = SparseProcess.__new__(SparseProcess)
        c.fw = self.fw
        c.maps_text = self.maps_text
        c.segs = self.segs
        c.pages = {pa: bytearray(buf) for pa, buf in self.pages.items()}
        return c

    def snap(self) -> dict[int, bytes]:
        return {pa: bytes(buf) for pa, buf in self.pages.items()}


def diff_snaps(a: dict[int, bytes], b: dict[int, bytes], proc: SparseProcess | None = None) -> set[int]:
    out = set()
    for pa in set(a) | set(b):
        x, y = a.get(pa), b.get(pa)
        if x != y:
            default_pg = proc.raw_page(pa) if proc is not None else bytes(SparseProcess.PAGE)
            bx = x if x is not None else default_pg
            by = y if y is not None else default_pg
            for k in range(SparseProcess.PAGE):
                if bx[k] != by[k]:
                    out.add(pa + k)
    return out


def run_elf_ctor(
    so_path: Path,
    proc: SparseProcess,
    *,
    fail_writes: set[int] = (),
    unseen_writes: set[int] = (),
    mem_open_fail: bool = False,
    preexisting_result: bytes | None = None,
    override_maps: str | None = None,
):
    """Load an AArch64 shared library ELF in Unicorn and run its DT_INIT_ARRAY constructors."""
    raw = so_path.read_bytes()
    with so_path.open("rb") as f:
        elf = ELFFile(f)
        uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        uc.mem_map(LIB_BASE, 0x100000)
        uc.mem_map(STACK_TOP - 0x40000, 0x40000)
        uc.mem_map(STOP_LR, 0x1000)
        uc.mem_write(STOP_LR, b"\x00\x00\x20\xd4")

        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                va = LIB_BASE + seg["p_vaddr"]
                fo = seg["p_offset"]
                fs = seg["p_filesz"]
                if fs:
                    uc.mem_write(va, raw[fo:fo + fs])

        rela = elf.get_section_by_name(".rela.dyn")
        if rela is not None:
            for r in rela.iter_relocations():
                if r["r_info_type"] == 1027:
                    uc.mem_write(LIB_BASE + r["r_offset"], struct.pack("<Q", LIB_BASE + r["r_addend"]))

        init_arr = elf.get_section_by_name(".init_array")
        ctors = []
        for off in range(0, init_arr.header["sh_size"], 8):
            ptr = struct.unpack("<Q", uc.mem_read(LIB_BASE + init_arr.header["sh_addr"] + off, 8))[0]
            if ptr:
                ctors.append(ptr)

    maps_bytes = (override_maps if override_maps is not None else proc.maps_text).encode()
    files: dict[int, dict] = {}
    next_fd = 10
    result_buf = bytearray(preexisting_result) if preexisting_result is not None else None
    mem_open_flags: list[int] = []
    writes: list[tuple[int, int, bytes]] = []
    write_call_idx = 0

    def read_cstr(addr: int) -> str:
        out = bytearray()
        for k in range(512):
            b = uc.mem_read(addr + k, 1)[0]
            if b == 0:
                break
            out.append(b)
        return out.decode("utf8", "replace")

    def hook_svc(uc_obj, intno, _user_data):
        nonlocal next_fd, result_buf, write_call_idx
        if intno != 2:
            uc_obj.emu_stop()
            return
        nr = uc_obj.reg_read(UC_ARM64_REG_X8)
        a0 = uc_obj.reg_read(UC_ARM64_REG_X0)
        a1 = uc_obj.reg_read(UC_ARM64_REG_X1)
        a2 = uc_obj.reg_read(UC_ARM64_REG_X2)
        a3 = uc_obj.reg_read(UC_ARM64_REG_X3)

        if nr == NR_GETEUID:
            uc_obj.reg_write(UC_ARM64_REG_X0, 0)
            return
        if nr == NR_OPENAT:
            path = read_cstr(a1)
            flags = a2
            if path == RESULT_PATH:
                if (flags & O_CREAT) and (flags & O_EXCL) and result_buf is not None:
                    uc_obj.reg_write(UC_ARM64_REG_X0, (-17) & 0xFFFFFFFFFFFFFFFF)
                    return
                result_buf = bytearray()
                fd = next_fd
                next_fd += 1
                files[fd] = {"kind": "result", "pos": 0, "flags": flags}
                uc_obj.reg_write(UC_ARM64_REG_X0, fd)
                return
            if path == MAPS_PATH:
                fd = next_fd
                next_fd += 1
                files[fd] = {"kind": "maps", "pos": 0, "data": maps_bytes}
                uc_obj.reg_write(UC_ARM64_REG_X0, fd)
                return
            if path == MEM_PATH:
                if mem_open_fail:
                    uc_obj.reg_write(UC_ARM64_REG_X0, (-13) & 0xFFFFFFFFFFFFFFFF)
                    return
                mem_open_flags.append(flags)
                fd = next_fd
                next_fd += 1
                files[fd] = {"kind": "mem", "flags": flags}
                uc_obj.reg_write(UC_ARM64_REG_X0, fd)
                return
            uc_obj.reg_write(UC_ARM64_REG_X0, (-2) & 0xFFFFFFFFFFFFFFFF)
            return
        if nr == NR_CLOSE:
            files.pop(a0, None)
            uc_obj.reg_write(UC_ARM64_REG_X0, 0)
            return
        if nr == NR_READ:
            st = files.get(a0)
            if not st or st["kind"] != "maps":
                uc_obj.reg_write(UC_ARM64_REG_X0, (-9) & 0xFFFFFFFFFFFFFFFF)
                return
            pos = st["pos"]
            chunk = st["data"][pos:pos + a2]
            if chunk:
                uc_obj.mem_write(a1, chunk)
                st["pos"] += len(chunk)
            uc_obj.reg_write(UC_ARM64_REG_X0, len(chunk))
            return
        if nr == NR_WRITE:
            st = files.get(a0)
            if not st or st["kind"] != "result":
                uc_obj.reg_write(UC_ARM64_REG_X0, (-9) & 0xFFFFFFFFFFFFFFFF)
                return
            chunk = bytes(uc_obj.mem_read(a1, a2))
            result_buf.extend(chunk)
            uc_obj.reg_write(UC_ARM64_REG_X0, len(chunk))
            return
        if nr == NR_PREAD64:
            st = files.get(a0)
            if not st or st["kind"] != "mem":
                uc_obj.reg_write(UC_ARM64_REG_X0, (-9) & 0xFFFFFFFFFFFFFFFF)
                return
            got = proc.read(a3, a2)
            if got is None:
                uc_obj.reg_write(UC_ARM64_REG_X0, (-14) & 0xFFFFFFFFFFFFFFFF)
                return
            uc_obj.mem_write(a1, got)
            uc_obj.reg_write(UC_ARM64_REG_X0, len(got))
            return
        if nr == NR_PWRITE64:
            st = files.get(a0)
            if not st or st["kind"] != "mem" or st["flags"] == O_RDONLY:
                uc_obj.reg_write(UC_ARM64_REG_X0, (-9) & 0xFFFFFFFFFFFFFFFF)
                return
            write_call_idx += 1
            payload = bytes(uc_obj.mem_read(a1, a2))
            if write_call_idx in fail_writes:
                uc_obj.reg_write(UC_ARM64_REG_X0, (-5) & 0xFFFFFFFFFFFFFFFF)
                return
            writes.append((a3, a2, payload))
            if write_call_idx in unseen_writes:
                uc_obj.reg_write(UC_ARM64_REG_X0, a2)
                return
            if not proc.write(a3, payload):
                uc_obj.reg_write(UC_ARM64_REG_X0, (-14) & 0xFFFFFFFFFFFFFFFF)
                return
            uc_obj.reg_write(UC_ARM64_REG_X0, a2)
            return
        raise AssertionError(f"unexpected syscall {nr}")

    uc.hook_add(UC_HOOK_INTR, hook_svc)
    for fn in ctors:
        uc.reg_write(UC_ARM64_REG_SP, STACK_TOP - 16)
        uc.reg_write(UC_ARM64_REG_LR, STOP_LR)
        uc.emu_start(fn, STOP_LR, count=2_000_000)

    return {
        "text": result_buf.decode("utf8", "replace") if result_buf is not None else None,
        "writes": writes,
        "mem_flags": mem_open_flags,
    }


def main():
    appfw_arg = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("A7IV_APPFW", "")
    if not appfw_arg:
        raise SystemExit("pass appFw.so path or set A7IV_APPFW")
    z = Path(appfw_arg).read_bytes()
    assert hashlib.sha256(z).hexdigest() == A7IV_SHA, "not A7 IV 6.02 appFw.so"

    h = (HERE / "expected_ce_ceiiso_a7iv_v1.h").read_text(encoding="utf8")
    guards = [(int(a, 16), int(k), int(v, 16)) for a, k, v in re.findall(r"\{ 0x([0-9a-f]+)u, (\d)u, 0x([0-9a-f]+)ull \}", h, re.IGNORECASE)]
    assert len(guards) == 11

    l36 = HELPER / "libJit_level36_ceiiso_a7iv_v1.so"
    l37 = HELPER / "libJit_level37_ceiiso_a7iv_v1.so"
    l38 = HELPER / "libJit_level38_ceiiso_a7iv_v1.so"

    base = SparseProcess(z, MAPS_TEXT)
    want_ptr = struct.pack("<Q", BASE + SRC_ADD)

    ok_cnt = [0, 0]

    def check(cond: bool, msg: str):
        ok_cnt[0 if cond else 1] += 1
        print(("PASS  " if cond else "FAIL  ") + msg)

    check(base.read(BASE + DST_VA, 8) == bytes(8) and base.read(BASE + SRC_VA, 8) == want_ptr,
          "stock process: SL col 19 slot empty, DOC col 18 slot holds live pointer base+0x051FD750")
    for va, kind, val in guards:
        want = struct.pack("<Q", (BASE + val) if kind else val)
        check(base.read(BASE + va, 8) == want, f"stock process: guard {va:#x} matches")

    start = base.snap()

    # 1. Level 36 read-only at stock
    p = base.clone()
    r = run_elf_ctor(l36, p)
    check(r["mem_flags"] == [O_RDONLY] and not r["writes"] and not diff_snaps(start, p.snap(), proc=base),
          "level 36 opens /proc/self/mem O_RDONLY, writes nothing")
    check("== level 36 verdict: READY:" in r["text"], "level 36 at stock: verdict READY")
    ct6_level1_run.LEVEL, ct6_level1_run.DESIGN = 36, "ceiiso_a7iv_v1"
    pr = ct6_level1_run.check_result(r["text"].encode())
    check(pr["complete"] and pr["level3638"]["verdict"] == "READY" and not pr["level3638"]["problems"],
          "ct6_level1_run.check_result accepts level 36 READY")

    # 2. Level 37 apply
    p = base.clone()
    r = run_elf_ctor(l37, p)
    d = diff_snaps(start, p.snap(), proc=base)
    check("checks passed: every guard is as in the file," in r["text"] and "DONE: every site holds the target bytes (apply)" in r["text"],
          "level 37 apply: checks pass and DONE")
    check(r["writes"] == [(BASE + DST_VA, 8, want_ptr)] and d and d <= set(range(BASE + DST_VA, BASE + DST_VA + 8))
          and p.read(BASE + DST_VA, 8) == want_ptr,
          f"level 37 apply: single 8-byte write at {DST_VA:#x} with live DOC col 18 pointer")
    applied = p.clone()

    # 3. Level 36 applied -> APPLIED; level 37 re-apply -> NOTHING TO DO
    r = run_elf_ctor(l36, p)
    check("== level 36 verdict: APPLIED:" in r["text"] and not r["writes"], "level 36 after apply: verdict APPLIED")
    r = run_elf_ctor(l37, p)
    check("NOTHING TO DO:" in r["text"] and not r["writes"], "level 37 re-apply: NOTHING TO DO")

    # 4. Level 38 putback -> exact start bytes; level 38 again -> NOTHING TO DO
    r = run_elf_ctor(l38, p)
    check("DONE: every site holds the target bytes (put back)" in r["text"] and r["writes"] == [(BASE + DST_VA, 8, bytes(8))],
          "level 38 put back: DONE, wrote 8 zeros")
    check(not diff_snaps(start, p.snap(), proc=base), "level 38 put back: process equals stock bit-for-bit")
    r = run_elf_ctor(l38, p)
    check("NOTHING TO DO:" in r["text"] and not r["writes"], "level 38 at stock: NOTHING TO DO")

    # 5. Refusal matrix: every byte of all 11 guards (88 cases) + invalid slot values
    refused_ok = True
    for va, _k, _v in guards:
        for b in range(8):
            q = base.clone()
            cur = bytearray(q.read(BASE + va, 8))
            cur[b] ^= 0x40
            q.write(BASE + va, bytes(cur))
            bef = q.snap()
            rr = run_elf_ctor(l37, q)
            if rr["writes"] or "!! refused:" not in rr["text"] or diff_snaps(bef, q.snap(), proc=q):
                refused_ok = False
                check(False, f"apply refusal failed for guard {va:#x} byte {b}")
    check(refused_ok, f"apply refuses single-byte corruption across all {len(guards) * 8} guard bytes")

    for tag, pat in (
        ("constant", struct.pack("<Q", 0x1234567890)),
        ("col 1 pointer", struct.pack("<Q", BASE + COL1_ADD)),
        ("half pointer", want_ptr[:4] + bytes(4)),
        ("all ones", b"\xff" * 8),
    ):
        q = base.clone()
        q.write(BASE + DST_VA, pat)
        bef = q.snap()
        rr = run_elf_ctor(l37, q)
        check(not rr["writes"] and "!! refused:" in rr["text"] and not diff_snaps(bef, q.snap(), proc=q),
              f"apply refuses invalid slot ({tag})")
        q = applied.clone()
        q.write(BASE + DST_VA, pat)
        bef = q.snap()
        rr = run_elf_ctor(l38, q)
        check(not rr["writes"] and "!! refused:" in rr["text"] and not diff_snaps(bef, q.snap(), proc=q),
              f"put back refuses invalid slot ({tag})")

    # 6. Fault / rollback / UNDO INCOMPLETE / maps & result-file guards
    for mode_name, kw in (("fail_write", {"fail_writes": {1}}), ("unseen_write", {"unseen_writes": {1}})):
        q = base.clone()
        rr = run_elf_ctor(l37, q, **kw)
        check("NOT DONE: a step failed" in rr["text"] and not diff_snaps(start, q.snap(), proc=base),
              f"apply write 1 {mode_name}: NOT DONE and memory rolled back cleanly")
    q = base.clone()
    rr = run_elf_ctor(l37, q, fail_writes={1, 2})
    check("!! UNDO INCOMPLETE" in rr["text"], "apply fail+undo-fail: reports UNDO INCOMPLETE")

    q = base.clone()
    check(run_elf_ctor(l37, q, preexisting_result=b"old")["text"] == "old", "preexisting result file: untouched, nothing run")
    check("!! refused:" in run_elf_ctor(l37, q, override_maps="")["text"], "missing appFw.so mapping: refused")
    check("!! refused:" in run_elf_ctor(l37, q, mem_open_fail=True)["text"], "/proc/self/mem open failure: refused")

    print(f"\nSUMMARY: {ok_cnt[0]} passed, {ok_cnt[1]} failed")
    if ok_cnt[1]:
        raise SystemExit(1)
    print("ALL PASS")


if __name__ == "__main__":
    main()
