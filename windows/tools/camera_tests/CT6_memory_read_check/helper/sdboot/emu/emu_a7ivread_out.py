# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>; Copyright (C) 2026 Maximapple (contributor; see NOTICE)
"""Unicorn check for outside-im.elf X18 (4K) & X21 (5.7K) read-only MP steps on A7 IV 6.02."""
import os
import struct
import sys
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_INTR
from unicorn import arm64_const as R

HERE = Path(__file__).resolve().parent
SD = HERE.parent
ROOT = SD.parents[4]
DEV = Path(os.environ["A7IV_DEV"]) if os.environ.get("A7IV_DEV") else ROOT / "work/extracted/a7iv_602/0700_part_image/dev"

AVCAM_PHYS = 0x401000000
LIB_VA = 0x7F68000000


class Run:
    def __init__(self, lib_bytes: bytes, av_bytes: bytes, lm_bytes: bytes, apps=(543,)):
        self.av, self.lm, self.apps = av_bytes, lm_bytes, list(apps)
        self.fds, self.next_fd, self.out = {}, 3, bytearray()
        self.dents = [str(p) for p in self.apps] + ["self"]
        uc = self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        uc.reg_write(R.UC_ARM64_REG_CPACR_EL1, uc.reg_read(R.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
        self.base, self.stack, self.ret, self.mmap_cur = 0x10000000, 0x50000000, 0x60000000, 0x30000000
        uc.mem_map(self.base, 0x200000)
        uc.mem_map(self.stack - 0x100000, 0x100000)
        uc.mem_map(self.ret, 0x1000)
        phoff, = struct.unpack_from("<Q", lib_bytes, 0x20)
        phentsize, phnum = struct.unpack_from("<HH", lib_bytes, 0x36)
        tags = {}
        for i in range(phnum):
            pt, pf, poff, pva, _, pfsz, pmsz, _ = struct.unpack_from("<IIQQQQQQ", lib_bytes, phoff + i * phentsize)
            if pt == 1:
                uc.mem_write(self.base + pva, lib_bytes[poff : poff + pfsz])
            elif pt == 2:
                for k in range(0, pfsz, 16):
                    t, v = struct.unpack_from("<qQ", lib_bytes, poff + k)
                    if t == 0:
                        break
                    tags.setdefault(t, v)
        for tbl, sz in ((tags.get(7), tags.get(8, 0)), (tags.get(23), tags.get(2, 0))):
            if tbl and sz:
                for i in range(sz // 24):
                    ro, ri, ra = struct.unpack("<QQq", bytes(uc.mem_read(self.base + tbl + 24 * i, 24)))
                    if (ri & 0xFFFFFFFF) == 1027:
                        uc.mem_write(self.base + ro, struct.pack("<Q", self.base + ra))
        self.init = struct.unpack("<Q", bytes(uc.mem_read(self.base + tags[25], 8)))[0]
        uc.hook_add(UC_HOOK_INTR, self.on_svc)

    def _cstr(self, va: int) -> str:
        out = bytearray()
        while len(out) < 256:
            b = self.uc.mem_read(va + len(out), 1)[0]
            if b == 0:
                break
            out.append(b)
        return out.decode("utf8", "replace")

    def on_svc(self, uc, intno, _):
        nr = uc.reg_read(R.UC_ARM64_REG_X8)
        a = [uc.reg_read(getattr(R, f"UC_ARM64_REG_X{i}")) for i in range(6)]
        ret = 0
        if nr == 56:
            p = self._cstr(a[1])
            if p == "/tmp_wbshd/readcheck_result.txt":
                self.fds[self.next_fd] = ("res", 0); ret = self.next_fd; self.next_fd += 1
            elif p == "/proc":
                self.fds[self.next_fd] = ("dir", 0); ret = self.next_fd; self.next_fd += 1
            elif p == "/dev/mem":
                self.fds[self.next_fd] = ("mem", 0); ret = self.next_fd; self.next_fd += 1
            elif p.startswith("/proc/"):
                parts = p.strip("/").split("/")
                if len(parts) == 3 and parts[1].isdigit() and int(parts[1]) in self.apps:
                    pid = int(parts[1])
                    if parts[2] == "comm":
                        self.fds[self.next_fd] = ("dyn", 0, b"im.elf\n"); ret = self.next_fd; self.next_fd += 1
                    elif parts[2] == "maps":
                        m = f"{LIB_VA:x}-{LIB_VA + len(self.lm):x} r-xp 00000000 b3:0f 200 /usr/lib/libmpr.so\n".encode()
                        self.fds[self.next_fd] = ("dyn", 0, m); ret = self.next_fd; self.next_fd += 1
                    elif parts[2] == "mem":
                        self.fds[self.next_fd] = ("pmem", pid); ret = self.next_fd; self.next_fd += 1
                    else:
                        ret = -2
                else:
                    ret = -2
            else:
                ret = -2
        elif nr == 57:
            self.fds.pop(a[0], None)
        elif nr == 61:
            f = self.fds[a[0]]
            idx = f[1]
            out = bytearray()
            while idx < len(self.dents):
                nb = self.dents[idx].encode() + b"\0"
                rl = (19 + len(nb) + 7) & ~7
                if len(out) + rl > a[2]:
                    break
                rec = bytearray(rl)
                struct.pack_into("<QqHB", rec, 0, 100 + idx, idx + 1, rl, 4)
                rec[19 : 19 + len(nb)] = nb
                out.extend(rec)
                idx += 1
            self.fds[a[0]] = ("dir", idx)
            if out:
                uc.mem_write(a[1], bytes(out))
            ret = len(out)
        elif nr == 63:
            f = self.fds[a[0]]
            if f[0] == "dyn":
                off, buf = f[1], f[2]
                ch = buf[off : off + a[2]]
                uc.mem_write(a[1], ch)
                self.fds[a[0]] = ("dyn", off + len(ch), buf)
                ret = len(ch)
        elif nr == 64:
            if self.fds.get(a[0], ("",))[0] == "res":
                self.out.extend(bytes(uc.mem_read(a[1], a[2])))
                ret = a[2]
        elif nr == 67:
            f = self.fds[a[0]]
            if f[0] == "pmem":
                off = a[3] - LIB_VA
                ch = self.lm[off : off + a[2]]
                uc.mem_write(a[1], ch)
                ret = len(ch)
            elif f[0] == "mem":
                off = a[3] - AVCAM_PHYS
                if 0 <= off and off + a[2] <= len(self.av):
                    ch = self.av[off : off + a[2]]
                    uc.mem_write(a[1], ch)
                    ret = len(ch)
                else:
                    ret = -14
        elif nr == 175:
            ret = 0
        elif nr == 222:
            va = self.mmap_cur
            sz = (a[1] + 0xFFF) & ~0xFFF
            self.mmap_cur += sz
            uc.mem_map(va, sz)
            off = a[5] - AVCAM_PHYS
            uc.mem_write(va, self.av[off : off + a[1]])
            ret = va
        elif nr == 215:
            ret = 0
        else:
            raise AssertionError(f"unexpected svc {nr}")
        uc.reg_write(R.UC_ARM64_REG_X0, ret)

    def go(self) -> str:
        self.uc.reg_write(R.UC_ARM64_REG_SP, self.stack - 0x1000)
        self.uc.reg_write(R.UC_ARM64_REG_X30, self.ret)
        self.uc.emu_start(self.init, self.ret, count=1_000_000)
        return self.out.decode("utf8", "replace")


def main():
    av = next(p for p in (DEV / "nflasha3_unpacked/av-cam.bin", DEV / "nflasha3/av-cam.bin") if p.is_file()).read_bytes()
    lm = next(p for p in (DEV / "nflasha15_unpacked/lib/libmpr.so", DEV / "nflasha15/lib/libmpr.so") if p.is_file()).read_bytes()
    fails = 0
    for step in ("X18", "X21"):
        lib = (SD / f"libJit_a7iv_{step}.so").read_bytes()
        r_stock = Run(lib, av, lm, apps=(543,)).go()
        ok1 = "== level 18 verdict: READY:" in r_stock and "== done" in r_stock
        print("%s  %s stock im.elf (pid 543) -> READY" % ("PASS" if ok1 else "FAIL", step))
        fails += not ok1

        r_no = Run(lib, av, lm, apps=()).go()
        ok2 = "== level 18 verdict: NOT READY:" in r_no and "!! not exactly one process is named im.elf" in r_no
        print("%s  %s no im.elf -> NOT READY" % ("PASS" if ok2 else "FAIL", step))
        fails += not ok2

        r_two = Run(lib, av, lm, apps=(10, 20)).go()
        ok3 = "== level 18 verdict: NOT READY:" in r_two and "!! not exactly one process is named im.elf" in r_two
        print("%s  %s two im.elf -> NOT READY" % ("PASS" if ok3 else "FAIL", step))
        fails += not ok3
    print("ALL PASS" if not fails else f"FAILED: {fails}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
