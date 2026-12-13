# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
"""DMA ELF + ARM32 Thumb-2 Unicorn verification for user3dlut_cp_{cave,hooks}_a7iv_v1 (A7 IV 6.02).

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

import hashlib
import json
import os
import struct
import sys
from pathlib import Path

from unicorn import UC_ARCH_ARM, UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM, UC_MODE_THUMB, Uc
from unicorn import arm_const as R32
from unicorn import arm64_const as A64

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
HELPER = REPO / "windows" / "tools" / "camera_tests" / "CT6_memory_read_check" / "helper"

CP_SHA = "7b9b137d696e5972d20db7f9119076172ed8e0730805d7f0b4c31b87689e2c2b"
CP_BASE = 0x108000
END_CODE = 0xB11000


def emulate_dma_elf(so_path: Path, ram: bytearray, fail_readback_after: int | None = None) -> tuple[str, list[tuple[int, int]], int]:
    elf = so_path.read_bytes()
    off, es, num = struct.unpack_from("<Q", elf, 0x20)[0], *struct.unpack_from("<HH", elf, 0x36)
    ph = [struct.unpack_from("<IIQQQQQQ", elf, off + k * es) for k in range(num)]
    SOB, STUB, BUF, PHYS, STACK, STOP = 0x10000000, 0x20000000, 0x30000000, 0x410000000, 0x40000000, 0x50000000
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(A64.UC_ARM64_REG_CPACR_EL1, mu.reg_read(A64.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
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
            if kind == 1027:
                mu.mem_write(SOB + where, struct.pack("<Q", SOB + add))
            elif kind in (257, 1025, 1026):
                mu.mem_write(SOB + where, struct.pack("<Q", stubs[name(sym)] + add))

    fds: dict[int, tuple[bytes, int]] = {}
    res = bytearray()
    writes: list[tuple[int, int]] = []
    n_alloc = n_free = n_wr = 0
    corrupt_next = False

    def rd_str(a: int) -> str:
        b = bytes(mu.mem_read(a, 128))
        return b[:b.index(0)].decode("latin1")

    def on_code(uc, addr, size, _):
        nonlocal n_alloc, n_free, n_wr, corrupt_next
        if addr == STUB:
            n_alloc += 1
            uc.mem_write(uc.reg_read(A64.UC_ARM64_REG_X1), struct.pack("<I", 0x77))
            uc.reg_write(A64.UC_ARM64_REG_X0, PHYS)
        elif addr == STUB + 16:
            n_free += 1
            uc.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif addr == STUB + 32:
            d = uc.reg_read(A64.UC_ARM64_REG_W0)
            s = uc.reg_read(A64.UC_ARM64_REG_X1)
            dst = uc.reg_read(A64.UC_ARM64_REG_X2)
            n = uc.reg_read(A64.UC_ARM64_REG_W3)
            if d == 0:
                data = bytearray(ram[s - CP_BASE:s - CP_BASE + n])
                if corrupt_next:
                    for idx in range(len(data)):
                        data[idx] ^= 0x55
                    corrupt_next = False
                mu.mem_write(BUF + (dst - PHYS), bytes(data))
            else:
                n_wr += 1
                writes.append((dst, n))
                ram[dst - CP_BASE:dst - CP_BASE + n] = bytes(mu.mem_read(BUF + (s - PHYS), n))
                if fail_readback_after is not None and n_wr == fail_readback_after:
                    corrupt_next = True
            uc.reg_write(A64.UC_ARM64_REG_X0, 0)

    def on_intr(uc, intno, _):
        nr = uc.reg_read(A64.UC_ARM64_REG_X8)
        a0, a1, a2 = uc.reg_read(A64.UC_ARM64_REG_X0), uc.reg_read(A64.UC_ARM64_REG_X1), uc.reg_read(A64.UC_ARM64_REG_X2)
        if nr == 56:
            p = rd_str(a1)
            if p == "/tmp_wbshd/readcheck_result.txt":
                uc.reg_write(A64.UC_ARM64_REG_X0, 9)
            elif p in ("/proc/version", "/proc/cpuinfo", "/proc/meminfo", "/proc/self/maps", "/proc/iomem", "/dev/mem"):
                fd = len(fds) + 20
                fds[fd] = (b"Linux 4.19\n", 0)
                uc.reg_write(A64.UC_ARM64_REG_X0, fd)
            else:
                uc.reg_write(A64.UC_ARM64_REG_X0, -2)
        elif nr == 63:
            b, pos = fds.get(a0, (b"", 0))
            ch = b[pos:pos + a2]
            mu.mem_write(a1, ch)
            fds[a0] = (b, pos + len(ch))
            uc.reg_write(A64.UC_ARM64_REG_X0, len(ch))
        elif nr == 64:
            res.extend(mu.mem_read(a1, a2))
            uc.reg_write(A64.UC_ARM64_REG_X0, a2)
        elif nr == 57:
            uc.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif nr == 222:  # mmap
            uc.reg_write(A64.UC_ARM64_REG_X0, BUF)
        elif nr == 215:  # munmap
            uc.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif nr == 175:
            uc.reg_write(A64.UC_ARM64_REG_X0, 0)

    mu.hook_add(UC_HOOK_CODE, on_code, begin=STUB, end=STUB + 64)
    mu.hook_add(UC_HOOK_INTR, on_intr)

    init = [struct.unpack("<Q", mu.mem_read(SOB + tags[25] + o, 8))[0] for o in range(0, tags[27], 8)] if 25 in tags else [SOB + tags[12]]
    for fn_addr in init:
        mu.reg_write(A64.UC_ARM64_REG_SP, STACK + 0xF0000)
        mu.reg_write(A64.UC_ARM64_REG_X30, STOP)
        mu.emu_start(fn_addr, STOP, count=10_000_000)
    assert n_alloc == n_free
    return res.decode("latin1"), writes, n_wr


def run_cp_thumb_suite(cp_ram: bytearray) -> None:
    """Execute real patched A7 IV CP code in Thumb-2/ARM Unicorn."""
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    # Map CP RAM cleanly: 0x00100000..0x03000000 + VFX/MLUT HW regs 0x0C000000..0x0C020000?
    # Check VFX_BASE_TBL in a7iv_vfx_mlut.c
    uc.mem_map(0x00100000, 0x03F00000)
    uc.mem_map(0x40000000, 0x00100000)
    uc.mem_write(CP_BASE, bytes(cp_ram))

    # Read VFX HW register banks from cpapp-b.bin table 0x00D54FEC (4 ch)
    vfx_bases = struct.unpack_from("<4I", bytes(uc.mem_read(0x00D54FEC, 16)), 0)
    for b in vfx_bases:
        page = b & ~0xFFF
        try:
            uc.mem_map(page, 0x10000)
        except Exception:
            pass

    STOP = 0x02FFE000
    uc.mem_write(STOP, b"\x70\x47")  # bx lr
    STACK = 0x02FF0000

    # Initialize factory CP state: MLUT_DBG_OVERRIDE = 0xFF, MLUT_INIT_DONE = 0, MLUT_FW_STATE = 0
    uc.mem_write(0x0143C9F5, b"\xFF")
    uc.mem_write(0x01567FF0, b"\x00\x00\x00\x00")
    uc.mem_write(0x01567FC8, b"\x00" * 32)
    # Populate 1 entry of A7IV DDR map table (0x00B9B5B0): cp_base=0x40000000, alias=0, ap_base=0x40000000, size=0x20000000
    uc.mem_write(0x00B9B5B0, struct.pack("<4Q", 0x40000000, 0x0, 0x40000000, 0x20000000))

    events: list[tuple[str, tuple]] = []

    def on_code(u, addr, size, _):
        a = addr & ~1
        if a >= END_CODE and a < 0x02FFE000:
            raise AssertionError(f"Executed outside XN=0 [0x128000..0xb11000): {a:#x}")
        if a == 0x005567D8:  # CP_ACT_TSK
            events.append(("act_tsk", (u.reg_read(R32.UC_ARM_REG_R0),)))
            u.reg_write(R32.UC_ARM_REG_R0, 0)
            u.reg_write(R32.UC_ARM_REG_PC, u.reg_read(R32.UC_ARM_REG_LR))
        elif a == 0x00576EFC:  # CP_CLR_INT
            events.append(("clr_int", (u.reg_read(R32.UC_ARM_REG_R0),)))
            u.reg_write(R32.UC_ARM_REG_R0, 0)
            u.reg_write(R32.UC_ARM_REG_PC, u.reg_read(R32.UC_ARM_REG_LR))
        elif a == 0x0054C984:  # CP_ENA_INT
            events.append(("ena_int", (u.reg_read(R32.UC_ARM_REG_R0),)))
            u.reg_write(R32.UC_ARM_REG_R0, 0)
            u.reg_write(R32.UC_ARM_REG_PC, u.reg_read(R32.UC_ARM_REG_LR))
        elif a == 0x00AD71FC:  # CP_DMAC_OPEN
            events.append(("dmac_open", (u.reg_read(R32.UC_ARM_REG_R0),)))
            u.reg_write(R32.UC_ARM_REG_R0, 0)
            u.reg_write(R32.UC_ARM_REG_PC, u.reg_read(R32.UC_ARM_REG_LR))
        elif a == 0x004B56A0:  # CP_VFX_HANDLE_CH(type, handle, &ch)
            u.mem_write(u.reg_read(R32.UC_ARM_REG_R2), struct.pack("<I", 0))
            u.reg_write(R32.UC_ARM_REG_R0, 0)
            u.reg_write(R32.UC_ARM_REG_PC, u.reg_read(R32.UC_ARM_REG_LR))
        elif a == 0x00A64A3A:  # CP_MLUT_APPLY_DESC
            events.append(("apply_desc", (u.reg_read(R32.UC_ARM_REG_R0),)))
            u.reg_write(R32.UC_ARM_REG_R0, 0)
            u.reg_write(R32.UC_ARM_REG_PC, u.reg_read(R32.UC_ARM_REG_LR))
        elif a in (0x00549F50, 0x00549908):  # CP_LOCK_MTX / CP_UNLOCK_MTX
            u.reg_write(R32.UC_ARM_REG_R0, 0)
            u.reg_write(R32.UC_ARM_REG_PC, u.reg_read(R32.UC_ARM_REG_LR))
        elif a == 0x004CC3AC:  # CP_UIPC_ALLOC(qid, &buf, sz, flg)
            ptr = 0x02F80000 + len(events) * 64
            u.mem_write(ptr, b"\x00" * 64)
            u.mem_write(u.reg_read(R32.UC_ARM_REG_R1), struct.pack("<I", ptr))
            u.reg_write(R32.UC_ARM_REG_R0, 0)
            u.reg_write(R32.UC_ARM_REG_PC, u.reg_read(R32.UC_ARM_REG_LR))
        elif a == 0x00ACC4D2:  # CP_UIPC_SET_SRC
            u.reg_write(R32.UC_ARM_REG_PC, u.reg_read(R32.UC_ARM_REG_LR))
        elif a == 0x004CBCE0:  # CP_UIPC_SEND(qid, msg)
            qid = u.reg_read(R32.UC_ARM_REG_R0)
            msg_p = u.reg_read(R32.UC_ARM_REG_R1)
            events.append(("snd_msg", (qid, struct.unpack("<7I", u.mem_read(msg_p, 28)))))
            u.reg_write(R32.UC_ARM_REG_R0, 0)
            u.reg_write(R32.UC_ARM_REG_PC, u.reg_read(R32.UC_ARM_REG_LR))
        elif a == 0x004CC4A8:  # CP_UIPC_FREE
            u.reg_write(R32.UC_ARM_REG_R0, 0)
            u.reg_write(R32.UC_ARM_REG_PC, u.reg_read(R32.UC_ARM_REG_LR))
        elif a in (0x00A92798, 0x00A92880, 0x00A92920):  # clkrst_init/start/stop
            events.append(("clkrst", (a, u.reg_read(R32.UC_ARM_REG_R0))))
            u.reg_write(R32.UC_ARM_REG_R0, 0)
            u.reg_write(R32.UC_ARM_REG_PC, u.reg_read(R32.UC_ARM_REG_LR))
        elif a == 0x0049BE94:  # chain_build
            events.append(("chain_build", (u.reg_read(R32.UC_ARM_REG_R0), u.reg_read(R32.UC_ARM_REG_R1))))
            u.reg_write(R32.UC_ARM_REG_PC, u.reg_read(R32.UC_ARM_REG_LR))
        elif a == 0x00A64CA8:  # chain_run
            events.append(("chain_run", (u.reg_read(R32.UC_ARM_REG_R0),)))
            u.reg_write(R32.UC_ARM_REG_R0, 0)
            u.reg_write(R32.UC_ARM_REG_PC, u.reg_read(R32.UC_ARM_REG_LR))
        elif a == 0x00A64B08:  # non-LUT Task 160 passthrough
            events.append(("uipc_passthrough", ()))
            u.reg_write(R32.UC_ARM_REG_R0, 0)
            u.reg_write(R32.UC_ARM_REG_PC, STOP)
        elif a == 0x00A95030:  # sub_A95030
            u.reg_write(R32.UC_ARM_REG_R0, 0)
            u.reg_write(R32.UC_ARM_REG_PC, u.reg_read(R32.UC_ARM_REG_LR))
        elif a == 0x00A929FE:  # sub_A929FE inside 0xA97E74
            u.reg_write(R32.UC_ARM_REG_R0, 0)
            u.reg_write(R32.UC_ARM_REG_PC, u.reg_read(R32.UC_ARM_REG_LR))
        elif a == 0x00A93996:  # tail of 0xA97E74
            u.reg_write(R32.UC_ARM_REG_R0, 0)
            u.reg_write(R32.UC_ARM_REG_PC, STOP)
        elif a == 0x00A939E0:  # sub_A939E0
            events.append(("sub_A939E0", (u.reg_read(R32.UC_ARM_REG_R0), u.reg_read(R32.UC_ARM_REG_R1))))
            u.reg_write(R32.UC_ARM_REG_R0, 0)
            u.reg_write(R32.UC_ARM_REG_PC, u.reg_read(R32.UC_ARM_REG_LR))
        elif a == 0x00458D68:  # CP_GET_LOOKNAME
            u.reg_write(R32.UC_ARM_REG_R0, 12)  # sample lookname 12
            u.reg_write(R32.UC_ARM_REG_PC, u.reg_read(R32.UC_ARM_REG_LR))

    # Read exact #define addresses from a7iv_vfx_mlut.c
    src_c = (HERE / "a7iv_vfx_mlut.c").read_text()
    import re
    fn_addrs = {}
    for line in src_c.splitlines()[:75]:
        m = re.search(r"#define\s+(\w+)\s+.*?(0x[0-9A-Fa-f]+)", line)
        if m:
            fn_addrs[m.group(1)] = int(m.group(2), 16) & ~1

    h = uc.hook_add(UC_HOOK_CODE, on_code)
    try:
        # 1. Lazy init + k60_mlut_pre at 0x0A94A0D
        HANDLE = 0x02F10000
        uc.mem_write(HANDLE, struct.pack("<I", 0xCAFE0001))
        uc.reg_write(R32.UC_ARM_REG_SP, STACK)
        uc.reg_write(R32.UC_ARM_REG_R0, HANDLE)
        uc.reg_write(R32.UC_ARM_REG_LR, STOP | 1)
        uc.emu_start(0x0A94A0D, STOP, count=10000)
        assert uc.reg_read(R32.UC_ARM_REG_R0) == 0
        assert uc.mem_read(0x0143C9F5, 1) == b"\x00", "MLUT_DBG_OVERRIDE must be cleared"
        assert ("act_tsk", (160,)) in events
        assert ("dmac_open", (5,)) in events
        assert uc.mem_read(0x01567FF0, 4) == b"1ULM"

        # Second call to pre must NOT re-call act_tsk(160)
        n_act_before = sum(1 for k, _ in events if k == "act_tsk")
        uc.reg_write(R32.UC_ARM_REG_SP, STACK)
        uc.reg_write(R32.UC_ARM_REG_R0, HANDLE)
        uc.reg_write(R32.UC_ARM_REG_LR, STOP | 1)
        uc.emu_start(0x0A94A0D, STOP, count=10000)
        assert sum(1 for k, _ in events if k == "act_tsk") == n_act_before

        # 2. Task 160 UIPC bridge at 0x0A64B05 ('LUT1' op=1,2,3)
        CP_G = fn_addrs["CP_DESIRED_STATE_G"]
        uc.mem_write(CP_G, b"\x00" * 0xC00)
        MSG = 0x02F20000
        # op=1: sel=3 (User1), exist=1, pp=12 (PPLUT1), log=0, u_gamut=1, r_gamut=0, en=1, is_pp=1, smode=6
        uc.mem_write(MSG, struct.pack("<14I", 0x4C555431, 1, 3, 1, 0, 12, 0, 0, 1, 0, 0, 1, 1, 6))
        uc.reg_write(R32.UC_ARM_REG_SP, STACK)
        uc.reg_write(R32.UC_ARM_REG_R0, MSG)
        uc.reg_write(R32.UC_ARM_REG_LR, STOP | 1)
        uc.emu_start(0x0A64B05, STOP, count=10000)
        assert struct.unpack("<I", uc.mem_read(CP_G + 0xB94, 4))[0] == 10
        assert struct.unpack("<I", uc.mem_read(CP_G + 0x60, 4))[0] == 0x01010101

        # op=2: Monitor-only (mode=1)
        uc.mem_write(MSG, struct.pack("<3I", 0x4C555431, 2, 1))
        uc.reg_write(R32.UC_ARM_REG_SP, STACK)
        uc.reg_write(R32.UC_ARM_REG_R0, MSG)
        uc.reg_write(R32.UC_ARM_REG_LR, STOP | 1)
        uc.emu_start(0x0A64B05, STOP, count=10000)
        assert struct.unpack("<I", uc.mem_read(CP_G + 0xB98, 4))[0] == 1
        assert struct.unpack("<I", uc.mem_read(CP_G + 0x60, 4))[0] == 0x01010100

        # op=3: UserLUT phys + 0xBB80
        uc.mem_write(MSG, struct.pack("<5I", 0x4C555431, 3, 0x40123000, 0x4, 0xBB80))
        uc.reg_write(R32.UC_ARM_REG_SP, STACK)
        uc.reg_write(R32.UC_ARM_REG_R0, MSG)
        uc.reg_write(R32.UC_ARM_REG_LR, STOP | 1)
        uc.emu_start(0x0A64B05, STOP, count=10000)
        assert struct.unpack("<I", uc.mem_read(CP_G + 0x70, 4))[0] == 0xBB80

        # 'L3DC' config_enable -> chain_build + chain_run
        uc.mem_write(MSG, struct.pack("<7I", 0x4C334443, 0, 0, 0, 0, 0x4012EB80, 31))
        uc.reg_write(R32.UC_ARM_REG_SP, STACK)
        uc.reg_write(R32.UC_ARM_REG_R0, MSG)
        uc.reg_write(R32.UC_ARM_REG_LR, STOP | 1)
        uc.emu_start(0x0A64B05, STOP, count=10000)
        assert any(k == "chain_build" for k, _ in events)
        assert any(k == "chain_run" for k, _ in events)

        # 3. k60_mlut_user_lut at 0x0A94A7F (mod4=2 entry -> push {r7, lr} then skip_push at +2!)
        LUT_INFO = 0x02F30000
        uc.mem_write(LUT_INFO, struct.pack("<3I", 0x40200000, 0x0, 0xBB80))
        uc.reg_write(R32.UC_ARM_REG_SP, STACK)
        uc.reg_write(R32.UC_ARM_REG_R0, LUT_INFO)
        uc.reg_write(R32.UC_ARM_REG_R1, 12)
        uc.reg_write(R32.UC_ARM_REG_R2, 0)
        uc.reg_write(R32.UC_ARM_REG_R3, HANDLE)
        uc.reg_write(R32.UC_ARM_REG_LR, STOP | 1)
        uc.emu_start(0x0A94A7F, STOP, count=10000)
        assert uc.reg_read(R32.UC_ARM_REG_R0) == 0
        assert sum(1 for k, _ in events if k == "snd_msg") >= 3

        # 4. k60_mlut_frame_bridge at 0x0A95200 (mod4=0)
        # Setup ready_on: MLUT_FW_STATE=2, MLUT_DMA_PENDING=0, MLUT_FW_LOOK=12, MLUT_FW_TAG=1
        uc.mem_write(fn_addrs["MLUT_FW_STATE"], struct.pack("<I", 2))
        uc.mem_write(fn_addrs["MLUT_DMA_PENDING"], struct.pack("<I", 0))
        uc.mem_write(fn_addrs["MLUT_FW_LOOK"], struct.pack("<I", 12))
        uc.mem_write(fn_addrs["MLUT_FW_TAG"], struct.pack("<I", 1))
        # Also test sh1100 bit 21 and 28 set
        sh_tbl = fn_addrs["VFX_SH1100_TBL"]
        uc.mem_write(sh_tbl, struct.pack("<I", (1 << 21) | (1 << 28)))
        # Ensure VFX+0x10FC all bypassed
        uc.mem_write(vfx_bases[0] + 0x10FC, struct.pack("<I", 0x1113))
        A1 = 0x02F40000
        uc.mem_write(A1, b"\x00" * 0x400)
        uc.mem_write(A1 + 0x20, struct.pack("<2I", 1920, 1080))
        uc.mem_write(A1 + 0x150, struct.pack("<I", 1))
        uc.mem_write(A1 + 0x1C0, struct.pack("<I", 1))
        # Set v13 at sp + 0x30 to [9, 9, 9, 9]
        uc.reg_write(R32.UC_ARM_REG_SP, STACK - 0x40)
        uc.mem_write(STACK - 0x40 + 0x30, struct.pack("<4I", 9, 9, 9, 9))
        uc.reg_write(R32.UC_ARM_REG_R5, A1)
        uc.reg_write(R32.UC_ARM_REG_R8, 0)
        uc.reg_write(R32.UC_ARM_REG_LR, STOP | 1)
        uc.emu_start(0x0A95201, 0x0A95204, count=10000)
        # g_apply == 1 (Monitor-only): v13[0] stays 9 (Rec S-Log3), v13[1] becomes 0 (LUT!)
        v13 = struct.unpack("<4I", uc.mem_read(STACK - 0x40 + 0x30, 16))
        assert v13[0] == 9 and v13[1] == 0, v13

        # Test drain_hold: pp_enable=0 (G+0x200=0), LUT off (want_lookname=0), MLUT_FW_LOOK!=0, !all_bypassed, a9[0]=1
        uc.mem_write(CP_G + 0xB94, struct.pack("<I", 11))
        uc.mem_write(CP_G + 0x200, struct.pack("<I", 0))
        uc.mem_write(vfx_bases[0] + 0x10FC, struct.pack("<I", 0))
        uc.mem_write(A1 + 0x150 + 27 * 4, struct.pack("<I", 1))
        uc.mem_write(STACK - 0x40 + 0x30, struct.pack("<4I", 9, 9, 9, 9))
        uc.reg_write(R32.UC_ARM_REG_SP, STACK - 0x40)
        uc.reg_write(R32.UC_ARM_REG_R5, A1)
        uc.reg_write(R32.UC_ARM_REG_R8, 0)
        uc.reg_write(R32.UC_ARM_REG_LR, STOP | 1)
        uc.emu_start(0x0A95201, 0x0A95204, count=10000)
        v13_dh = struct.unpack("<4I", uc.mem_read(STACK - 0x40 + 0x30, 16))
        assert v13_dh[0] == 0, v13_dh

        # 5. k60_mlut_preserve_entry_bridge (0x0A97E75)
        uc.mem_write(A1, b"\x00" * 0x300)
        uc.reg_write(R32.UC_ARM_REG_SP, STACK)
        uc.reg_write(R32.UC_ARM_REG_R0, A1)
        uc.reg_write(R32.UC_ARM_REG_R1, 0)
        uc.reg_write(R32.UC_ARM_REG_LR, STOP | 1)
        uc.emu_start(0x0A97E75, STOP, count=10000)
        assert struct.unpack("<I", uc.mem_read(A1 + 0x2B8, 4))[0] == 1
        assert struct.unpack("<I", uc.mem_read(A1 + 0x2CC, 4))[0] == 1
    finally:
        uc.hook_del(h)

    print(f"user3dlut_cp Thumb-2 simulation PASS ({len(events)} HW/OS events verified inside XN=0)")


def main() -> int:
    cp_path = Path(os.environ.get("A7IV_CPAPP_B", ""))
    if not cp_path.is_file():
        raise SystemExit("Set A7IV_CPAPP_B=/path/to/cpapp-b.bin")
    raw = cp_path.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == CP_SHA
    ram = bytearray(raw) + bytearray(0x2000000)  # pad .bss up to 0x02108000

    cave_16 = HELPER / "libJit_level16_user3dlut_cp_cave_a7iv_v1.so"
    cave_17 = HELPER / "libJit_level17_user3dlut_cp_cave_a7iv_v1.so"
    hooks_16 = HELPER / "libJit_level16_user3dlut_cp_hooks_a7iv_v1.so"
    hooks_17 = HELPER / "libJit_level17_user3dlut_cp_hooks_a7iv_v1.so"

    expected_cave_words = len(json.loads((HERE / "user3dlut_cp_cave_a7iv_v1.json").read_text())["sites"])
    t, wrs, n_wr = emulate_dma_elf(cave_16, ram)
    assert "DONE: every site holds the target bytes (apply)" in t and n_wr == expected_cave_words, (n_wr, t[-200:])
    t, wrs, n_wr = emulate_dma_elf(hooks_16, ram)
    assert "DONE: every site holds the target bytes (apply)" in t and n_wr == 9, (n_wr, t[-200:])

    # Full Thumb-2 functional simulation on applied CP image
    run_cp_thumb_suite(ram)

    # Readback failure rollback test on hooks_16
    bad_ram = bytearray(ram)
    t_h17, _, _ = emulate_dma_elf(hooks_17, bad_ram)
    assert "DONE: every site holds the target bytes (put back)" in t_h17
    t_rb, _, _ = emulate_dma_elf(hooks_16, bad_ram, fail_readback_after=3)
    assert "NOT DONE:" in t_rb or "rollback" in t_rb.lower() or "undo" in t_rb.lower()

    # Putback reverse order: hooks FIRST, then cave -> exact original cpapp-b.bin SHA
    t, _, _ = emulate_dma_elf(hooks_17, ram)
    assert "DONE: every site holds the target bytes (put back)" in t
    t, _, _ = emulate_dma_elf(cave_17, ram)
    assert "DONE: every site holds the target bytes (put back)" in t
    assert hashlib.sha256(bytes(ram[:len(raw)])).hexdigest() == CP_SHA
    print("user3dlut_cp_{cave,hooks}_a7iv_v1 Unicorn suite PASS (exact stock SHA restored)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
