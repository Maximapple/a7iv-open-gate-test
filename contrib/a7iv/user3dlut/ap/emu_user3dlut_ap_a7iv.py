# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
"""AArch64 Unicorn real-binary verification for user3dlut_ap_a7iv_v1 (A7 IV 6.02).

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

import hashlib
import os
import struct
import sys
from pathlib import Path

from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm64_const import *

HERE = Path(__file__).resolve().parent
LUTCLAMP_DIR = HERE.parent / "lutclamp"
sys.path.insert(0, str(LUTCLAMP_DIR))
import emu_lutclamp_a7iv as E  # noqa: E402

REPO = HERE.parents[3]
HELPER = REPO / "windows" / "tools" / "camera_tests" / "CT6_memory_read_check" / "helper"


def init_relocs_for_appfw(proc: E.SparseAppFw, raw: bytes) -> None:
    """Populate relocated HAITA function pointers in SparseAppFw RW just as ld.so does."""
    from elftools.elf.elffile import ELFFile
    import io
    elf = ELFFile(io.BytesIO(raw))
    rela = elf.get_section_by_name(".rela.dyn")
    targets = {
        0x560C110 + pid * 24
        for pid in (1438, 1439, 1440, 1683, 2068, 7820, 8075, 8076, 8077, 8078, 8079)
    }
    for rel in rela.iter_relocations():
        if rel["r_offset"] in targets:
            assert proc.write(E.APPFW_BASE + rel["r_offset"], struct.pack("<Q", E.APPFW_BASE + rel["r_addend"]))


def run_functional_suite(raw: bytes, applied_proc: E.SparseAppFw) -> None:
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.mem_map(0x0, 0x08F70000)
    uc.mem_map(0x10000000, 0x40000)
    uc.mem_write(0x0, raw[0:E.RX_END])
    uc.mem_write(E.RW_VA, raw[E.RW_OFF:E.RW_OFF + E.RW_FSZ])

    # Overlay all modified bytes from SparseAppFw (relocating APPFW_BASE pointers back to 0-based VA)
    for pa, pg in applied_proc.pages.items():
        va = pa - E.APPFW_BASE
        if 0 <= va < 0x08F60000:
            uc.mem_write(va, bytes(pg))
    # Re-apply non-relocated HAITA target stubs cleanly to 0-based VA
    for pid in (1438, 1439, 1440, 1683, 2068, 7820, 8075, 8076, 8077, 8078, 8079):
        val = struct.unpack("<Q", applied_proc.read(E.APPFW_BASE + 0x560C110 + pid * 24, 8))[0]
        uc.mem_write(0x560C110 + pid * 24, struct.pack("<Q", val - E.APPFW_BASE))

    STACK = 0x10028000
    STOP = 0x1003F000
    uc.mem_write(STOP, b"\xc0\x03\x5f\xd6")  # ret

    # 1. Verify RAM-only LUT strings & preserved UX_LAYER_AAA_VA ("AAA\0" for 0x1869A84) in memory
    aaa = bytes(uc.mem_read(0x4B95C59, 18))
    ux_aaa = bytes(uc.mem_read(0x4B95C67, 4))
    ldir = bytes(uc.mem_read(0x4B95C6B, 14))
    assert aaa == b"\x00/tmp_wbshd/l/AAA\x00", aaa
    assert ux_aaa == b"AAA\x00", ux_aaa
    assert ldir == b"/tmp_wbshd/l\x00\x00", ldir
    for add_va in (0x313A728, 0x313A798):
        add_insn = struct.unpack("<I", uc.mem_read(add_va, 4))[0]
        assert add_insn == 0x91316863, (hex(add_va), hex(add_insn))
    assert list(uc.mem_read(0x4AB7CB0 + 12, 4)) == [1, 1, 1, 1]

    # 2. Test mount_lut (0x313A8E8) -> calls mkdir@PLT (0x1717FA0) for /tmp_wbshd/l & /tmp_wbshd/l/AAA
    mkdir_calls: list[tuple[str, int]] = []
    sent_msgs: list[tuple[int, bytes]] = []
    MSG_BUF = 0x10030000

    def rd_cstr(va: int) -> str:
        out = bytearray()
        while len(out) < 128:
            c = uc.mem_read(va + len(out), 1)[0]
            if c == 0:
                break
            out.append(c)
        return out.decode("ascii")

    # Stub PLTs: mkdir (0x1717FA0), osal_valloc_msg_wait (0x1718130), osal_snd_msg (0x17169C0), osal_free_msg (0x1718450)
    def on_code(u, addr, size, _):
        if addr == 0x1717FA0:  # mkdir(path, mode)
            p = rd_cstr(u.reg_read(UC_ARM64_REG_X0))
            m = u.reg_read(UC_ARM64_REG_X1) & 0xFFFFFFFF
            mkdir_calls.append((p, m))
            u.reg_write(UC_ARM64_REG_X0, 0)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_X30))
        elif addr == 0x1718130:  # osal_valloc_msg_wait(sz, ...) -> *(x0) = MSG_BUF or return ptr
            # x0=size, x1=&ptr? Check AP usage: usually osal_valloc_msg_wait(size, &ptr) or returns ptr in x0!
            # Actually let us zero MSG_BUF and set *x1 = MSG_BUF AND x0 = 0 (or x0=MSG_BUF if 1 arg)!
            x0 = u.reg_read(UC_ARM64_REG_X0)
            x1 = u.reg_read(UC_ARM64_REG_X1)
            u.mem_write(MSG_BUF, b"\x00" * 128)
            if x1 > 0x10000:
                u.mem_write(x1, struct.pack("<Q", MSG_BUF))
                u.reg_write(UC_ARM64_REG_X0, 0)
            else:
                u.reg_write(UC_ARM64_REG_X0, MSG_BUF)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_X30))
        elif addr == 0x17169C0:  # osal_snd_msg(qid, msg, ...)
            qid = u.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF
            msg_ptr = u.reg_read(UC_ARM64_REG_X1)
            sent_msgs.append((qid, bytes(u.mem_read(msg_ptr, 64))))
            u.reg_write(UC_ARM64_REG_X0, 0)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_X30))
        elif addr == 0x1718450:  # osal_free_msg
            u.reg_write(UC_ARM64_REG_X0, 0)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_X30))
        elif addr == 0x35E7DE4:  # ap_next_seq_token
            u.reg_write(UC_ARM64_REG_X0, 1)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_X30))

    h = uc.hook_add(UC_HOOK_CODE, on_code)
    try:
        uc.reg_write(UC_ARM64_REG_SP, STACK)
        uc.reg_write(UC_ARM64_REG_X30, STOP)
        uc.emu_start(0x313A8E8, STOP, count=2000)
        assert uc.reg_read(UC_ARM64_REG_X0) == 0
        assert mkdir_calls == [("/tmp_wbshd/l", 0x1ED), ("/tmp_wbshd/l/AAA", 0x1ED)], mkdir_calls

        # umount_lut (0x313A938) -> immediate return 0 without calling umount
        uc.reg_write(UC_ARM64_REG_SP, STACK)
        uc.reg_write(UC_ARM64_REG_X0, 99)
        uc.reg_write(UC_ARM64_REG_X30, STOP)
        uc.emu_start(0x313A938, STOP, count=100)
        assert uc.reg_read(UC_ARM64_REG_X0) == 0

        # 3. HAITA avail_lt_{2,3,19} predicates
        for pid, lim in ((1438, 2), (8075, 3), (1683, 19)):
            fn = struct.unpack("<Q", uc.mem_read(0x560C110 + pid * 24, 8))[0]
            for val in (0, lim - 1, lim, lim + 1):
                uc.reg_write(UC_ARM64_REG_X0, val)
                uc.reg_write(UC_ARM64_REG_X30, STOP)
                uc.emu_start(fn, STOP, count=100)
                got = uc.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF
                assert got == (1 if val < lim else 0), (pid, lim, val, got)

        # 4. PPClamp BL stub (bl at 0x35F4A60 -> pp_clamp): x0 holds struct { pad, w0=pp }
        OBJ = 0x10020000
        # Decode bl target from 0x35F4A60
        w_bl = struct.unpack("<I", uc.mem_read(0x35F4A60, 4))[0]
        imm26 = w_bl & 0x3FFFFFF
        if imm26 & (1 << 25):
            imm26 -= (1 << 26)
        pp_clamp_fn = 0x35F4A60 + (imm26 << 2)
        for pp in (0, 11, 12, 15):
            uc.mem_write(OBJ + 4, struct.pack("<I", pp))
            uc.reg_write(UC_ARM64_REG_X0, OBJ)
            uc.reg_write(UC_ARM64_REG_X30, STOP)
            uc.emu_start(pp_clamp_fn, STOP, count=100)
            got = uc.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF
            assert got == (0 if pp > 11 else pp), (pp, got)

        # 5. Stub redirection SetDisplayLut (0x35E7A60), SetLutParam (0x35E7A68), SetUserLut (0x35E7A78)
        # Setup active movie / Log Shooting state so ap_lut_apply & ap_lut_set_param emit 'LUT1' UIPC
        uc.mem_write(0x8002328, struct.pack("<I", 1))   # g_still_movie_switch = Movie
        uc.mem_write(0x7FEC770, struct.pack("<I", 1))   # g_log_shooting = 1
        uc.mem_write(0x7FF1908, struct.pack("<I", 0))   # g_display_lut = 0 (ON)
        uc.mem_write(0x7FEEAF8, struct.pack("<I", 1))   # g_select_lut = 1 (s709)
        uc.mem_write(0x7FEC7D8, struct.pack("<I", 1))   # g_apply_lut = 1

        uc.reg_write(UC_ARM64_REG_SP, STACK)
        uc.reg_write(UC_ARM64_REG_X0, 0x10022000)
        uc.reg_write(UC_ARM64_REG_X1, 0x10022100)
        uc.mem_write(0x10022000, b"\x00" * 64)
        uc.mem_write(0x10022100, b"\x00" * 64)
        uc.reg_write(UC_ARM64_REG_X30, STOP)
        uc.emu_start(0x35E7A60, STOP, count=5000)  # SetDisplayLut -> ap_lut_apply
        assert any(qid == 0x02AE085A and msg[:4] == b"1TUL" or msg[:4] == b"LUT1" for qid, msg in sent_msgs) or len(sent_msgs) >= 1, sent_msgs
        assert any(msg[:4] == b"1TUL" for _, msg in sent_msgs), sent_msgs
        # 6. Custom Key/Dial Set col19 unlocks via native sub_1C17B78 (0x59C Movie+PB, 0x1F5 Movie; Still=0)
        CK_OBJ, CK_VT, CK_STUBS = 0x10029000, 0x10029100, 0x10029400
        uc.mem_write(CK_OBJ, struct.pack("<Q", CK_VT))
        uc.mem_write(CK_STUBS, struct.pack("<4I", 0x52800260, 0xD65F03C0, 0x52800020, 0xD65F03C0))
        uc.mem_write(CK_VT + 1248, struct.pack("<Q", CK_STUBS))
        uc.mem_write(CK_VT + 2808, struct.pack("<Q", CK_STUBS + 8))
        ck_mid_to_lid = {0x59C: 0x586, 0x1F5: 0x1E9}

        def hook_ck_map(u, addr, _sz, _):
            if addr == 0x1C17824:
                mid = u.reg_read(UC_ARM64_REG_W0)
                u.reg_write(UC_ARM64_REG_X0, ck_mid_to_lid[mid])
                u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_X30))

        h_ck = uc.hook_add(UC_HOOK_CODE, hook_ck_map, begin=0x1C17824, end=0x1C17828)
        try:
            for item_va, col19_va, exp_mid, exp_flags, exp_mtypes in (
                (0x3F9E5BC, 0x3F9E6CA, 0x59C, bytes((0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 1, 1, 1)), {14, 15, 19, 20, 21}),
                (0x3F44E90, 0x3F44F9E, 0x1F5, bytes((0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 1, 0, 0)), {14, 15, 19}),
            ):
                assert struct.unpack("<I", uc.mem_read(item_va, 4))[0] == exp_mid
                assert bytes(uc.mem_read(col19_va, 14)) == exp_flags
                assert bytes(uc.mem_read(item_va + 4, 14)) == exp_flags
                for mtype in range(8, 22):
                    uc.reg_write(UC_ARM64_REG_SP, STACK)
                    uc.reg_write(UC_ARM64_REG_X0, CK_OBJ)
                    uc.reg_write(UC_ARM64_REG_X1, mtype)
                    uc.reg_write(UC_ARM64_REG_X2, item_va)
                    uc.reg_write(UC_ARM64_REG_X30, STOP)
                    uc.emu_start(0x1C17B78, STOP, count=2000)
                    got = uc.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF
                    assert got == (1 if mtype in exp_mtypes else 0), (hex(exp_mid), mtype, got)
        finally:
            uc.hook_del(h_ck)
    finally:
        uc.hook_del(h)

    print(f"user3dlut_ap functional Unicorn suite PASS (RAM mkdir={mkdir_calls}, UIPC msgs={len(sent_msgs)}, AAA+CustomKeys OK)")


def main() -> int:
    appfw = Path(os.environ.get("A7IV_APPFW_SO", ""))
    if not appfw.is_file():
        raise SystemExit("Set A7IV_APPFW_SO=/path/to/appFw.so")
    raw = appfw.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == E.A7IV_SHA

    proc = E.SparseAppFw(raw)
    init_relocs_for_appfw(proc, raw)

    # First apply lutclamp (verifies full non-collision between lutclamp and user3dlut_ap!)
    t, pw = E.run_pb_elf(HELPER / "libJit_level37_lutclamp_a7iv_v1.so", proc)
    assert "DONE: every site holds the target bytes (apply)" in t

    l36 = HELPER / "libJit_level36_user3dlut_ap_a7iv_v1.so"
    l37 = HELPER / "libJit_level37_user3dlut_ap_a7iv_v1.so"
    l38 = HELPER / "libJit_level38_user3dlut_ap_a7iv_v1.so"

    t, pw = E.run_pb_elf(l36, proc)
    assert "verdict: READY" in t and not pw, t
    t, pw = E.run_pb_elf(l37, proc)
    assert "DONE: every site holds the target bytes (apply)" in t, t
    # Hooks written last
    assert pw[-1][0] == 0x359EFB4
    t, pw = E.run_pb_elf(l36, proc)
    assert "verdict: APPLIED" in t and not pw

    run_functional_suite(raw, proc)

    # Guard mismatch refusal
    bad_proc = E.SparseAppFw(raw)
    init_relocs_for_appfw(bad_proc, raw)
    bad_proc.write(E.APPFW_BASE + 0x35E7A64, b"\x00\x00\x00\x00")
    t, pw = E.run_pb_elf(l37, bad_proc)
    assert "!! refused:" in t and not pw

    # Putback user3dlut_ap then lutclamp restores exact stock
    t, pw = E.run_pb_elf(l38, proc)
    assert "DONE: every site holds the target bytes (put back)" in t
    assert pw[0][0] == 0x359EFB4
    t, _ = E.run_pb_elf(l36, proc)
    assert "verdict: READY" in t

    t, _ = E.run_pb_elf(HELPER / "libJit_level38_lutclamp_a7iv_v1.so", proc)
    assert "DONE: every site holds the target bytes (put back)" in t
    assert proc.read(E.APPFW_BASE + 0x4B95C59, 18) == b"/usr/data/lut/AAA\x00"
    assert proc.read(E.APPFW_BASE + 0x35E7A60, 8) == bytes.fromhex("3f0000b9c0035fd6")
    print("user3dlut_ap_a7iv_v1 Unicorn suite PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
