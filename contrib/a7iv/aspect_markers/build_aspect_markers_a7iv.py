#!/usr/bin/env python3
"""Generate aspect16_a7iv_v1 and aspect_bkclamp_a7iv_v1 designs, PB headers, and libJit_level{36,37,38}_*.so.

100% volatile RAM-only appFw.so step modules for Sony A7 IV (ILCE-7M4) firmware 6.02:
  1. aspect_bkclamp_a7iv_v1 (levels 36/37/38): clamps un-stock BKID_APP_SETTING_CENTER /
     BKID_APP_MR_SETTING_CENTER (0x02CF02C4 / 0x02CF02C5) values in mask 0xD90E
     ({1,2,3,8,11,12,14,15}) and >= 16 -> 0 (Off) before reaching Backup.bin.
     Hooks THREAD_PRE (0x0364BDE4) and WRAPPER (0x0364BE28) into dead .rela.dyn ABS64 cave
     0x016F1010..0x016F1148 with private .bss slots 0x08F5E100 / 0x08F5E108, chaining cleanly
     into STUB (0x01716A40) and ALL existing Backup_write hooks on fork/* (camid/bkclamp3 at
     STUB+0, lutclamp at STUB+8) without collision.
  2. aspect16_a7iv_v1 (levels 36/37/38): unlocks all 8 stock-gated Aspect Marker options
     (val=1,2,3,8,11,12,14,15; 16/16 total options):
       - 8 col19 flags (0 -> 1) at row[1,2,3,8,9,12,13,15] +0x6a
       - 8 inh callbacks (ldrb w20, [x0, #0x16..0x24] -> [x0, #0x19], inherit row[4] 4:3)
       - row[8] (val=15, 16:9) cond_idx 0x162 -> 0 (cond[0] -> ret 1)
       - 0x02715690 guard cmp w21, #0xf; b.ne -> b #0x2715700

Stock parity notes:
  - A7 IV 6.02 defines all 16 Aspect Marker options (val=0..15; row[8] is val=15 16:9, row[9..15]
    are val=8..14) and enables 8/16 stock ({0,4,5,6,7,9,10,13}); this module unlocks the remaining
    8 ratios ({1,2,3,8,11,12,14,15}). OSD functions 0x02EDE90C and 0x02EE0B9C support val=0..15.
  - Variable Shutter (HIGH_RES_SS, sid=0x614, BKID 0x02CF0285/0x02CF0286) is already 100% enabled
    in stock A7 IV 6.02 firmware.

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import struct
import subprocess
import sys
from pathlib import Path

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
CT6 = REPO / "windows/tools/camera_tests/CT6_memory_read_check"
HELPER = CT6 / "helper"
DESIGNS = REPO / "windows/tools/modding/designs"
PB_C = HERE / "aspect_pb.c"

APPFW_SHA256 = "1e1b9202eaa69198f20df03dbfdab2f103b206cc4ebcd2e7bd817e6a710018a2"
SEG1_VA_START = 0x050CC648
SEG1_FOFF_START = 0x050BC648
SEG1_DELTA = SEG1_VA_START - SEG1_FOFF_START

STUB = 0x01716A40
THREAD_PRE = 0x0364BDE4
THREAD_CALL = 0x0364BDE8
WRAPPER = 0x0364BE28
WRAPPER_TAIL = 0x0364BE34
WRAPPER_RETS = (0x0308BE94, 0x030A27A4, 0x030A3358, 0x030B7BD8, 0x030B7F4C)

CAVE_START = 0x016F1018
CAVE_SIZE = 0x138  # 312 B = 13 contiguous 24-byte dead .rela.dyn ABS64 entries
SLOT_PAGE = 0x08F5E000
SLOT_WRK = 0x100
SLOT_THR = 0x108
BKID_CENTER = 0x02CF02C4
BKID_MR_CENTER = 0x02CF02C5
UNSTOCK_MASK = 0xD90E  # bits {1,2,3,8,11,12,14,15}

OPT_BASE = 0x04011070
OPT_STRIDE = 0x80
COL_OFF = 0x44 + 19 * 2  # col 19 (+0x6a)
COL19_ZERO_ROWS = (1, 2, 3, 8, 9, 12, 13, 15)
INH_UPDATE_ROWS = (
    (1, 0x01C6D604),
    (2, 0x01C6D5CC),
    (3, 0x01C6D594),
    (8, 0x01C6D47C),
    (9, 0x01C6D444),
    (12, 0x01C6D39C),
    (13, 0x01C6D364),
    (15, 0x01C6D2F4),
)
ROW8_COND_VA = 0x040114A0
GUARD_BR_VA = 0x02715690


def va_to_foff(va: int) -> int:
    return va if va < SEG1_VA_START else va - SEG1_DELTA


def fmt_c_bytes(data: bytes) -> str:
    padded = list(data) + [0] * (16 - len(data))
    return "{ " + ", ".join(f"0x{b:02x}" for b in padded) + " }"


def adr(rd: int, pc: int, to: int) -> int:
    d = to - pc
    assert -(1 << 20) <= d < (1 << 20)
    return 0x10000000 | ((d & 3) << 29) | (((d >> 2) & 0x7FFFF) << 5) | rd


def adrp(rd: int, pc: int, to_page: int) -> int:
    assert (to_page & 0xFFF) == 0
    d = (to_page - (pc & ~0xFFF)) >> 12
    assert -(1 << 20) <= d < (1 << 20)
    return 0x90000000 | ((d & 3) << 29) | (((d >> 2) & 0x7FFFF) << 5) | rd


def b(pc: int, to: int) -> int:
    d = (to - pc) // 4
    assert (to - pc) % 4 == 0 and -(1 << 25) <= d < (1 << 25)
    return 0x14000000 | (d & 0x3FFFFFF)


def bcond(pc: int, to: int, cond: int) -> int:
    d = (to - pc) // 4
    assert (to - pc) % 4 == 0 and -(1 << 18) <= d < (1 << 18)
    return 0x54000000 | ((d & 0x7FFFF) << 5) | cond


def cbz(rt: int, pc: int, to: int) -> int:
    d = (to - pc) // 4
    assert (to - pc) % 4 == 0 and -(1 << 18) <= d < (1 << 18)
    return 0xB4000000 | ((d & 0x7FFFF) << 5) | rt


def tbz_w(rt: int, bit: int, pc: int, to: int) -> int:
    d = (to - pc) // 4
    assert (to - pc) % 4 == 0 and -(1 << 13) <= d < (1 << 13)
    return 0x36000000 | ((bit >> 5) << 31) | ((bit & 0x1F) << 19) | ((d & 0x3FFF) << 5) | rt


def movz_w(rd: int, imm: int) -> int:
    assert 0 <= imm < 0x10000
    return 0x52800000 | (imm << 5) | rd


def movk_w16(rd: int, imm: int) -> int:
    assert 0 <= imm < 0x10000
    return 0x72A00000 | (imm << 5) | rd


def sub_w_imm(rd: int, rn: int, imm: int) -> int:
    assert 0 <= imm < 0x1000
    return 0x51000000 | (imm << 10) | (rn << 5) | rd


def cmp_w_imm(rn: int, imm: int) -> int:
    assert 0 <= imm < 0x1000
    return 0x7100001F | (imm << 10) | (rn << 5)


def ldr_x(rt: int, rn: int, off: int = 0) -> int:
    assert off % 8 == 0 and 0 <= off < 0x8000
    return 0xF9400000 | ((off // 8) << 10) | (rn << 5) | rt


def str_x(rt: int, rn: int, off: int = 0) -> int:
    assert off % 8 == 0 and 0 <= off < 0x8000
    return 0xF9000000 | ((off // 8) << 10) | (rn << 5) | rt


CC_EQ, CC_NE, CC_HS, CC_HI = 0, 1, 2, 8


def assemble_bkclamp_islands(base: int) -> tuple[list[int], int, int]:
    """Assemble CAVE_WRP (0x0364BE28 -> 0x0364BE34) and CAVE_THR (0x0364BDE4 -> 0x0364BDE8)."""
    w: list[int] = []
    fix: dict[int, tuple[str, int | None, int | None, int | None]] = {}
    lab: dict[str, int] = {}
    pc = lambda: base + 4 * len(w)

    def br(name: str, cond: int | None = None, rt: int | None = None, tbz_bit: int | None = None) -> None:
        fix[len(w)] = (name, cond, rt, tbz_bit)
        w.append(0)

    # ---- CAVE_WRP: w0=bkid, x1=buf, x30=caller_ret ----
    wrp_va = pc()
    br("WRP_END", rt=1)                            # cbz x1, WRP_END
    w.append(0x53107C00 | (0 << 5) | 14)           # lsr w14, w0, #16
    w.append(movz_w(15, 0x02CF))                   # movz w15, #0x02cf
    w.append(0x6B0F01DF)                           # cmp w14, w15
    br("WRP_END", CC_NE)

    w.append(0x53003C00 | (0 << 5) | 14)           # uxth w14, w0
    w.append(sub_w_imm(15, 14, 0x02C4))            # sub w15, w14, #0x2c4
    w.append(cmp_w_imm(15, 1))                     # cmp w15, #1
    br("WRP_END", CC_HI)

    w.append(0x3940002E)                           # ldrb w14, [x1]
    w.append(cmp_w_imm(14, 16))                    # cmp w14, #16
    br("WRP_CHK_CALLER", CC_HS)
    w.append(movz_w(15, UNSTOCK_MASK))             # movz w15, #0xd90e
    w.append(0x1ACE25EE)                           # lsr w14, w15, w14
    br("WRP_END", rt=14, tbz_bit=0)                # tbz w14, #0, WRP_END

    lab["WRP_CHK_CALLER"] = len(w)
    link = pc()
    w.append(adr(15, link, link))
    w.append(movz_w(14, link & 0xFFFF))
    w.append(movk_w16(14, link >> 16))
    w.append(0xCB0E01EF)                           # sub x15, x15, x14 (appFw base)
    w.append(0xCB0F03CE)                           # sub x14, x30, x15 (caller offset)
    for ret_va in WRAPPER_RETS:
        w.append(movz_w(15, ret_va & 0xFFFF))
        w.append(movk_w16(15, ret_va >> 16))
        w.append(0xEB0F01DF)                       # cmp x14, x15
        br("WRP_CLAMP", CC_EQ)
    br("WRP_END")

    lab["WRP_CLAMP"] = len(w)
    w.append(adrp(15, pc(), SLOT_PAGE))
    w.append(0x910001F0 | (SLOT_WRK << 10))        # add x16, x15, #SLOT_WRK
    w.append(ldr_x(14, 1, 0))                      # ldr x14, [x1]
    w.append(0xD348FC00 | (14 << 5) | 14)          # lsr x14, x14, #8
    w.append(0xD378DC00 | (14 << 5) | 14)          # lsl x14, x14, #8
    w.append(str_x(14, 16, 0))                     # str x14, [x16]
    w.append(0xAA1003E1)                           # mov x1, x16

    lab["WRP_END"] = len(w)
    w.append(0xAA0103E2)                           # mov x2, x1 (orig 0x0364BE28)
    w.append(0x2A0003E1)                           # mov w1, w0 (orig 0x0364BE2C)
    w.append(0x53107C00 | (0 << 5) | 0)            # lsr w0, w0, #16 (orig 0x0364BE30)
    w.append(b(pc(), WRAPPER_TAIL))                # b #0x0364BE34 (chains into STUB+0/STUB+8)

    # ---- CAVE_THR: w1=bkid, x2=buf (replaces 0x0364BDE4 lsr w0, w1, #0x10) ----
    thr_va = pc()
    br("THR_END", rt=2)                            # cbz x2, THR_END
    w.append(0x53107C00 | (1 << 5) | 14)           # lsr w14, w1, #16
    w.append(movz_w(15, 0x02CF))                   # movz w15, #0x02cf
    w.append(0x6B0F01DF)                           # cmp w14, w15
    br("THR_END", CC_NE)

    w.append(0x53003C00 | (1 << 5) | 14)           # uxth w14, w1
    w.append(sub_w_imm(15, 14, 0x02C4))            # sub w15, w14, #0x2c4
    w.append(cmp_w_imm(15, 1))                     # cmp w15, #1
    br("THR_END", CC_HI)

    w.append(0x3940004E)                           # ldrb w14, [x2]
    w.append(cmp_w_imm(14, 16))                    # cmp w14, #16
    br("THR_CLAMP", CC_HS)
    w.append(movz_w(15, UNSTOCK_MASK))             # movz w15, #0xd90e
    w.append(0x1ACE25EE)                           # lsr w14, w15, w14
    br("THR_END", rt=14, tbz_bit=0)                # tbz w14, #0, THR_END

    lab["THR_CLAMP"] = len(w)
    w.append(adrp(15, pc(), SLOT_PAGE))
    w.append(0x910001F0 | (SLOT_THR << 10))        # add x16, x15, #SLOT_THR
    w.append(ldr_x(14, 2, 0))                      # ldr x14, [x2]
    w.append(0xD348FC00 | (14 << 5) | 14)          # lsr x14, x14, #8
    w.append(0xD378DC00 | (14 << 5) | 14)          # lsl x14, x14, #8
    w.append(str_x(14, 16, 0))                     # str x14, [x16]
    w.append(0xAA1003E2)                           # mov x2, x16

    lab["THR_END"] = len(w)
    w.append(0x53107C00 | (1 << 5) | 0)            # lsr w0, w1, #16 (orig 0x0364BDE4)
    w.append(b(pc(), THREAD_CALL))                 # b #0x0364BDE8 (chains into STUB+0/STUB+8)

    for k, (name, cond, rt, tbz_bit) in fix.items():
        to = base + 4 * lab[name]
        if tbz_bit is not None and rt is not None:
            w[k] = tbz_w(rt, tbz_bit, base + 4 * k, to)
        elif rt is not None:
            w[k] = cbz(rt, base + 4 * k, to)
        elif cond is None:
            w[k] = b(base + 4 * k, to)
        else:
            w[k] = bcond(base + 4 * k, to, cond)

    assert len(w) * 4 <= CAVE_SIZE, f"{len(w) * 4} > {CAVE_SIZE}"
    return w, wrp_va, thr_va


def build_bkclamp_spec(raw: bytes) -> tuple[list[tuple], list[tuple]]:
    elf = ELFFile(io.BytesIO(raw))
    rela = elf.get_section_by_name(".rela.dyn")
    assert rela["sh_addr"] == rela["sh_offset"]
    for va in range(CAVE_START, CAVE_START + CAVE_SIZE, 24):
        r_info, r_add = struct.unpack_from("<Qq", raw, va + 8)
        assert (r_info & 0xFFFFFFFF) == 0x101 and r_add == 0, f"non-dead rela at {va:#x}"

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    wrp_dis = [(i.mnemonic, i.op_str) for i in md.disasm(raw[WRAPPER:WRAPPER + 16], WRAPPER)]
    assert wrp_dis == [
        ("mov", "x2, x1"),
        ("mov", "w1, w0"),
        ("lsr", "w0, w0, #0x10"),
        ("b", f"#{STUB:#x}"),
    ], wrp_dis
    thr_dis = [(i.mnemonic, i.op_str) for i in md.disasm(raw[THREAD_PRE - 8:THREAD_PRE + 8], THREAD_PRE - 8)]
    assert thr_dis[2] == ("lsr", "w0, w1, #0x10") and thr_dis[3] == ("bl", f"#{STUB:#x}"), thr_dis
    for rva in WRAPPER_RETS:
        ins = list(md.disasm(raw[rva - 4:rva], rva - 4))[0]
        assert ins.mnemonic == "bl" and ins.op_str == f"#{WRAPPER:#x}", (hex(rva), ins)

    words, wrp_va, thr_va = assemble_bkclamp_islands(CAVE_START)
    island = struct.pack(f"<{len(words)}I", *words)
    patches = []
    for off in range(0, len(island), 16):
        chunk = island[off:off + 16]
        va = CAVE_START + off
        patches.append((f"ABK-cave-{off // 16}", va, raw[va:va + len(chunk)].hex(), chunk.hex(),
                        "Backup_write clamp islands", f"dead .rela.dyn ABS64 cave +{off:#x}"))
    wrp_hook = struct.pack("<I", b(WRAPPER, wrp_va))
    thr_hook = struct.pack("<I", b(THREAD_PRE, thr_va))
    patches.append(("ABK-hook-wrapper", WRAPPER, raw[WRAPPER:WRAPPER + 4].hex(), wrp_hook.hex(),
                    "Backup_write_wrapper_head", f"mov x2, x1 -> b {wrp_va:#x} (chains cleanly into STUB+0/STUB+8)"))
    patches.append(("ABK-hook-thread-pre", THREAD_PRE, raw[THREAD_PRE:THREAD_PRE + 4].hex(), thr_hook.hex(),
                    "Backup_write_thread_pre", f"lsr w0, w1, #0x10 -> b {thr_va:#x} (chains cleanly into STUB+0/STUB+8)"))

    guards = [
        (0x00000000, 16, raw[0:16].hex(), "ELF64 header magic"),
        (THREAD_PRE - 8, 8, raw[THREAD_PRE - 8:THREAD_PRE].hex(), "pre-guard before THREAD_PRE"),
        (THREAD_CALL + 4, 8, raw[THREAD_CALL + 4:THREAD_CALL + 12].hex(), "post-guard after THREAD_CALL"),
        (WRAPPER - 8, 8, raw[WRAPPER - 8:WRAPPER].hex(), "pre-guard before WRAPPER"),
        (WRAPPER + 4, 8, raw[WRAPPER + 4:WRAPPER + 12].hex(), "WRAPPER body (mov w1, w0; lsr w0, w0, #16)"),
        (CAVE_START - 16, 16, raw[CAVE_START - 16:CAVE_START].hex(), "pre-guard before .rela.dyn cave"),
        (CAVE_START + CAVE_SIZE, 16, raw[CAVE_START + CAVE_SIZE:CAVE_START + CAVE_SIZE + 16].hex(), "post-guard after .rela.dyn cave"),
    ]
    return patches, guards


def build_aspect16_spec(raw: bytes) -> tuple[list[tuple], list[tuple]]:
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    patches = []
    guards = [(0x00000000, 16, raw[0:16].hex(), "ELF64 header magic")]

    new_ldrb = struct.pack("<I", 0x39406414)  # ldrb w20, [x0, #0x19] (row[4] 4:3 ASP_obj live avail)

    for idx in COL19_ZERO_ROWS:
        col_va = OPT_BASE + idx * OPT_STRIDE + COL_OFF
        assert raw[col_va:col_va + 2] == b"\x00\x00", hex(col_va)
        patches.append((f"ASP-row{idx}-col19", col_va, "0000", "0100", f"opt_row[{idx}].col19",
                        f"Aspect Marker row[{idx}] col19 (+0x6a): 0 -> 1"))
        guards.append((col_va - 16, 16, raw[col_va - 16:col_va].hex(), f"row[{idx}] col19 pre-guard"))
        guards.append((col_va + 2, 16, raw[col_va + 2:col_va + 18].hex(), f"row[{idx}] col19 post-guard"))

    for idx, inh_fn in INH_UPDATE_ROWS:
        ldrb_va = inh_fn + 0x1C
        ins = list(md.disasm(raw[ldrb_va:ldrb_va + 4], ldrb_va))[0]
        assert ins.mnemonic == "ldrb" and ins.op_str.startswith("w20, [x0"), (hex(ldrb_va), ins)
        old_ldrb = raw[ldrb_va:ldrb_va + 4]
        assert old_ldrb != new_ldrb
        patches.append((f"ASP-row{idx}-inh", ldrb_va, old_ldrb.hex(), new_ldrb.hex(), f"inh_{inh_fn:#x}",
                        f"row[{idx}] inh: inherit [ASP_obj + #0x19] (4:3 live avail)"))
        guards.append((ldrb_va - 16, 16, raw[ldrb_va - 16:ldrb_va].hex(), f"row[{idx}] inh pre-guard"))
        guards.append((ldrb_va + 4, 16, raw[ldrb_va + 4:ldrb_va + 20].hex(), f"row[{idx}] inh post-guard"))

    assert raw[ROW8_COND_VA:ROW8_COND_VA + 4] == bytes.fromhex("62010000")
    patches.append(("ASP-row8-cond", ROW8_COND_VA, "62010000", "00000000", "opt_row[8].cond",
                    "Aspect Marker row[8] (val=15, 16:9) cond_idx 0x162 -> 0 (cond[0] -> ret 1)"))
    guards.append((ROW8_COND_VA - 16, 16, raw[ROW8_COND_VA - 16:ROW8_COND_VA].hex(), "row[8] cond pre-guard"))
    guards.append((ROW8_COND_VA + 4, 16, raw[ROW8_COND_VA + 4:ROW8_COND_VA + 20].hex(), "row[8] cond post-guard"))

    assert raw[GUARD_BR_VA:GUARD_BR_VA + 4] == bytes.fromhex("81030054")
    patches.append(("ASP-branch-16x9", GUARD_BR_VA, "81030054", "1c000014", "asp_guard_0x2715690",
                    "cmp w21, #0xf; b.ne #0x2715700 -> b #0x2715700 (permit 16:9 val=15)"))
    guards.append((GUARD_BR_VA - 16, 16, raw[GUARD_BR_VA - 16:GUARD_BR_VA].hex(), "guard_0x2715690 pre-guard"))
    guards.append((GUARD_BR_VA + 4, 16, raw[GUARD_BR_VA + 4:GUARD_BR_VA + 20].hex(), "guard_0x2715690 post-guard"))

    return patches, guards


def emit_design(design_name: str, title: str, patches: list[tuple], guards: list[tuple], extra: dict) -> str:
    covered: set[int] = set()
    for pid, va, old_h, new_h, _, _ in patches:
        foff = va_to_foff(va)
        old_b, new_b = bytes.fromhex(old_h), bytes.fromhex(new_h)
        assert len(old_b) == len(new_b) and 1 <= len(old_b) <= 16 and old_b != new_b, pid
        for byte_off in range(foff, foff + len(old_b)):
            assert byte_off not in covered, f"overlapping patch at {byte_off:#x}"
            covered.add(byte_off)
    for va, ln, exp_h, note in guards:
        foff = va_to_foff(va)
        assert 1 <= ln <= 16 and len(bytes.fromhex(exp_h)) == ln, note
        for byte_off in range(foff, foff + ln):
            assert byte_off not in covered, f"guard {note} overlaps patch at {byte_off:#x}"

    design = {
        "schema_version": 1,
        "design": design_name,
        "build": "a7iv_602",
        "camera": "ILCE-7M4 (A7 IV), firmware 6.02",
        "title": title,
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical hardware",
        "persistent_writes": False,
        **extra,
        "target_library": "appFw.so",
        "patches": [
            {
                "id": pid,
                "binary": "appFw.so",
                "kind": "code" if va < SEG1_VA_START else "data.rel.ro",
                "function": fn,
                "file_off": f"0x{va_to_foff(va):x}",
                "va": f"0x{va:x}",
                "len": len(bytes.fromhex(old_h)),
                "old": old_h,
                "new": new_h,
                "code": va < SEG1_VA_START,
                "note": note,
            }
            for pid, va, old_h, new_h, fn, note in patches
        ],
        "guards": [
            {
                "binary": "appFw.so",
                "file_off": f"0x{va_to_foff(va):x}",
                "va": f"0x{va:x}",
                "len": ln,
                "expected": exp_h,
                "note": note,
            }
            for va, ln, exp_h, note in guards
        ],
    }
    txt = json.dumps(design, indent=1) + "\n"
    (DESIGNS / f"{design_name}.json").write_text(txt, encoding="utf8")
    (HERE / f"{design_name}.json").write_text(txt, encoding="utf8")
    build_id = hashlib.sha256(txt.encode("utf8")).hexdigest()[:32]

    s0_entries = [
        f"    {{ 0x{va:x}, {ln}, 0, {fmt_c_bytes(bytes.fromhex(exp_h))}, {{ 0 }} }}, /* guard: {note} */"
        for va, ln, exp_h, note in guards if va < SEG1_VA_START
    ] + [
        f"    {{ 0x{va:x}, {len(bytes.fromhex(old_h))}, 1, {fmt_c_bytes(bytes.fromhex(old_h))}, {fmt_c_bytes(bytes.fromhex(new_h))} }}, /* {pid} */"
        for pid, va, old_h, new_h, _, _ in patches if va < SEG1_VA_START
    ]
    ds_items = [
        (va, ln, 0, exp_h, "00" * ln, f"guard: {note}")
        for va, ln, exp_h, note in guards if va >= SEG1_VA_START
    ] + [
        (va, len(bytes.fromhex(old_h)), 1, old_h, new_h, pid)
        for pid, va, old_h, new_h, _, _ in patches if va >= SEG1_VA_START
    ]
    ds_entries = [
        f"    {{ 0x{va:x}, {ln}, {kind}, {fmt_c_bytes(bytes.fromhex(old_h))}, {fmt_c_bytes(bytes.fromhex(new_h))} }}, /* {note} */"
        for va, ln, kind, old_h, new_h, note in ds_items
    ]
    ds_foffs = [f"    0x{va_to_foff(va):x}, /* 0x{va:x} */" for va, *_ in ds_items]
    pb_max = max(64, len(s0_entries) + 8, len(ds_entries) + 8)
    hdr = "\n".join([
        "/* Generated by contrib/a7iv/aspect_markers/build_aspect_markers_a7iv.py. Do not edit. */",
        f"/* appFw.so {APPFW_SHA256[:16]}... (ILCE-7M4, firmware 6.02). */",
        f'#define PB_DESIGN "{design_name}"',
        '#define PB_LIB "appFw.so"',
        f'#define PB_BUILD_ID "{build_id}"',
        f"#define PB_N_S0 {len(s0_entries)}",
        f"#define PB_N_DS {len(ds_entries)}",
        "#define PB_N_PTR 0",
        "#define PB_N_TREE 0",
        "#define PB_BLOCK_BYTES 0",
        f"#define PB_MAX {pb_max}",
        "static const struct pb_site pb_s0[PB_N_S0] = {",
        *s0_entries,
        "};",
        *(
            ["static const struct pb_site pb_ds[PB_N_DS] = {", *ds_entries, "};",
             "static const u32 pb_ds_foff[PB_N_DS] = {", *ds_foffs, "};"]
            if ds_entries else
            ["static const struct pb_site pb_ds[1] = { { 0 } };", "static const u32 pb_ds_foff[1] = { 0 };"]
        ),
        "static const struct pb_ptr pb_ptr[1] = { { 0 } };",
        "static const struct pb_treev pb_trees[1] = { { 0 } };",
        "static const u8 pb_block[1] = { 0 };",
        "",
    ])
    (HERE / f"expected_pb_{design_name}.h").write_text(hdr, encoding="utf8")
    return build_id


def compile_libs(design_name: str, build_id: str) -> None:
    base_flags = [
        sys.executable, "-m", "ziglang", "cc", "-target", "aarch64-linux-gnu",
        "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
        "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-builtin",
        "-fno-asynchronous-unwind-tables", "-Wl,-soname,libJit.so",
        "-Wl,--no-undefined", "-Wl,-z,now", "-g0", "-s", "-Wl,-z,max-page-size=4096",
    ]
    for lvl in (36, 37, 38):
        out_so = HELPER / f"libJit_level{lvl}_{design_name}.so"
        subprocess.run(
            base_flags + [
                f"-DLEVEL={lvl}",
                f'-DPB_H="expected_pb_{design_name}.h"',
                f'-DPB_BUILD_ID="{build_id}"',
                "-I", str(HERE),
                str(PB_C),
                "-o", str(out_so),
            ],
            check=True,
        )
        sz = out_so.stat().st_size
        assert sz <= 65520, f"{out_so} exceeds 65520 B: {sz}"
        sha = hashlib.sha256(out_so.read_bytes()).hexdigest()
        print(f"{out_so.name} size={sz} sha={sha}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Build aspect_bkclamp_a7iv_v1 and aspect16_a7iv_v1.")
    ap.add_argument("--appfw", type=Path, required=True, help="path to unpacked A7 IV 6.02 appFw.so")
    ap.add_argument("--compile", action="store_true")
    args = ap.parse_args()

    raw = args.appfw.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    if sha != APPFW_SHA256:
        raise SystemExit(f"appFw.so SHA-256 mismatch: {sha} != {APPFW_SHA256}")

    bk_patches, bk_guards = build_bkclamp_spec(raw)
    asp_patches, asp_guards = build_aspect16_spec(raw)

    bid_ab = emit_design(
        "aspect_bkclamp_a7iv_v1",
        "Backup_write safety clamp for Aspect Markers (0x02CF02C4/0x02CF02C5 mask 0xD90E & >=16 -> 0, chains cleanly into STUB+0/STUB+8)",
        bk_patches, bk_guards,
        {
            "bkids": [hex(BKID_CENTER), hex(BKID_MR_CENTER)],
            "unstock_mask": hex(UNSTOCK_MASK),
            "rx_cave": f"0x{CAVE_START:x}..0x{CAVE_START + CAVE_SIZE:x}",
            "rw_slots": [f"0x{SLOT_PAGE + SLOT_WRK:x}", f"0x{SLOT_PAGE + SLOT_THR:x}"],
        },
    )
    bid_as = emit_design(
        "aspect16_a7iv_v1",
        "Unlock all 8 gated Aspect Marker ratios ({1,2,3,8,11,12,14,15}; 16/16 total options) in appFw.so RAM; Variable Shutter already stock",
        asp_patches, asp_guards,
        {
            "stock_parity_note": (
                "A7 IV 6.02 defines all 16 Aspect Marker options (val=0..15; row[8]=val 15 16:9) and enables 8/16 stock; "
                "this module unlocks the remaining 8 options. Variable Shutter (HIGH_RES_SS) is already 100% enabled in stock 6.02 firmware."
            ),
        },
    )
    print(f"aspect_bkclamp_a7iv_v1 build_id={bid_ab}")
    print(f"aspect16_a7iv_v1 build_id={bid_as}")
    if args.compile:
        compile_libs("aspect_bkclamp_a7iv_v1", bid_ab)
        compile_libs("aspect16_a7iv_v1", bid_as)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
