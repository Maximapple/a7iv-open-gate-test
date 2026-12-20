#!/usr/bin/env python3
"""Build and emulate shutterangle3_a7iv_v1 (lock-free dual-plane 180-deg OSD + unified shutter hook for A7 IV 6.02):
  libJit_level36_shutterangle3_a7iv_v1.so  level 36: read-only check (guard + cave + 15 hooks, 0 writes)
  libJit_level37_shutterangle3_a7iv_v1.so  level 37: apply (cave chunks FIRST, 15 hooks LAST)
  libJit_level38_shutterangle3_a7iv_v1.so  level 38: put back (15 hooks FIRST, cave chunks LAST; bit-exact restore)

Ported from ZV-E1 PR #39 / A7S III PR #24 (GPL-3.0 derived from OpenGate Studio shutter_angle_zv_202)
and adapted to ILCE-7M4 (A7 IV) firmware 6.02 appFw.so:
  1. Lock-free OSD formatter & key-gate check: reads pure leaf globals ADDR_GET_EXP_MODE (0x02909cc8)
     and ADDR_GET_FLEX_TV_MANUAL (0x028f70b8) with zero ADDR_LOCK_ACQUIRE calls inside UI formatters
     or raw key remap path.
  2. Thread-safe static OSD token pointer: passes static read-only tbl_angles_osd[idx] directly to
     ADDR_OSD_TOKEN_SET_STR (0x01856cfc).
  3. Dual-plane OSD: clears [x19+0x40]=0 and stores sentinel 0x41 ('A') at unused [x19+0x43] in
     0x0243dbc4 so Linux UX view_mp_shutter_speed draws centered "180°" via stock "${v1}" (0x0200a0c2)
     inside the 124px box, while fill_mp_descriptor (0x018ba9c4) & send_rect_if_changed (0x018bab3c)
     return HIDDEN (3) for view_mp_shutter_speed ([x0+0x208]==5 && [x0+0x2bb]==0x41) to suppress
     RTOS "1/50" underneath.
  4. A7 IV 6.02 specifics verified by disassembly & Unicorn ARM64 emulation:
     - Dead ABS64 .rela.dyn RX cave at 0x016d3000..0x016d3c00; zero-ADRP .bss RW state at 0x08f50000.
     - Movie FPS uses single 0x194-byte struct ADDR_GET_MOVIE_FPS_SLOTS (0x029290a4):
       ff in 5..10 -> slot (ff-5)*0x28+0x2c, ff == 11 -> fixed 23.98p, ff == 12 -> slot 0x11c.
     - Sync hooks cover both standalone Movie FPS (0x02daebfc, key 0x2942) and bulk sync tail
       (0x02ed59cc -> 0x02e94628), plus FileFormat (0x02c252d0, key 0x10f2) and S&Q FPS (0x02ca3858,
       key 0x2794).
     - FooterTouch entry 0x0244480c sits after stock [x3]==1 & [x3+0x40]!=0 checks with balanced frame.
     - Passes w3=0, w4=0 to ADDR_BUILD_VALID_LIST (0x02e2cea0) matching A7 IV's 1/3 EV stepper.

OFFLINE-EMULATED ONLY -- NOT YET RUN ON PHYSICAL HARDWARE.

Usage:
  A7IV_APPFW=/path/to/appFw.so python build_shutter3_a7iv.py [--compile] [--verify-only]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Tuple

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_INTR
from unicorn import arm64_const as A

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
CT6 = REPO / "windows/tools/camera_tests/CT6_memory_read_check"
HELPER = CT6 / "helper"
DESIGNS = REPO / "windows/tools/modding/designs"
PB_C = HERE / "shutterangle3_pb.c"
PB_H = HERE / "expected_pb_shutterangle3_a7iv_v1.h"

NAME = "shutterangle3_a7iv_v1"
APPFW_SHA256 = "1e1b9202eaa69198f20df03dbfdab2f103b206cc4ebcd2e7bd817e6a710018a2"
APPFW_MAPPED = 0x050BBA58
RELA_DYN_OFF = 0x000101A8

# Disjoint from all existing A7 IV patches (lcdcycle_v7 is 0x50bba60..0x50bc000)
RX_CAVE_BASE = 0x016D3000
RX_CAVE_LIMIT = 0x016D3C00  # 3,072 B max (<= 256 PB_MAX chunks including guard & hooks)
RW_STATE_BASE = 0x08F50000
RW_STATE_SIZE = 256

OFF_MAGIC      = 0x00
OFF_ENABLED    = 0x04
OFF_ANGLE_IDX  = 0x08
OFF_GUARD      = 0x0C
OFF_LAST_FPS   = 0x10
OFF_TGT_NUMER  = 0x14
OFF_TGT_DENOM  = 0x18
OFF_ACT_NUMER  = 0x1C
OFF_ACT_DENOM  = 0x20
OFF_MODE_OK    = 0x24
OFF_TOGGLE_CNT = 0x28
OFF_APPLY_CNT  = 0x2C
OFF_LAST_KEY   = 0x30
OFF_OSD_CNT    = 0x34

STATE_MAGIC = 0x41375333  # 'A7S3'
DEFAULT_ANGLE_IDX = 6     # 180 deg
TOGGLE_KEY_C1        = 0x02150000
TOGGLE_KEY_C1_OFF    = 0x02150001
TOGGLE_KEY_C1_REPEAT = 0x02150002
KEY_NONE             = 0x20000001
KEY_CUR_SHUTTER      = 0x0399
OSD_SENTINEL         = 0x41
OSD_RAW_STR_PAT      = 0x0200A0C2
OSD_HALIGN_CENTER    = 0x02066026
OSD_FOOTER_PAT       = 0x0200A0B3

# A7 IV 6.02 verified firmware addresses (appFw.so)
ADDR_SET_SHUT_SEQ          = 0x027B4FA4
RET_BYPASS_MODE_SYNC       = 0x01CDCC80
RET_BYPASS_ABS_A           = 0x01BA5A1C
RET_BYPASS_ABS_B           = 0x01BA5ADC

ADDR_MOVIE_FPS_SYNC_A      = 0x02DAEBFC
ADDR_MOVIE_FPS_SYNC_B      = 0x02ED59CC
ADDR_MOVIE_FPS_SYNC_B_TAIL = 0x02E94628
ADDR_FILE_FORMAT_SYNC      = 0x02C252D0
ADDR_SQ_FPS_SYNC           = 0x02CA3858

ADDR_KEY_REMAP_BL          = 0x01F06690
ADDR_KEY_REMAP_FN          = 0x0183AAA4

ADDR_OSD_FORMAT            = 0x0243DBC4
ADDR_OSD_FORMAT_EPILOGUE   = 0x0243DC20

ADDR_OSD_VIEW_MP           = 0x018B9E88
ADDR_OSD_VIEW_MP_JOIN      = 0x018B9F14
ADDR_OSD_LV1               = 0x0220E46C
ADDR_OSD_LV1_JOIN          = 0x0220E3F4
ADDR_OSD_LV2               = 0x02213CE0
ADDR_OSD_LV2_JOIN          = 0x02213C68
ADDR_OSD_LV3               = 0x0221A9B4
ADDR_OSD_LV3_JOIN          = 0x0221A93C

ADDR_VIEW_MP_UPDATE        = 0x018B9F8C
ADDR_VIEW_MP_UPDATE_DRAW   = 0x018B9F94
ADDR_VIEW_MP_UPDATE_RET    = 0x018BA03C

ADDR_MP_DESC_MODE_BL       = 0x018BA9C4
ADDR_MP_SYNC_MODE_BL       = 0x018BAB3C
ADDR_WIDGET_GET_MODE       = 0x01715600
ADDR_WIDGET_SET_MODE       = 0x017185B0

ADDR_FOOTER_TOUCH_SHUTTER  = 0x0244480C
ADDR_FOOTER_TOUCH_CONT     = 0x02444810

ADDR_BUILD_VALID_LIST      = 0x02E2CEA0
ADDR_SYSMODE_IS_SQ         = 0x02E28E20
ADDR_GET_EXP_MODE          = 0x02909CC8
ADDR_GET_FLEX_TV_MANUAL    = 0x028F70B8
ADDR_GET_CUR_SHUTTER       = 0x028F1508
ADDR_GET_LIMIT_MODE        = 0x0291FBC4
ADDR_GET_FILE_FORMAT       = 0x0290A088
ADDR_GET_MOVIE_FPS_SLOTS   = 0x029290A4
ADDR_GET_SQ_FPS            = 0x029259D4
ADDR_MODEL_NOTIFY          = 0x0256C714
ADDR_LOCK_ACQUIRE          = 0x01836E44
ADDR_LOCK_RELEASE          = 0x01836E68
ADDR_CTRL_LOCK             = 0x0258271C
ADDR_CTRL_UNLOCK           = 0x0258272C
ADDR_OSD_TOKEN_SLOT        = 0x01873510
ADDR_OSD_TOKEN_SET_STR     = 0x01856CFC
ADDR_TOKEN_LIST_CLEAR      = 0x01856D44

ANGLES_MDEG = [
    360000, 300000, 270000, 240000, 216000, 210000, 180000, 172800, 150000,
    144000, 120000, 90000, 86400, 72000, 45000, 30000, 22500, 11250, 5600,
]

ANGLES_OSD = [
    "360\u00b0", "300\u00b0", "270\u00b0", "240\u00b0",
    "216\u00b0", "210\u00b0", "180\u00b0", "172.8\u00b0",
    "150\u00b0", "144\u00b0", "120\u00b0", "90\u00b0",
    "86.4\u00b0", "72\u00b0", "45\u00b0", "30\u00b0",
    "22.5\u00b0", "11.25\u00b0", "5.6\u00b0",
]

MOVIE_FPS_X100 = [5994, 5000, 2997, 2500, 2398, 11988, 10000, 2398, 2400]
SQ_FPS_LIST = [240, 200, 120, 100, 60, 50, 30, 25, 15, 12, 8, 6, 4, 3, 2, 1]

COND = {
    "eq": 0x0, "ne": 0x1, "hs": 0x2, "cs": 0x2, "lo": 0x3, "cc": 0x3,
    "mi": 0x4, "pl": 0x5, "vs": 0x6, "vc": 0x7, "hi": 0x8, "ls": 0x9,
    "ge": 0xA, "lt": 0xB, "gt": 0xC, "le": 0xD, "al": 0xE,
}

X = lambda n: getattr(A, f"UC_ARM64_REG_X{n}")
W = lambda n: getattr(A, f"UC_ARM64_REG_W{n}")


def _reg(name: str) -> Tuple[int, int]:
    if name in ("sp", "xzr"):
        return 31, 1
    if name in ("wsp", "wzr"):
        return 31, 0
    if name[0] in ("x", "X"):
        return int(name[1:]), 1
    if name[0] in ("w", "W"):
        return int(name[1:]), 0
    raise ValueError(f"bad reg {name}")


class Asm:
    def __init__(self, base: int):
        self.base = base
        self.buf = bytearray()
        self.labels: Dict[str, int] = {}
        self.fixups: List[Tuple[int, str, str, dict]] = []

    def pc(self) -> int:
        return self.base + len(self.buf)

    def align(self, n: int) -> None:
        while len(self.buf) % n:
            self.buf.append(0)

    def label(self, name: str) -> int:
        assert name not in self.labels, f"duplicate label {name}"
        self.labels[name] = self.pc()
        return self.labels[name]

    def emit32(self, word: int) -> None:
        self.buf += struct.pack("<I", word & 0xFFFFFFFF)

    def bytes_data(self, b: bytes) -> None:
        self.buf += b

    def ret(self) -> None:
        self.emit32(0xD65F03C0)

    def b(self, target) -> None:
        if isinstance(target, str):
            self.fixups.append((len(self.buf), "b", target, {}))
            self.emit32(0)
        else:
            self.emit32(0x14000000 | (((target - self.pc()) >> 2) & 0x3FFFFFF))

    def bl(self, target) -> None:
        if isinstance(target, str):
            self.fixups.append((len(self.buf), "bl", target, {}))
            self.emit32(0)
        else:
            self.emit32(0x94000000 | (((target - self.pc()) >> 2) & 0x3FFFFFF))

    def b_cond(self, cond: str, target: str) -> None:
        self.fixups.append((len(self.buf), "b_cond", target, {"c": COND[cond]}))
        self.emit32(0)

    def cbz(self, rt: str, target: str) -> None:
        r, sf = _reg(rt)
        self.fixups.append((len(self.buf), "cbz", target, {"r": r, "sf": sf}))
        self.emit32(0)

    def cbnz(self, rt: str, target: str) -> None:
        r, sf = _reg(rt)
        self.fixups.append((len(self.buf), "cbnz", target, {"r": r, "sf": sf}))
        self.emit32(0)

    def adr(self, rd: str, target) -> None:
        r, _ = _reg(rd)
        if isinstance(target, str):
            self.fixups.append((len(self.buf), "adr", target, {"r": r}))
            self.emit32(0)
        else:
            delta = target - self.pc()
            self.emit32(0x10000000 | ((delta & 3) << 29) | (((delta >> 2) & 0x7FFFF) << 5) | r)

    def adrp_add(self, rd: str, target: int) -> None:
        r, _ = _reg(rd)
        pc_page = self.pc() & ~0xFFF
        t_page = target & ~0xFFF
        delta = (t_page - pc_page) >> 12
        self.emit32(0x90000000 | ((delta & 3) << 29) | (((delta >> 2) & 0x7FFFF) << 5) | r)
        lo = target & 0xFFF
        if lo:
            self.add_imm(rd, rd, lo)

    def mov_reg(self, rd: str, rm: str) -> None:
        d, sf = _reg(rd)
        m, _ = _reg(rm)
        if rd == "sp" or rm == "sp":
            self.add_imm(rd, rm, 0)
        else:
            self.emit32((sf << 31) | 0x2A0003E0 | (m << 16) | d)

    def movz(self, rd: str, imm16: int, shift: int = 0) -> None:
        d, sf = _reg(rd)
        self.emit32((sf << 31) | 0x52800000 | ((shift // 16) << 21) | ((imm16 & 0xFFFF) << 5) | d)

    def movk(self, rd: str, imm16: int, shift: int = 0) -> None:
        d, sf = _reg(rd)
        self.emit32((sf << 31) | 0x72800000 | ((shift // 16) << 21) | ((imm16 & 0xFFFF) << 5) | d)

    def mov_imm(self, rd: str, val: int) -> None:
        _, sf = _reg(rd)
        bits = 64 if sf else 32
        val &= (1 << bits) - 1
        self.movz(rd, val & 0xFFFF, 0)
        for sh in range(16, bits, 16):
            part = (val >> sh) & 0xFFFF
            if part:
                self.movk(rd, part, sh)

    def add_imm(self, rd: str, rn: str, imm12: int, lsl12: int = 0) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        self.emit32((sf << 31) | 0x11000000 | (lsl12 << 22) | ((imm12 & 0xFFF) << 10) | (n << 5) | d)

    def sub_imm(self, rd: str, rn: str, imm12: int, lsl12: int = 0) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        self.emit32((sf << 31) | 0x51000000 | (lsl12 << 22) | ((imm12 & 0xFFF) << 10) | (n << 5) | d)

    def add_reg(self, rd: str, rn: str, rm: str, lsl: int = 0) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        m, _ = _reg(rm)
        self.emit32((sf << 31) | 0x0B000000 | (m << 16) | ((lsl & 0x3F) << 10) | (n << 5) | d)

    def add_uxtw(self, rd: str, rn: str, rm: str, lsl: int = 0) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        m, _ = _reg(rm)
        self.emit32((sf << 31) | 0x0B204000 | (m << 16) | ((lsl & 7) << 10) | (n << 5) | d)

    def sub_reg(self, rd: str, rn: str, rm: str) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        m, _ = _reg(rm)
        self.emit32((sf << 31) | 0x4B000000 | (m << 16) | (n << 5) | d)

    def cmp_imm(self, rn: str, imm12: int) -> None:
        n, sf = _reg(rn)
        self.emit32((sf << 31) | 0x7100001F | ((imm12 & 0xFFF) << 10) | (n << 5))

    def cmp_reg(self, rn: str, rm: str) -> None:
        n, sf = _reg(rn)
        m, _ = _reg(rm)
        self.emit32((sf << 31) | 0x6B00001F | (m << 16) | (n << 5))

    def tst_low8(self, rn: str) -> None:
        n, sf = _reg(rn)
        assert sf == 0
        self.emit32(0x72001C1F | (n << 5))

    def eor_imm1(self, rd: str, rn: str) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        assert sf == 0
        self.emit32(0x52000000 | (n << 5) | d)

    def mul(self, rd: str, rn: str, rm: str) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        m, _ = _reg(rm)
        self.emit32((sf << 31) | 0x1B007C00 | (m << 16) | (n << 5) | d)

    def umull(self, xd: str, wn: str, wm: str) -> None:
        d, _ = _reg(xd)
        n, _ = _reg(wn)
        m, _ = _reg(wm)
        self.emit32(0x9BA07C00 | (m << 16) | (n << 5) | d)

    def udiv(self, rd: str, rn: str, rm: str) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        m, _ = _reg(rm)
        self.emit32((sf << 31) | 0x1AC00800 | (m << 16) | (n << 5) | d)

    def lsr_imm(self, rd: str, rn: str, shift: int) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        assert sf == 1
        self.emit32(0xD340FC00 | ((shift & 0x3F) << 16) | (n << 5) | d)

    def lsl_imm(self, rd: str, rn: str, shift: int) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        assert sf == 1
        immr = (64 - shift) & 0x3F
        imms = 63 - shift
        self.emit32(0xD3400000 | (1 << 22) | (immr << 16) | (imms << 10) | (n << 5) | d)

    def csel(self, rd: str, rn: str, rm: str, cond: str) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        m, _ = _reg(rm)
        self.emit32((sf << 31) | 0x1A800000 | (m << 16) | (COND[cond] << 12) | (n << 5) | d)

    def ldr_uoff(self, rt: str, rn: str, byte_off: int) -> None:
        t, sf = _reg(rt)
        n, _ = _reg(rn)
        sz = 3 if sf else 2
        self.emit32((sz << 30) | 0x39400000 | (((byte_off >> sz) & 0xFFF) << 10) | (n << 5) | t)

    def str_uoff(self, rt: str, rn: str, byte_off: int) -> None:
        t, sf = _reg(rt)
        n, _ = _reg(rn)
        sz = 3 if sf else 2
        self.emit32((sz << 30) | 0x39000000 | (((byte_off >> sz) & 0xFFF) << 10) | (n << 5) | t)

    def ldrb_uoff(self, wt: str, rn: str, byte_off: int) -> None:
        t, sf = _reg(wt)
        n, _ = _reg(rn)
        assert sf == 0
        self.emit32(0x39400000 | ((byte_off & 0xFFF) << 10) | (n << 5) | t)

    def strb_uoff(self, wt: str, rn: str, byte_off: int) -> None:
        t, sf = _reg(wt)
        n, _ = _reg(rn)
        assert sf == 0
        self.emit32(0x39000000 | ((byte_off & 0xFFF) << 10) | (n << 5) | t)

    def ldrb_idx(self, wt: str, xn: str, wm: str) -> None:
        t, _ = _reg(wt)
        n, _ = _reg(xn)
        m, _ = _reg(wm)
        self.emit32(0x38604800 | (m << 16) | (n << 5) | t)

    def ldrh_idx(self, wt: str, xn: str, wm: str) -> None:
        t, _ = _reg(wt)
        n, _ = _reg(xn)
        m, _ = _reg(wm)
        self.emit32(0x78605800 | (m << 16) | (n << 5) | t)

    def ldr_w_idx(self, wt: str, xn: str, wm: str) -> None:
        t, _ = _reg(wt)
        n, _ = _reg(xn)
        m, _ = _reg(wm)
        self.emit32(0xB8605800 | (m << 16) | (n << 5) | t)

    def ldr_x_idx(self, xt: str, xn: str, xm: str) -> None:
        t, _ = _reg(xt)
        n, _ = _reg(xn)
        m, _ = _reg(xm)
        self.emit32(0xF8607800 | (m << 16) | (n << 5) | t)

    def stp_pre(self, r1: str, r2: str, rn: str, imm: int) -> None:
        t1, sf = _reg(r1)
        t2, _ = _reg(r2)
        n, _ = _reg(rn)
        sh = 3 if sf else 2
        self.emit32((sf << 31) | 0x29800000 | (((imm >> sh) & 0x7F) << 15) | (t2 << 10) | (n << 5) | t1)

    def ldp_post(self, r1: str, r2: str, rn: str, imm: int) -> None:
        t1, sf = _reg(r1)
        t2, _ = _reg(r2)
        n, _ = _reg(rn)
        sh = 3 if sf else 2
        self.emit32((sf << 31) | 0x28C00000 | (((imm >> sh) & 0x7F) << 15) | (t2 << 10) | (n << 5) | t1)

    def stp_uoff(self, r1: str, r2: str, rn: str, imm: int) -> None:
        t1, sf = _reg(r1)
        t2, _ = _reg(r2)
        n, _ = _reg(rn)
        sh = 3 if sf else 2
        self.emit32((sf << 31) | 0x29000000 | (((imm >> sh) & 0x7F) << 15) | (t2 << 10) | (n << 5) | t1)

    def ldp_uoff(self, r1: str, r2: str, rn: str, imm: int) -> None:
        t1, sf = _reg(r1)
        t2, _ = _reg(r2)
        n, _ = _reg(rn)
        sh = 3 if sf else 2
        self.emit32((sf << 31) | 0x29400000 | (((imm >> sh) & 0x7F) << 15) | (t2 << 10) | (n << 5) | t1)

    def finalize(self) -> bytes:
        for off, kind, target, info in self.fixups:
            pc = self.base + off
            t = self.labels[target]
            delta = t - pc
            if kind == "b":
                w = 0x14000000 | ((delta >> 2) & 0x3FFFFFF)
            elif kind == "bl":
                w = 0x94000000 | ((delta >> 2) & 0x3FFFFFF)
            elif kind == "b_cond":
                w = 0x54000000 | (((delta >> 2) & 0x7FFFF) << 5) | info["c"]
            elif kind in ("cbz", "cbnz"):
                op = 0x34000000 if kind == "cbz" else 0x35000000
                w = (info["sf"] << 31) | op | (((delta >> 2) & 0x7FFFF) << 5) | info["r"]
            elif kind == "adr":
                w = 0x10000000 | ((delta & 3) << 29) | (((delta >> 2) & 0x7FFFF) << 5) | info["r"]
            else:
                raise ValueError(kind)
            struct.pack_into("<I", self.buf, off, w)
        return bytes(self.buf)


def encode_b(from_va: int, to_va: int) -> bytes:
    return struct.pack("<I", 0x14000000 | (((to_va - from_va) >> 2) & 0x3FFFFFF))


def encode_bl(from_va: int, to_va: int) -> bytes:
    return struct.pack("<I", 0x94000000 | (((to_va - from_va) >> 2) & 0x3FFFFFF))


def build_cave() -> Tuple[bytes, Dict[str, int]]:
    a = Asm(RX_CAVE_BASE)

    a.label("tbl_angles_mdeg")
    for mdeg in ANGLES_MDEG:
        a.bytes_data(struct.pack("<I", mdeg))

    a.label("tbl_movie_fps_x100")
    for fps in MOVIE_FPS_X100:
        a.bytes_data(struct.pack("<H", fps))

    a.label("tbl_sq_fps")
    a.bytes_data(bytes(SQ_FPS_LIST))

    a.align(4)
    a.label("tbl_angles_osd")
    for s in ANGLES_OSD:
        raw = s.encode("utf-8")
        assert len(raw) < 12
        a.bytes_data(raw.ljust(12, b"\x00"))
    a.align(4)

    # --- fn_get_state() -> x0 = RW_STATE_BASE ---
    a.label("fn_get_state")
    a.adrp_add("x0", RW_STATE_BASE)
    a.ldr_uoff("w1", "x0", OFF_MAGIC)
    a.mov_imm("w2", STATE_MAGIC)
    a.cmp_reg("w1", "w2")
    a.b_cond("eq", "get_state_ok")
    a.str_uoff("w2", "x0", OFF_MAGIC)
    a.movz("w1", 1)
    a.str_uoff("w1", "x0", OFF_ENABLED)
    a.movz("w1", DEFAULT_ANGLE_IDX)
    a.str_uoff("w1", "x0", OFF_ANGLE_IDX)
    a.str_uoff("wzr", "x0", OFF_GUARD)
    a.str_uoff("wzr", "x0", OFF_OSD_CNT)
    a.label("get_state_ok")
    a.ret()

    # --- fn_is_movie_manual_tv_lockfree() -> w0 = 0/1 ---
    # A7 IV 6.02 exposure_mode_t: 8=Movie S, 9=Movie M, 13=S&Q S, 14=S&Q M,
    # 15=Movie Flex, 16=S&Q Flex (active iff ADDR_GET_FLEX_TV_MANUAL == 1).
    a.label("fn_is_movie_manual_tv_lockfree")
    a.stp_pre("x29", "x30", "sp", -0x20)
    a.mov_reg("x29", "sp")
    a.stp_uoff("x19", "x20", "sp", 0x10)
    a.bl(ADDR_GET_EXP_MODE)
    a.ldr_uoff("w19", "x0", 0)
    a.bl(ADDR_GET_FLEX_TV_MANUAL)
    a.ldr_uoff("w20", "x0", 0)

    a.cmp_imm("w19", 8)
    a.b_cond("eq", "mtv_true")
    a.cmp_imm("w19", 9)
    a.b_cond("eq", "mtv_true")
    a.cmp_imm("w19", 13)
    a.b_cond("eq", "mtv_true")
    a.cmp_imm("w19", 14)
    a.b_cond("eq", "mtv_true")
    a.cmp_imm("w19", 15)
    a.b_cond("eq", "mtv_flex")
    a.cmp_imm("w19", 16)
    a.b_cond("ne", "mtv_false")
    a.label("mtv_flex")
    a.cmp_imm("w20", 1)
    a.b_cond("eq", "mtv_true")

    a.label("mtv_false")
    a.movz("w0", 0)
    a.b("mtv_done")
    a.label("mtv_true")
    a.movz("w0", 1)
    a.label("mtv_done")
    a.adrp_add("x1", RW_STATE_BASE)
    a.str_uoff("w0", "x1", OFF_MODE_OK)
    a.ldp_uoff("x19", "x20", "sp", 0x10)
    a.ldp_post("x29", "x30", "sp", 0x20)
    a.ret()

    # --- fn_get_fps_x100() -> w0 = fps_x100 ---
    # A7 IV 6.02:
    # - S&Q (ADDR_SYSMODE_IS_SQ): direct index into ADDR_GET_SQ_FPS (0x029259d4).
    # - Movie: FILE_FORMAT (0x0290a088) ->
    #     ff in 5..10: slot_off = (ff - 5) * 0x28 + 0x2c
    #     ff == 11:    fixed 23.98p (enum 7 -> 2398)
    #     ff == 12:    slot_off = 6 * 0x28 + 0x2c = 0x11c
    a.label("fn_get_fps_x100")
    a.stp_pre("x29", "x30", "sp", -0x40)
    a.mov_reg("x29", "sp")
    a.stp_uoff("x19", "x20", "sp", 0x10)
    a.stp_uoff("x21", "x22", "sp", 0x20)
    a.add_imm("x19", "x29", 0x30)
    a.mov_reg("x0", "x19")
    a.bl(ADDR_LOCK_ACQUIRE)
    a.bl(ADDR_GET_EXP_MODE)
    a.ldr_uoff("w20", "x0", 0)
    a.bl(ADDR_GET_FILE_FORMAT)
    a.ldr_uoff("w21", "x0", 0)
    a.mov_reg("x0", "x19")
    a.bl(ADDR_LOCK_RELEASE)

    a.mov_reg("w0", "w20")
    a.bl(ADDR_SYSMODE_IS_SQ)
    a.tst_low8("w0")
    a.b_cond("eq", "fps_is_movie")

    # S&Q path
    a.mov_reg("x0", "x19")
    a.bl(ADDR_LOCK_ACQUIRE)
    a.bl(ADDR_GET_SQ_FPS)
    a.ldr_uoff("w20", "x0", 0)
    a.mov_reg("x0", "x19")
    a.bl(ADDR_LOCK_RELEASE)
    a.cmp_imm("w20", 15)
    a.b_cond("hi", "fps_fallback_2398")
    a.adr("x1", "tbl_sq_fps")
    a.ldrb_idx("w0", "x1", "w20")
    a.movz("w1", 100)
    a.mul("w0", "w0", "w1")
    a.b("fps_done")

    # Movie path
    a.label("fps_is_movie")
    a.cmp_imm("w21", 11)
    a.b_cond("eq", "fps_fallback_2398")
    a.cmp_imm("w21", 12)
    a.b_cond("ne", "fps_check_5_10")
    a.movz("w21", 6)
    a.b("fps_read_slot")

    a.label("fps_check_5_10")
    a.sub_imm("w21", "w21", 5)
    a.cmp_imm("w21", 5)
    a.b_cond("hi", "fps_fallback_2398")

    a.label("fps_read_slot")
    a.mov_reg("x0", "x19")
    a.bl(ADDR_LOCK_ACQUIRE)
    a.bl(ADDR_GET_MOVIE_FPS_SLOTS)
    a.movz("w1", 0x28)
    a.mul("w1", "w21", "w1")
    a.add_imm("w1", "w1", 0x2C)
    a.add_uxtw("x0", "x0", "w1")
    a.ldr_uoff("w20", "x0", 0)
    a.mov_reg("x0", "x19")
    a.bl(ADDR_LOCK_RELEASE)
    a.cmp_imm("w20", 8)
    a.b_cond("hi", "fps_fallback_2398")
    a.adr("x1", "tbl_movie_fps_x100")
    a.ldrh_idx("w0", "x1", "w20")
    a.b("fps_done")

    a.label("fps_fallback_2398")
    a.movz("w0", 2398)
    a.label("fps_done")
    a.ldp_uoff("x21", "x22", "sp", 0x20)
    a.ldp_uoff("x19", "x20", "sp", 0x10)
    a.ldp_post("x29", "x30", "sp", 0x40)
    a.ret()

    # --- fn_apply_shutter() ---
    a.label("fn_apply_shutter")
    a.stp_pre("x29", "x30", "sp", -0x70)
    a.mov_reg("x29", "sp")
    a.stp_uoff("x19", "x20", "sp", 0x10)
    a.stp_uoff("x21", "x22", "sp", 0x20)
    a.stp_uoff("x23", "x24", "sp", 0x30)
    a.stp_uoff("x25", "x26", "sp", 0x40)
    a.stp_uoff("x27", "x28", "sp", 0x50)
    a.sub_imm("sp", "sp", 0x490)

    a.bl("fn_get_state")
    a.mov_reg("x19", "x0")
    a.ldr_uoff("w0", "x19", OFF_GUARD)
    a.cbnz("w0", "apply_ret")
    a.ldr_uoff("w0", "x19", OFF_ENABLED)
    a.cbz("w0", "apply_ret")

    a.bl("fn_is_movie_manual_tv_lockfree")
    a.cbz("w0", "apply_ret")

    a.movz("w0", 1)
    a.str_uoff("w0", "x19", OFF_GUARD)

    a.bl("fn_get_fps_x100")
    a.mov_reg("w20", "w0")
    a.str_uoff("w20", "x19", OFF_LAST_FPS)
    a.ldr_uoff("w21", "x19", OFF_ANGLE_IDX)
    a.cmp_imm("w21", 18)
    a.b_cond("ls", "apply_idx_ok")
    a.movz("w21", DEFAULT_ANGLE_IDX)
    a.str_uoff("w21", "x19", OFF_ANGLE_IDX)
    a.label("apply_idx_ok")
    a.adr("x0", "tbl_angles_mdeg")
    a.ldr_w_idx("w21", "x0", "w21")
    a.movz("w0", 3600)
    a.umull("x22", "w20", "w0")

    a.lsr_imm("x0", "x21", 1)
    a.add_reg("x0", "x22", "x0")
    a.udiv("x0", "x0", "x21")
    a.movz("w1", 1)
    a.str_uoff("w1", "x19", OFF_TGT_NUMER)
    a.str_uoff("w0", "x19", OFF_TGT_DENOM)

    a.add_imm("x20", "sp", 0x470)
    a.mov_reg("x0", "x20")
    a.bl(ADDR_LOCK_ACQUIRE)
    a.bl(ADDR_GET_CUR_SHUTTER)
    a.ldp_uoff("x2", "x3", "x0", 0)
    a.str_uoff("x2", "sp", 0x440)
    a.str_uoff("x3", "sp", 0x448)
    a.ldp_uoff("x4", "x5", "x0", 0x10)
    a.str_uoff("x4", "sp", 0x450)
    a.str_uoff("x5", "sp", 0x458)
    a.ldr_uoff("w1", "x0", 0x20)
    a.str_uoff("w1", "sp", 0x460)
    a.ldr_uoff("w23", "x0", 0)
    a.ldr_uoff("w24", "x0", 4)
    a.bl(ADDR_GET_EXP_MODE)
    a.ldr_uoff("w25", "x0", 0)
    a.bl(ADDR_GET_LIMIT_MODE)
    a.ldr_uoff("w26", "x0", 0)
    a.mov_reg("x0", "x20")
    a.bl(ADDR_LOCK_RELEASE)

    a.movz("x27", 0)
    a.mov_imm("w0", 0xFFFF)
    a.cmp_reg("w23", "w0")
    a.b_cond("eq", "cur_norm_done")
    a.add_reg("w0", "w23", "w23", lsl=1)
    a.cmp_reg("w0", "w24")
    a.b_cond("hi", "cur_gt_third")
    a.lsl_imm("x0", "x23", 32)
    a.add_reg("x27", "x24", "x0")
    a.b("cur_norm_done")
    a.label("cur_gt_third")
    a.movz("w0", 10)
    a.umull("x0", "w23", "w0")
    a.udiv("x0", "x0", "w24")
    a.lsl_imm("x0", "x0", 32)
    a.add_imm("x27", "x0", 10)
    a.label("cur_norm_done")

    a.movz("w3", 0)
    a.movz("w4", 0)
    a.mov_reg("w1", "w25")
    a.mov_reg("w2", "w26")
    a.mov_reg("x8", "sp")
    a.add_imm("x0", "sp", 0x440)
    a.bl(ADDR_BUILD_VALID_LIST)

    a.ldr_uoff("x20", "sp", 8)
    a.cbz("x20", "apply_notify_and_clear")
    a.add_imm("x23", "sp", 0x158)
    a.movz("x24", 0)
    a.mov_imm("w25", 0xFFFFFFFF)
    a.movz("w26", 0)
    a.mov_imm("x10", 0x7FFFFFFFFFFFFFFF)
    a.movz("x11", 10000)
    a.mov_imm("x12", 0x7FFFFFFFFFFFFFFF)
    a.mov_imm("w13", 0xFFFFFFFF)
    a.lsr_imm("x14", "x27", 32)
    a.mov_reg("w15", "w27")

    a.label("scan_loop")
    a.ldr_x_idx("x0", "x23", "x24")
    a.cmp_reg("x0", "x27")
    a.b_cond("ne", "scan_not_cur")
    a.mov_reg("w25", "w24")
    a.label("scan_not_cur")
    a.lsr_imm("x1", "x0", 32)
    a.mov_reg("w2", "w0")
    a.mul("x3", "x1", "x22")
    a.mul("x4", "x2", "x21")
    a.cbz("x3", "scan_next")
    a.cbz("x4", "scan_next")
    a.cmp_reg("x3", "x4")
    a.csel("x5", "x3", "x4", "hs")
    a.csel("x6", "x4", "x3", "hs")
    a.mul("x5", "x5", "x11")
    a.udiv("x5", "x5", "x6")
    a.cmp_reg("x5", "x10")
    a.b_cond("hs", "scan_check_cur_near")
    a.mov_reg("x10", "x5")
    a.mov_reg("w26", "w24")
    a.str_uoff("w1", "x19", OFF_ACT_NUMER)
    a.str_uoff("w2", "x19", OFF_ACT_DENOM)

    a.label("scan_check_cur_near")
    a.mul("x3", "x1", "x15")
    a.mul("x4", "x2", "x14")
    a.cbz("x3", "scan_next")
    a.cbz("x4", "scan_next")
    a.cmp_reg("x3", "x4")
    a.csel("x5", "x3", "x4", "hs")
    a.csel("x6", "x4", "x3", "hs")
    a.mul("x5", "x5", "x11")
    a.udiv("x5", "x5", "x6")
    a.cmp_reg("x5", "x12")
    a.b_cond("hs", "scan_next")
    a.mov_reg("x12", "x5")
    a.mov_reg("w13", "w24")

    a.label("scan_next")
    a.add_imm("x24", "x24", 1)
    a.cmp_reg("x24", "x20")
    a.b_cond("lo", "scan_loop")

    a.cmp_imm("w25", 0)
    a.b_cond("ge", "apply_have_cur")
    a.mov_reg("w25", "w13")
    a.cmp_imm("w25", 0)
    a.b_cond("lt", "apply_notify_and_clear")
    a.label("apply_have_cur")
    a.sub_reg("w1", "w26", "w25")
    a.cbz("w1", "apply_notify_and_clear")
    a.mov_reg("x20", "x1")
    a.add_imm("x28", "sp", 0x468)
    a.str_uoff("xzr", "sp", 0x468)
    a.mov_reg("x0", "x28")
    a.bl(ADDR_CTRL_LOCK)
    a.mov_reg("x0", "x28")
    a.mov_reg("w1", "w20")
    a.movz("w2", 0)
    a.bl("tramp_set_shut_seq")
    a.mov_reg("x0", "x28")
    a.bl(ADDR_CTRL_UNLOCK)

    a.ldr_uoff("w0", "x19", OFF_APPLY_CNT)
    a.add_imm("w0", "w0", 1)
    a.str_uoff("w0", "x19", OFF_APPLY_CNT)

    a.label("apply_notify_and_clear")
    a.movz("w0", KEY_CUR_SHUTTER)
    a.bl(ADDR_MODEL_NOTIFY)
    a.str_uoff("wzr", "x19", OFF_GUARD)
    a.label("apply_ret")
    a.add_imm("sp", "sp", 0x490)
    a.ldp_uoff("x19", "x20", "sp", 0x10)
    a.ldp_uoff("x21", "x22", "sp", 0x20)
    a.ldp_uoff("x23", "x24", "sp", 0x30)
    a.ldp_uoff("x25", "x26", "sp", 0x40)
    a.ldp_uoff("x27", "x28", "sp", 0x50)
    a.ldp_post("x29", "x30", "sp", 0x70)
    a.ret()

    # =========================================================================
    # HOOK 1: ADDR_SET_SHUT_SEQ (0x027b4fa4)
    # =========================================================================
    a.label("tramp_set_shut_seq")
    a.stp_pre("x29", "x30", "sp", -0x70)
    a.b(ADDR_SET_SHUT_SEQ + 4)

    a.label("hook_set_shut_seq")
    # Note: do NOT bypass on w2 != 0; A7 IV dial/step callers (0x01baf390, 0x01bb5194,
    # 0x02364f3c, 0x023661a4) pass w2=1 wrap flag. Keep the 3 internal LR bypass checks.
    a.adrp_add("x9", RET_BYPASS_MODE_SYNC)
    a.cmp_reg("x30", "x9")
    a.b_cond("eq", "tramp_set_shut_seq")
    a.adrp_add("x9", RET_BYPASS_ABS_A)
    a.cmp_reg("x30", "x9")
    a.b_cond("eq", "tramp_set_shut_seq")
    a.adrp_add("x9", RET_BYPASS_ABS_B)
    a.cmp_reg("x30", "x9")
    a.b_cond("eq", "tramp_set_shut_seq")

    a.adrp_add("x9", RW_STATE_BASE)
    a.ldr_uoff("w10", "x9", OFF_MAGIC)
    a.mov_imm("w11", STATE_MAGIC)
    a.cmp_reg("w10", "w11")
    a.b_cond("ne", "shut_seq_slow")
    a.ldr_uoff("w10", "x9", OFF_GUARD)
    a.cbnz("w10", "tramp_set_shut_seq")
    a.ldr_uoff("w10", "x9", OFF_ENABLED)
    a.cbz("w10", "tramp_set_shut_seq")

    a.label("shut_seq_slow")
    a.stp_pre("x29", "x30", "sp", -0x30)
    a.mov_reg("x29", "sp")
    a.stp_uoff("x19", "x20", "sp", 0x10)
    a.str_uoff("w2", "sp", 0x20)
    a.mov_reg("x19", "x0")
    a.mov_reg("w20", "w1")

    a.bl("fn_get_state")
    a.ldr_uoff("w1", "x0", OFF_GUARD)
    a.cbnz("w1", "shut_seq_restore_tramp")
    a.ldr_uoff("w1", "x0", OFF_ENABLED)
    a.cbz("w1", "shut_seq_restore_tramp")
    a.bl("fn_is_movie_manual_tv_lockfree")
    a.cbz("w0", "shut_seq_restore_tramp")

    a.bl("fn_get_state")
    a.ldr_uoff("w2", "x0", OFF_ANGLE_IDX)
    a.cmp_imm("w2", 18)
    a.b_cond("ls", "shut_seq_idx_ok")
    a.movz("w2", DEFAULT_ANGLE_IDX)
    a.label("shut_seq_idx_ok")
    a.cmp_imm("w20", 0)
    a.b_cond("lt", "shut_seq_slower")
    a.cmp_imm("w20", 18)
    a.b_cond("ls", "shut_seq_add_ok")
    a.movz("w20", 18)
    a.label("shut_seq_add_ok")
    a.add_reg("w2", "w2", "w20")
    a.cmp_imm("w2", 18)
    a.b_cond("ls", "shut_seq_store")
    a.movz("w2", 18)
    a.b("shut_seq_store")

    a.label("shut_seq_slower")
    a.sub_reg("w20", "wzr", "w20")
    a.cmp_imm("w20", 18)
    a.b_cond("ls", "shut_seq_sub_ok")
    a.movz("w20", 18)
    a.label("shut_seq_sub_ok")
    a.cmp_reg("w2", "w20")
    a.b_cond("lo", "shut_seq_zero")
    a.sub_reg("w2", "w2", "w20")
    a.b("shut_seq_store")
    a.label("shut_seq_zero")
    a.movz("w2", 0)

    a.label("shut_seq_store")
    a.str_uoff("w2", "x0", OFF_ANGLE_IDX)
    a.bl("fn_apply_shutter")
    a.movz("w0", 1)
    a.ldp_uoff("x19", "x20", "sp", 0x10)
    a.ldp_post("x29", "x30", "sp", 0x30)
    a.ret()

    a.label("shut_seq_restore_tramp")
    a.mov_reg("x0", "x19")
    a.mov_reg("w1", "w20")
    a.ldr_uoff("w2", "sp", 0x20)
    a.ldp_uoff("x19", "x20", "sp", 0x10)
    a.ldp_post("x29", "x30", "sp", 0x30)
    a.b("tramp_set_shut_seq")

    # =========================================================================
    # HOOKS 2-5: Movie FPS (standalone + bulk sync tail) / FileFormat / S&Q FPS
    # =========================================================================
    a.label("tramp_movie_fps_sync_a")
    a.sub_imm("sp", "sp", 0x1D0)
    a.b(ADDR_MOVIE_FPS_SYNC_A + 4)

    a.label("hook_movie_fps_sync_a")
    a.stp_pre("x29", "x30", "sp", -0x20)
    a.mov_reg("x29", "sp")
    a.bl("tramp_movie_fps_sync_a")
    a.bl("fn_get_state")
    a.ldr_uoff("w0", "x0", OFF_ENABLED)
    a.cbz("w0", "movie_fps_sync_a_ret")
    a.bl("fn_apply_shutter")
    a.label("movie_fps_sync_a_ret")
    a.ldp_post("x29", "x30", "sp", 0x20)
    a.ret()

    # Tail hook at 0x02ed59cc (`b 0x02e94628`) after unlocking key 0x2942
    a.label("hook_movie_fps_sync_b")
    a.stp_pre("x29", "x30", "sp", -0x20)
    a.mov_reg("x29", "sp")
    a.bl("fn_get_state")
    a.ldr_uoff("w0", "x0", OFF_ENABLED)
    a.cbz("w0", "movie_fps_sync_b_tail")
    a.bl("fn_apply_shutter")
    a.label("movie_fps_sync_b_tail")
    a.ldp_post("x29", "x30", "sp", 0x20)
    a.b(ADDR_MOVIE_FPS_SYNC_B_TAIL)

    a.label("tramp_file_format_sync")
    a.stp_pre("x29", "x30", "sp", -0x70)
    a.b(ADDR_FILE_FORMAT_SYNC + 4)

    a.label("hook_file_format_sync")
    a.stp_pre("x29", "x30", "sp", -0x20)
    a.mov_reg("x29", "sp")
    a.bl("tramp_file_format_sync")
    a.bl("fn_get_state")
    a.ldr_uoff("w0", "x0", OFF_ENABLED)
    a.cbz("w0", "file_format_sync_ret")
    a.bl("fn_apply_shutter")
    a.label("file_format_sync_ret")
    a.ldp_post("x29", "x30", "sp", 0x20)
    a.ret()

    a.label("tramp_sq_fps_sync")
    a.stp_pre("x29", "x30", "sp", -0x70)
    a.b(ADDR_SQ_FPS_SYNC + 4)

    a.label("hook_sq_fps_sync")
    a.stp_pre("x29", "x30", "sp", -0x20)
    a.mov_reg("x29", "sp")
    a.bl("tramp_sq_fps_sync")
    a.str_uoff("w0", "sp", 0x10)
    a.bl("fn_get_state")
    a.ldr_uoff("w0", "x0", OFF_ENABLED)
    a.cbz("w0", "sq_fps_ret")
    a.bl("fn_apply_shutter")
    a.label("sq_fps_ret")
    a.ldr_uoff("w0", "sp", 0x10)
    a.ldp_post("x29", "x30", "sp", 0x20)
    a.ret()

    # =========================================================================
    # HOOK 6: ADDR_KEY_REMAP_BL (0x01f06690, before bl 0x0183aaa4 pre-remap):
    # x0 = mgr+0x58, x1 = &[x29,#0x1f8] (&buf_key), x2 = &[x29,#0x80] (&out_key),
    # x3 = x24+8 (&raw_key), w4 = [x27,#0x430]
    # =========================================================================
    a.label("hook_key_remap")
    a.ldr_uoff("w9", "x1", 0)
    a.mov_imm("w10", TOGGLE_KEY_C1)
    a.sub_reg("w11", "w9", "w10")
    a.cmp_imm("w11", 2)
    a.b_cond("hi", "key_pass_fast")

    a.stp_pre("x29", "x30", "sp", -0x40)
    a.mov_reg("x29", "sp")
    a.stp_uoff("x19", "x20", "sp", 0x10)
    a.stp_uoff("x21", "x22", "sp", 0x20)
    a.str_uoff("w4", "sp", 0x30)
    a.str_uoff("w11", "sp", 0x34)
    a.mov_reg("x19", "x0")
    a.mov_reg("x20", "x1")
    a.mov_reg("x21", "x2")
    a.mov_reg("x22", "x3")

    a.bl("fn_is_movie_manual_tv_lockfree")
    a.cbz("w0", "key_pass_restore")

    a.ldr_uoff("w11", "sp", 0x34)
    a.cbnz("w11", "key_consumed")

    a.bl("fn_get_state")
    a.mov_imm("w3", TOGGLE_KEY_C1)
    a.str_uoff("w3", "x0", OFF_LAST_KEY)
    a.ldr_uoff("w1", "x0", OFF_ENABLED)
    a.eor_imm1("w1", "w1")
    a.str_uoff("w1", "x0", OFF_ENABLED)
    a.ldr_uoff("w2", "x0", OFF_TOGGLE_CNT)
    a.add_imm("w2", "w2", 1)
    a.str_uoff("w2", "x0", OFF_TOGGLE_CNT)
    a.cbz("w1", "key_toggled_off")
    a.bl("fn_apply_shutter")
    a.b("key_consumed")

    a.label("key_toggled_off")
    a.movz("w0", KEY_CUR_SHUTTER)
    a.bl(ADDR_MODEL_NOTIFY)

    a.label("key_consumed")
    a.mov_imm("w1", KEY_NONE)
    a.str_uoff("w1", "x20", 0)
    a.str_uoff("w1", "x21", 0)
    a.ldp_uoff("x21", "x22", "sp", 0x20)
    a.ldp_uoff("x19", "x20", "sp", 0x10)
    a.ldp_post("x29", "x30", "sp", 0x40)
    a.ret()

    a.label("key_pass_restore")
    a.mov_reg("x0", "x19")
    a.mov_reg("x1", "x20")
    a.mov_reg("x2", "x21")
    a.mov_reg("x3", "x22")
    a.ldr_uoff("w4", "sp", 0x30)
    a.ldp_uoff("x21", "x22", "sp", 0x20)
    a.ldp_uoff("x19", "x20", "sp", 0x10)
    a.ldp_post("x29", "x30", "sp", 0x40)
    a.label("key_pass_fast")
    a.b(ADDR_KEY_REMAP_FN)

    # =========================================================================
    # HOOK 7: ADDR_OSD_FORMAT (0x0243dbc4): LOCK-FREE + STATIC STRING POINTER
    # =========================================================================
    a.label("hook_osd_format")
    a.stp_pre("x29", "x30", "sp", -0x20)
    a.mov_reg("x29", "sp")
    a.str_uoff("x20", "sp", 0x10)

    a.strb_uoff("wzr", "x19", 0x43)
    a.bl("fn_get_state")
    a.mov_reg("x20", "x0")
    a.ldr_uoff("w0", "x20", OFF_ENABLED)
    a.cbz("w0", "osd_fmt_stock")
    a.bl("fn_is_movie_manual_tv_lockfree")
    a.cbz("w0", "osd_fmt_stock")

    a.ldr_uoff("w1", "x20", OFF_ANGLE_IDX)
    a.cmp_imm("w1", 18)
    a.b_cond("ls", "osd_idx_ok")
    a.movz("w1", DEFAULT_ANGLE_IDX)
    a.label("osd_idx_ok")
    a.adr("x2", "tbl_angles_osd")
    a.movz("w3", 12)
    a.mul("w1", "w1", "w3")
    a.add_uxtw("x20", "x2", "w1")

    a.add_imm("x0", "x19", 0x50)
    a.movz("w1", 0)
    a.bl(ADDR_OSD_TOKEN_SLOT)
    a.mov_reg("x1", "x20")
    a.bl(ADDR_OSD_TOKEN_SET_STR)

    a.adrp_add("x20", RW_STATE_BASE)
    a.ldr_uoff("w0", "x20", OFF_OSD_CNT)
    a.add_imm("w0", "w0", 1)
    a.str_uoff("w0", "x20", OFF_OSD_CNT)

    a.strb_uoff("wzr", "x19", 0x40)
    a.movz("w0", OSD_SENTINEL)
    a.strb_uoff("w0", "x19", 0x43)

    a.ldr_uoff("x20", "sp", 0x10)
    a.ldp_post("x29", "x30", "sp", 0x20)
    a.b(ADDR_OSD_FORMAT_EPILOGUE)

    a.label("osd_fmt_stock")
    a.ldr_uoff("x20", "sp", 0x10)
    a.ldp_post("x29", "x30", "sp", 0x20)
    a.ldrb_uoff("w0", "x19", 0x4D)
    a.b(ADDR_OSD_FORMAT + 4)

    # =========================================================================
    # HOOK 8: ADDR_OSD_VIEW_MP (0x018b9e88) -- raw "${v1}" + CENTER align (124px stock box)
    # =========================================================================
    a.label("hook_osd_view_mp")
    a.ldrb_uoff("w0", "x20", 0x2BB)
    a.cmp_imm("w0", OSD_SENTINEL)
    a.b_cond("ne", "view_mp_stock")
    a.mov_imm("w1", OSD_HALIGN_CENTER)
    a.str_uoff("w1", "x19", 0x4C)
    a.mov_imm("w0", OSD_RAW_STR_PAT)
    a.b(ADDR_OSD_VIEW_MP_JOIN)
    a.label("view_mp_stock")
    a.ldrb_uoff("w0", "x20", 0x2C5)
    a.b(ADDR_OSD_VIEW_MP + 4)

    # =========================================================================
    # HOOKS 9-11: LiveView widgets 1/2/3
    # =========================================================================
    for lbl, va, join_va in (
        ("lv1", ADDR_OSD_LV1, ADDR_OSD_LV1_JOIN),
        ("lv2", ADDR_OSD_LV2, ADDR_OSD_LV2_JOIN),
        ("lv3", ADDR_OSD_LV3, ADDR_OSD_LV3_JOIN),
    ):
        a.label(f"hook_osd_{lbl}")
        a.ldrb_uoff("w0", "x29", 0x7B)
        a.cmp_imm("w0", OSD_SENTINEL)
        a.b_cond("ne", f"{lbl}_stock")
        a.mov_imm("w0", OSD_RAW_STR_PAT)
        a.b(join_va)
        a.label(f"{lbl}_stock")
        a.ldrb_uoff("w0", "x29", 0x85)
        a.b(va + 4)

    # =========================================================================
    # HOOK 12: ADDR_VIEW_MP_UPDATE (0x018b9f8c)
    # =========================================================================
    a.label("hook_view_mp_update")
    a.ldrb_uoff("w0", "x19", 0x2A4)
    a.cbz("w0", "view_mp_update_hide")
    a.ldrb_uoff("w0", "x19", 0x2B8)
    a.cbz("w0", "view_mp_update_draw")
    a.label("view_mp_update_hide")
    a.add_imm("x0", "x19", 0x5C0)
    a.movz("w1", 3)
    a.bl(ADDR_WIDGET_SET_MODE)
    a.b(ADDR_VIEW_MP_UPDATE_RET)
    a.label("view_mp_update_draw")
    a.b(ADDR_VIEW_MP_UPDATE_DRAW)

    # =========================================================================
    # HOOKS 13-14: ADDR_MP_DESC_MODE_BL (0x018ba9c4) & ADDR_MP_SYNC_MODE_BL (0x018bab3c)
    # =========================================================================
    a.label("hook_mp_get_mode")
    a.ldr_uoff("w9", "x0", 0x208)
    a.cmp_imm("w9", 5)
    a.b_cond("ne", "mp_get_mode_stock")
    a.ldrb_uoff("w9", "x0", 0x2BB)
    a.cmp_imm("w9", OSD_SENTINEL)
    a.b_cond("ne", "mp_get_mode_stock")
    a.movz("w0", 3)
    a.ret()
    a.label("mp_get_mode_stock")
    a.b(ADDR_WIDGET_GET_MODE)

    # =========================================================================
    # HOOK 15: ADDR_FOOTER_TOUCH_SHUTTER (0x0244480c) -- FooterTouch "< 180° >"
    # =========================================================================
    a.label("hook_footer_touch_shutter")
    a.stp_pre("x29", "x30", "sp", -0x30)
    a.mov_reg("x29", "sp")
    a.stp_uoff("x19", "x20", "sp", 0x10)
    a.stp_uoff("x21", "x4", "sp", 0x20)
    a.mov_reg("x19", "x1")
    a.mov_reg("x20", "x3")
    a.bl("fn_get_state")
    a.ldr_uoff("w0", "x0", OFF_ENABLED)
    a.cbz("w0", "footer_touch_stock")
    a.bl("fn_is_movie_manual_tv_lockfree")
    a.cbz("w0", "footer_touch_stock")
    a.bl("fn_get_state")
    a.ldr_uoff("w1", "x0", OFF_ANGLE_IDX)
    a.cmp_imm("w1", 18)
    a.b_cond("ls", "footer_idx_ok")
    a.movz("w1", DEFAULT_ANGLE_IDX)
    a.label("footer_idx_ok")
    a.adr("x2", "tbl_angles_osd")
    a.movz("w3", 12)
    a.mul("w1", "w1", "w3")
    a.add_uxtw("x21", "x2", "w1")
    a.mov_imm("w2", OSD_FOOTER_PAT)
    a.str_uoff("w2", "x19", 0x30)
    a.add_imm("x0", "x19", 0x58)
    a.bl(ADDR_TOKEN_LIST_CLEAR)
    a.add_imm("x0", "x19", 0x58)
    a.movz("w1", 0)
    a.bl(ADDR_OSD_TOKEN_SLOT)
    a.mov_reg("x1", "x21")
    a.bl(ADDR_OSD_TOKEN_SET_STR)
    a.ldp_uoff("x21", "x4", "sp", 0x20)
    a.ldp_uoff("x19", "x20", "sp", 0x10)
    a.ldp_post("x29", "x30", "sp", 0x30)
    a.ret()

    a.label("footer_touch_stock")
    a.mov_reg("x1", "x19")
    a.mov_reg("x3", "x20")
    a.ldp_uoff("x21", "x4", "sp", 0x20)
    a.ldp_uoff("x19", "x20", "sp", 0x10)
    a.ldp_post("x29", "x30", "sp", 0x30)
    a.stp_pre("x29", "x30", "sp", -0x20)
    a.b(ADDR_FOOTER_TOUCH_CONT)

    cave_bytes = a.finalize()
    assert len(cave_bytes) <= (RX_CAVE_LIMIT - RX_CAVE_BASE), (
        f"RX cave overflow: {len(cave_bytes)} > {RX_CAVE_LIMIT - RX_CAVE_BASE}"
    )
    return cave_bytes, a.labels


def build_artifacts(z: bytes):
    cave_bytes, labels = build_cave()
    cave_sz = (len(cave_bytes) + 15) & ~15
    assert RX_CAVE_BASE + cave_sz <= RX_CAVE_LIMIT
    assert (RX_CAVE_BASE - RELA_DYN_OFF) % 24 == 0
    for k in range((cave_sz + 23) // 24):
        assert struct.unpack_from("<I", z, RX_CAVE_BASE + 8 + 24 * k)[0] == 0x101

    cave_new = cave_bytes.ljust(cave_sz, b"\x00")
    cave_old = z[RX_CAVE_BASE:RX_CAVE_BASE + cave_sz]

    hook_specs = [
        ("hook_set_shut_seq",         ADDR_SET_SHUT_SEQ,         encode_b(ADDR_SET_SHUT_SEQ,         labels["hook_set_shut_seq"])),
        ("hook_movie_fps_sync_a",     ADDR_MOVIE_FPS_SYNC_A,     encode_b(ADDR_MOVIE_FPS_SYNC_A,     labels["hook_movie_fps_sync_a"])),
        ("hook_movie_fps_sync_b",     ADDR_MOVIE_FPS_SYNC_B,     encode_b(ADDR_MOVIE_FPS_SYNC_B,     labels["hook_movie_fps_sync_b"])),
        ("hook_file_format_sync",     ADDR_FILE_FORMAT_SYNC,     encode_b(ADDR_FILE_FORMAT_SYNC,     labels["hook_file_format_sync"])),
        ("hook_sq_fps_sync",          ADDR_SQ_FPS_SYNC,          encode_b(ADDR_SQ_FPS_SYNC,          labels["hook_sq_fps_sync"])),
        ("hook_key_remap_bl",         ADDR_KEY_REMAP_BL,         encode_bl(ADDR_KEY_REMAP_BL,        labels["hook_key_remap"])),
        ("hook_osd_format",           ADDR_OSD_FORMAT,           encode_b(ADDR_OSD_FORMAT,           labels["hook_osd_format"])),
        ("hook_osd_view_mp",          ADDR_OSD_VIEW_MP,          encode_b(ADDR_OSD_VIEW_MP,          labels["hook_osd_view_mp"])),
        ("hook_osd_lv1",              ADDR_OSD_LV1,              encode_b(ADDR_OSD_LV1,              labels["hook_osd_lv1"])),
        ("hook_osd_lv2",              ADDR_OSD_LV2,              encode_b(ADDR_OSD_LV2,              labels["hook_osd_lv2"])),
        ("hook_osd_lv3",              ADDR_OSD_LV3,              encode_b(ADDR_OSD_LV3,              labels["hook_osd_lv3"])),
        ("hook_view_mp_update",       ADDR_VIEW_MP_UPDATE,       encode_b(ADDR_VIEW_MP_UPDATE,       labels["hook_view_mp_update"])),
        ("hook_mp_desc_mode_bl",      ADDR_MP_DESC_MODE_BL,      encode_bl(ADDR_MP_DESC_MODE_BL,     labels["hook_mp_get_mode"])),
        ("hook_mp_sync_mode_bl",      ADDR_MP_SYNC_MODE_BL,      encode_bl(ADDR_MP_SYNC_MODE_BL,     labels["hook_mp_get_mode"])),
        ("hook_footer_touch_shutter", ADDR_FOOTER_TOUCH_SHUTTER, encode_b(ADDR_FOOTER_TOUCH_SHUTTER, labels["hook_footer_touch_shutter"])),
    ]

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    expected_mnem = {
        "hook_set_shut_seq":         ("stp", "x29, x30, [sp, #-0x70]!"),
        "hook_movie_fps_sync_a":     ("sub", "sp, sp, #0x1d0"),
        "hook_movie_fps_sync_b":     ("b", "#0x2e94628"),
        "hook_file_format_sync":     ("stp", "x29, x30, [sp, #-0x70]!"),
        "hook_sq_fps_sync":          ("stp", "x29, x30, [sp, #-0x70]!"),
        "hook_key_remap_bl":         ("bl", "#0x183aaa4"),
        "hook_osd_format":           ("ldrb", "w0, [x19, #0x4d]"),
        "hook_osd_view_mp":          ("ldrb", "w0, [x20, #0x2c5]"),
        "hook_osd_lv1":              ("ldrb", "w0, [x29, #0x85]"),
        "hook_osd_lv2":              ("ldrb", "w0, [x29, #0x85]"),
        "hook_osd_lv3":              ("ldrb", "w0, [x29, #0x85]"),
        "hook_view_mp_update":       ("ldrb", "w0, [x19, #0x2b8]"),
        "hook_mp_desc_mode_bl":      ("bl", "#0x1715600"),
        "hook_mp_sync_mode_bl":      ("bl", "#0x1715600"),
        "hook_footer_touch_shutter": ("stp", "x29, x30, [sp, #-0x20]!"),
    }

    sites = []
    patches = []
    sites.append((0, 16, 0, z[0:16], b""))
    for o in range(0, cave_sz, 16):
        n = min(16, cave_sz - o)
        s, c = cave_old[o:o + n], cave_new[o:o + n]
        sites.append((RX_CAVE_BASE + o, n, 1 if s != c else 0, s, c if s != c else b""))
        if s != c:
            patches.append({
                "binary": "appFw.so", "kind": "S-cave",
                "file_off": hex(RX_CAVE_BASE + o), "va": hex(RX_CAVE_BASE + o),
                "old": s.hex(), "new": c.hex(), "code": True,
                "note": "code area chunk (dead .rela.dyn ABS64 records)",
            })
    for name, va, new_b in hook_specs:
        old_b = z[va:va + 4]
        ins = list(md.disasm(old_b, va))
        assert len(ins) == 1 and (ins[0].mnemonic, ins[0].op_str) == expected_mnem[name], (
            f"unexpected insn at {name} (0x{va:08x}): {[(i.mnemonic, i.op_str) for i in ins]}"
        )
        sites.append((va, 4, 1, old_b, new_b))
        patches.append({
            "binary": "appFw.so", "kind": "hook",
            "file_off": hex(va), "va": hex(va),
            "old": old_b.hex(), "new": new_b.hex(), "code": True,
            "note": f"{name}: {ins[0].mnemonic} {ins[0].op_str}",
        })

    assert len(sites) <= 256, f"PB_MAX overflow: {len(sites)}"

    def fmt_b(b: bytes, n: int) -> str:
        return ", ".join(f"0x{b[i]:02x}" if i < len(b) else "0x00" for i in range(n))

    h_lines = [
        f"/* Generated by build_shutter3_a7iv.py ({NAME}, A7 IV 6.02). */",
        f'#define PB_DESIGN "{NAME}"',
        '#define PB_LIB    "appFw.so"',
        f"#define PB_N_S0   {len(sites)}",
        "#define PB_N_DS   0",
        "#define PB_N_PTR  0",
        "#define PB_N_TREE 0",
        "#define PB_BLOCK_BYTES 0",
        f"static const struct pb_site pb_s0[PB_N_S0] = {{",
    ]
    for off, n, kind, sb, cb in sites:
        h_lines.append(f"    {{ 0x{off:08x}, {n:2d}, {kind}, {{ {fmt_b(sb, 16)} }}, {{ {fmt_b(cb, 16)} }} }},")
    h_lines += [
        "};",
        "static const struct pb_site pb_ds[1];",
        "static const u32 pb_ds_foff[1];",
        "static const struct pb_ptr pb_ptr[1];",
        "static const struct pb_treev pb_trees[1];",
        "static const u8 pb_block[1];",
    ]

    design_obj = {
        "schema_version": 1,
        "design": NAME,
        "build": "a7iv_602",
        "camera": "ILCE-7M4 (A7 IV), firmware 6.02",
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical hardware",
        "persistent_writes": False,
        "appFw_sha256": APPFW_SHA256,
        "rx_cave": hex(RX_CAVE_BASE),
        "rx_cave_size": cave_sz,
        "rw_state": hex(RW_STATE_BASE),
        "rw_state_size": RW_STATE_SIZE,
        "labels": {k: hex(v) for k, v in labels.items()},
        "patches": patches,
    }
    return cave_bytes, labels, sites, "\n".join(h_lines) + "\n", design_obj


def compile_helpers() -> Dict[int, Path]:
    out = {}
    base_flags = [
        sys.executable, "-m", "ziglang", "cc", "-target", "aarch64-linux-gnu",
        "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
        "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-builtin",
        "-fno-asynchronous-unwind-tables", "-Wl,-soname,libJit.so",
        "-Wl,--no-undefined", "-Wl,-z,now", "-g0", "-s", "-Wl,-z,max-page-size=4096",
    ]
    for lvl in (36, 37, 38):
        so = HELPER / f"libJit_level{lvl}_{NAME}.so"
        subprocess.run(
            base_flags + [
                f"-DLEVEL={lvl}",
                "-DPB_MAX=256",
                f'-DPB_H="{PB_H.name}"',
                "-I", str(HERE),
                str(PB_C),
                "-o", str(so),
            ],
            check=True,
        )
        out[lvl] = so
    return out


def emulate_elf_lifecycle(z: bytes, helpers: Dict[int, Path], sites) -> List[str]:
    lines = ["=== AArch64 ELF Helper Lifecycle & Rollback Emulation ==="]

    def run_elf(so_path: Path, appfw_mem: bytearray, fail_after_write: int | None = None) -> Tuple[str, int]:
        elf = so_path.read_bytes()
        off, es, num = struct.unpack_from("<Q", elf, 0x20)[0], *struct.unpack_from("<HH", elf, 0x36)
        ph = [struct.unpack_from("<IIQQQQQQ", elf, off + k * es) for k in range(num)]
        SOB, APP_BASE, STACK, STOP = 0x10000000, 0x4000000000, 0x50000000, 0x60000000
        mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        mu.reg_write(A.UC_ARM64_REG_CPACR_EL1, mu.reg_read(A.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
        mu.mem_map(SOB, 0x100000)
        mu.mem_map(STACK, 0x100000)
        mu.mem_map(STOP, 0x1000)
        app_map_sz = (len(appfw_mem) + 0xFFF) & ~0xFFF
        mu.mem_map(APP_BASE, app_map_sz)
        mu.mem_write(APP_BASE, bytes(appfw_mem))

        for p in ph:
            if p[0] == 1:
                mu.mem_write(SOB + p[3], elf[p[2]:p[2] + p[5]])
        dyn = next(p for p in ph if p[0] == 2)
        tags = {}
        for o in range(dyn[2], dyn[2] + dyn[5], 16):
            t, v = struct.unpack_from("<qQ", elf, o)
            if t == 0:
                break
            tags[t] = v
        va2off = lambda va: next(p[2] + va - p[3] for p in ph if p[0] == 1 and p[3] <= va < p[3] + p[5])
        for t, s in ((7, 8), (23, 2)):
            for o in range(va2off(tags[t]), va2off(tags[t]) + tags[s], 24) if t in tags else ():
                where, info, add = struct.unpack_from("<QQq", elf, o)
                assert (info & 0xFFFFFFFF) == 1027
                mu.mem_write(SOB + where, struct.pack("<Q", SOB + add))
        init = [struct.unpack("<Q", mu.mem_read(SOB + tags[25] + o, 8))[0] for o in range(0, tags[27], 8)]

        maps_txt = (
            f"{APP_BASE:012x}-{APP_BASE + APPFW_MAPPED:012x} r-xp 00000000 00:00 1 /usr/lib/appFw.so\n"
        ).encode()
        st = {"out": bytearray(), "fds": {}, "writes": 0}

        def hook_svc(uc, _intno, _ud):
            nr, a0, a1, a2, a3 = (uc.reg_read(X(i)) for i in (8, 0, 1, 2, 3))
            if nr == 56:
                raw = uc.mem_read(a1, 128)
                path = raw[:raw.index(0)].decode()
                if path.endswith("readcheck_result.txt"):
                    r = 3
                elif path == "/proc/self/maps":
                    r = 4
                    st["fds"][4] = [maps_txt, 0]
                elif path == "/proc/self/mem":
                    r = 5
                elif path == "/proc/version":
                    r = 6
                    st["fds"][6] = [b"Linux version 4.14.0-a7iv\n", 0]
                else:
                    r = -2
            elif nr == 63:
                if a0 in st["fds"]:
                    buf, pos = st["fds"][a0]
                    chunk = buf[pos:pos + a2]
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
            elif nr == 67:
                assert a0 == 5 and APP_BASE <= a3 and a3 + a2 <= APP_BASE + len(appfw_mem)
                uc.mem_write(a1, bytes(appfw_mem[a3 - APP_BASE:a3 - APP_BASE + a2]))
                r = a2
            elif nr == 68:
                assert a0 == 5 and APP_BASE <= a3 and a3 + a2 <= APP_BASE + len(appfw_mem)
                st["writes"] += 1
                if fail_after_write is not None and st["writes"] == fail_after_write:
                    # Simulate write/readback failure: leave old bytes and return -5 (or partial corruption undone)
                    r = -5
                else:
                    appfw_mem[a3 - APP_BASE:a3 - APP_BASE + a2] = bytes(uc.mem_read(a1, a2))
                    r = a2
            elif nr == 57:
                st["fds"].pop(a0, None)
                r = 0
            elif nr == 175:
                r = 0
            else:
                raise AssertionError(f"unexpected syscall {nr}")
            uc.reg_write(X(0), r & 0xFFFFFFFFFFFFFFFF)

        mu.hook_add(UC_HOOK_INTR, hook_svc)
        for fn in init:
            mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0x80000)
            mu.reg_write(A.UC_ARM64_REG_X30, STOP)
            mu.emu_start(fn, STOP)
        return st["out"].decode("utf-8"), st["writes"]

    mem = bytearray(z[:APPFW_MAPPED])
    out36, w36 = run_elf(helpers[36], mem)
    assert "== level 36 verdict: READY:" in out36 and w36 == 0, out36
    assert bytes(mem) == z[:APPFW_MAPPED]
    lines.append(f"  [PASS] level 36 check (stock): verdict READY, {len(sites)} entries, 0 writes")

    out37, w37 = run_elf(helpers[37], mem)
    assert "DONE: every site holds the target bytes (apply)" in out37, out37
    lines.append(f"  [PASS] level 37 apply: DONE ({w37} writes, cave first, 15 hooks last)")

    out36_a, w36_a = run_elf(helpers[36], mem)
    assert "== level 36 verdict: APPLIED:" in out36_a and w36_a == 0, out36_a
    lines.append("  [PASS] level 36 check (applied): verdict APPLIED, 0 writes")

    out37_id, w37_id = run_elf(helpers[37], mem)
    assert "NOTHING TO DO: every site already holds the target bytes (apply)" in out37_id and w37_id == 0
    lines.append("  [PASS] level 37 idempotency: NOTHING TO DO, 0 writes")

    out38, w38 = run_elf(helpers[38], mem)
    assert "DONE: every site holds the target bytes (put back)" in out38, out38
    assert bytes(mem) == z[:APPFW_MAPPED]
    lines.append(f"  [PASS] level 38 put back: DONE ({w38} writes), bit-exact stock restore verified")

    out38_id, w38_id = run_elf(helpers[38], mem)
    assert "NOTHING TO DO: every site already holds the target bytes (put back)" in out38_id and w38_id == 0
    lines.append("  [PASS] level 38 idempotency: NOTHING TO DO, 0 writes")

    # Guard refusal: corrupt byte 0 of ELF header guard
    bad_mem = bytearray(z[:APPFW_MAPPED])
    bad_mem[0] ^= 0xFF
    out_ref, w_ref = run_elf(helpers[37], bad_mem)
    assert "!! refused: a guard or a site is not as it must be; nothing is written" in out_ref and w_ref == 0
    assert bad_mem[RX_CAVE_BASE:RX_CAVE_BASE + 16] == z[RX_CAVE_BASE:RX_CAVE_BASE + 16]
    lines.append("  [PASS] level 37 guard refusal: refused with 0 writes")

    # Write failure rollback on 10th write
    rb_mem = bytearray(z[:APPFW_MAPPED])
    out_rb, w_rb = run_elf(helpers[37], rb_mem, fail_after_write=10)
    assert "NOT DONE: a step failed; every site this run touched was put back" in out_rb
    assert "UNDO INCOMPLETE" not in out_rb
    assert bytes(rb_mem) == z[:APPFW_MAPPED]
    lines.append(f"  [PASS] level 37 rollback on write failure #{10}: all prior writes undone, bit-exact stock")

    return lines


def emulate_shutter3(z: bytes, cave_bytes: bytes, labels: Dict[str, int], sites) -> List[str]:
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(A.UC_ARM64_REG_CPACR_EL1, mu.reg_read(A.UC_ARM64_REG_CPACR_EL1) | (3 << 20))

    # Map PT_LOAD[0] RX + PT_LOAD[1] RW + stack + scratch
    mu.mem_map(0x00000000, 0x050C0000)
    mu.mem_write(0x00000000, z[:0x050BBA58])
    mu.mem_map(0x050C0000, 0x03EA0000)  # covers 0x050cc648..0x08f60000 (.bss up to 0x08f5ffd0)
    mu.mem_map(0x0F000000, 0x00100000)
    mu.mem_map(0x10000000, 0x00010000)  # heap/widget test buffers

    # Apply cave + hooks to emulated appFw.so memory
    for off, n, kind, _, cb in sites:
        if kind:
            mu.mem_write(off, cb)

    STOP = 0x0F000000
    SP_TOP = 0x0F0F0000
    mu.mem_write(STOP, b"\x00\x00\x00\x00")

    # Resolving globals via their real pure-leaf getters!
    def read_ptr_from_getter(fn_va: int) -> int:
        mu.reg_write(A.UC_ARM64_REG_SP, SP_TOP)
        mu.reg_write(A.UC_ARM64_REG_X30, STOP)
        mu.emu_start(fn_va, STOP)
        return mu.reg_read(X(0))

    g_exp_mode = read_ptr_from_getter(ADDR_GET_EXP_MODE)
    g_flex_tv = read_ptr_from_getter(ADDR_GET_FLEX_TV_MANUAL)
    g_cur_shut = read_ptr_from_getter(ADDR_GET_CUR_SHUTTER)
    g_limit_mode = read_ptr_from_getter(ADDR_GET_LIMIT_MODE)
    g_file_fmt = read_ptr_from_getter(ADDR_GET_FILE_FORMAT)
    g_fps_slots = read_ptr_from_getter(ADDR_GET_MOVIE_FPS_SLOTS)
    g_sq_fps = read_ptr_from_getter(ADDR_GET_SQ_FPS)

    # Stub OS primitives + stepper/model notify/OSD token/widget helpers
    em_log = {
        "notify": [], "step_deltas": [], "seq_calls": [], "key_fn_calls": [],
        "key_post_remap_codes": [], "key_buf": None, "key_out": None,
        "widget_modes": [], "footer_stock_calls": 0,
    }
    valid_list_pairs = []

    def set_cur_shutter(n: int, d: int, min_n: int = 1, min_d: int = 8000, max_n: int = 1, max_d: int = 4):
        mu.mem_write(g_cur_shut, struct.pack("<IIIIIIIII", n, d, 0, 0, min_n, min_d, max_n, max_d, 0))

    def step_cur_shutter(delta: int):
        nonlocal valid_list_pairs
        n, d = struct.unpack("<II", mu.mem_read(g_cur_shut, 8))
        # Find nearest index in cached valid list & step by delta
        if not valid_list_pairs:
            return
        cur_val = n / d
        idx = min(range(len(valid_list_pairs)), key=lambda i: abs((valid_list_pairs[i][0] / valid_list_pairs[i][1]) - cur_val))
        nxt = max(0, min(len(valid_list_pairs) - 1, idx + delta))
        nn, nd = valid_list_pairs[nxt]
        set_cur_shutter(nn, nd, *struct.unpack("<IIII", mu.mem_read(g_cur_shut + 0x10, 16)))

    # Patch stock stubs inside appFw.so for standalone Unicorn execution
    def hook_code(uc, addr, _sz, _ud):
        if addr == ADDR_LOCK_ACQUIRE or addr == ADDR_LOCK_RELEASE or addr == ADDR_CTRL_LOCK or addr == ADDR_CTRL_UNLOCK:
            uc.reg_write(A.UC_ARM64_REG_PC, uc.reg_read(A.UC_ARM64_REG_X30))
        elif addr == ADDR_MODEL_NOTIFY:
            em_log["notify"].append(uc.reg_read(W(0)))
            uc.reg_write(A.UC_ARM64_REG_PC, uc.reg_read(A.UC_ARM64_REG_X30))
        elif addr == ADDR_SET_SHUT_SEQ + 4:
            # Real ADDR_SET_SHUT_SEQ body stubbed at +4 (past our hook at +0!)
            sp = uc.reg_read(A.UC_ARM64_REG_SP)
            uc.reg_write(A.UC_ARM64_REG_SP, sp + 0x70)  # undo tramp's stp_pre
            delta = uc.reg_read(W(1))
            if delta >= 0x80000000:
                delta -= 0x100000000
            ring = uc.reg_read(W(2))
            em_log["step_deltas"].append((delta, ring))
            step_cur_shutter(delta)
            uc.reg_write(W(0), 1)
            uc.reg_write(A.UC_ARM64_REG_PC, uc.reg_read(A.UC_ARM64_REG_X30))
        elif addr == 0x017151A0:
            dst, src, ln = uc.reg_read(X(0)), uc.reg_read(X(1)), uc.reg_read(X(2))
            uc.mem_write(dst, bytes(uc.mem_read(src, ln)))
            uc.reg_write(X(0), dst)
            uc.reg_write(A.UC_ARM64_REG_PC, uc.reg_read(A.UC_ARM64_REG_X30))
        elif addr in (0x02EE71E8, 0x02EE6EC4, 0x01841364, 0x018390E8, 0x01837C8C, 0x01838078):
            uc.reg_write(A.UC_ARM64_REG_PC, uc.reg_read(A.UC_ARM64_REG_X30))
        elif addr in (0x018395C8, 0x01ED6CD8, 0x01ED6E0C, 0x01B68448):
            uc.reg_write(W(0), 0)
            uc.reg_write(A.UC_ARM64_REG_PC, uc.reg_read(A.UC_ARM64_REG_X30))
        elif addr == 0x0183885C:
            # Custom-key lookup inside 0x0183AAA4: simulate C1 mapped to custom function 0x02070001
            out_ptr = uc.reg_read(X(1))
            in_ptr = uc.reg_read(X(2))
            kc = struct.unpack("<I", uc.mem_read(in_ptr + 8, 4))[0]
            em_log["key_fn_calls"].append(kc)
            uc.mem_write(out_ptr, struct.pack("<I", 0x02070001 if kc == TOGGLE_KEY_C1 else KEY_NONE))
            uc.reg_write(A.UC_ARM64_REG_PC, uc.reg_read(A.UC_ARM64_REG_X30))
        elif addr == 0x01F0581C:
            em_log["key_post_remap_codes"].append(struct.unpack("<I", uc.mem_read(uc.reg_read(X(1)) + 8, 4))[0])
            uc.reg_write(W(0), 0)
            uc.reg_write(A.UC_ARM64_REG_PC, uc.reg_read(A.UC_ARM64_REG_X30))
        elif addr == 0x01F067AC:
            x29_p = uc.reg_read(X(29))
            em_log["key_buf"] = struct.unpack("<I", uc.mem_read(x29_p + 0x1F8, 4))[0]
            em_log["key_out"] = struct.unpack("<I", uc.mem_read(x29_p + 0x80, 4))[0]
        elif addr in (RET_BYPASS_MODE_SYNC, RET_BYPASS_ABS_A, RET_BYPASS_ABS_B):
            uc.reg_write(A.UC_ARM64_REG_PC, STOP)
        elif addr in (ADDR_MP_DESC_MODE_BL + 4, ADDR_MP_SYNC_MODE_BL + 4):
            uc.reg_write(A.UC_ARM64_REG_PC, STOP)
        elif addr in (ADDR_MOVIE_FPS_SYNC_A + 4, ADDR_FILE_FORMAT_SYNC + 4, ADDR_SQ_FPS_SYNC + 4):
            # Pop frame pushed by tramp and return cleanly
            sp = uc.reg_read(A.UC_ARM64_REG_SP)
            if addr == ADDR_MOVIE_FPS_SYNC_A + 4:
                uc.reg_write(A.UC_ARM64_REG_SP, sp + 0x1D0)
            else:
                uc.reg_write(A.UC_ARM64_REG_SP, sp + 0x70)
            uc.reg_write(W(0), 1)
            uc.reg_write(A.UC_ARM64_REG_PC, uc.reg_read(A.UC_ARM64_REG_X30))
        elif addr == ADDR_MOVIE_FPS_SYNC_B_TAIL:
            uc.reg_write(A.UC_ARM64_REG_PC, uc.reg_read(A.UC_ARM64_REG_X30))
        elif addr == ADDR_WIDGET_GET_MODE:
            uc.reg_write(W(0), 0)
            uc.reg_write(A.UC_ARM64_REG_PC, uc.reg_read(A.UC_ARM64_REG_X30))
        elif addr == ADDR_WIDGET_SET_MODE:
            em_log["widget_modes"].append((uc.reg_read(X(0)), uc.reg_read(W(1))))
            uc.reg_write(A.UC_ARM64_REG_PC, uc.reg_read(A.UC_ARM64_REG_X30))
        elif addr == ADDR_TOKEN_LIST_CLEAR:
            base = uc.reg_read(X(0))
            uc.mem_write(base, b"\x00" * 0x200)
            uc.reg_write(A.UC_ARM64_REG_PC, uc.reg_read(A.UC_ARM64_REG_X30))
        elif addr == ADDR_OSD_TOKEN_SLOT:
            base = uc.reg_read(X(0))
            slot = uc.reg_read(W(1))
            uc.reg_write(X(0), base + slot * 0x90)
            uc.reg_write(A.UC_ARM64_REG_PC, uc.reg_read(A.UC_ARM64_REG_X30))
        elif addr == ADDR_OSD_TOKEN_SET_STR:
            slot_p = uc.reg_read(X(0))
            s_ptr = uc.reg_read(X(1))
            uc.mem_write(slot_p, struct.pack("<IQ", 1, s_ptr))
            uc.reg_write(A.UC_ARM64_REG_PC, uc.reg_read(A.UC_ARM64_REG_X30))
        elif addr == ADDR_OSD_FORMAT_EPILOGUE:
            uc.reg_write(A.UC_ARM64_REG_PC, STOP)
        elif addr == ADDR_OSD_FORMAT + 4:
            uc.reg_write(W(0), 0x1111)  # marker for stock fallback
            uc.reg_write(A.UC_ARM64_REG_PC, STOP)
        elif addr == ADDR_OSD_VIEW_MP_JOIN:
            uc.reg_write(A.UC_ARM64_REG_PC, STOP)
        elif addr == ADDR_OSD_VIEW_MP + 4:
            uc.reg_write(W(0), 0x2222)
            uc.reg_write(A.UC_ARM64_REG_PC, STOP)
        elif addr in (ADDR_OSD_LV1_JOIN, ADDR_OSD_LV2_JOIN, ADDR_OSD_LV3_JOIN):
            uc.reg_write(A.UC_ARM64_REG_PC, STOP)
        elif addr in (ADDR_OSD_LV1 + 4, ADDR_OSD_LV2 + 4, ADDR_OSD_LV3 + 4):
            uc.reg_write(W(0), 0x3333)
            uc.reg_write(A.UC_ARM64_REG_PC, STOP)
        elif addr == ADDR_VIEW_MP_UPDATE_DRAW:
            uc.reg_write(W(0), 0x4444)
            uc.reg_write(A.UC_ARM64_REG_PC, STOP)
        elif addr == ADDR_VIEW_MP_UPDATE_RET:
            uc.reg_write(W(0), 0x5555)
            uc.reg_write(A.UC_ARM64_REG_PC, STOP)
        elif addr == ADDR_FOOTER_TOUCH_CONT:
            # Balance frame pushed by stock 0x0244480c in footer_touch_stock
            sp = uc.reg_read(A.UC_ARM64_REG_SP)
            uc.reg_write(A.UC_ARM64_REG_SP, sp + 0x20)
            em_log["footer_stock_calls"] += 1
            uc.reg_write(A.UC_ARM64_REG_PC, STOP)

    # Also stub memset called by ADDR_BUILD_VALID_LIST (0x01715020)
    mu.mem_write(0x01715020, b"\x00" * 4)  # handle in hook_code cleanly!
    def hook_memset(uc, addr, _sz, _ud):
        if addr == 0x01715020:
            dst, ch, ln = uc.reg_read(X(0)), uc.reg_read(W(1)), uc.reg_read(X(2))
            uc.mem_write(dst, bytes([ch & 0xFF]) * ln)
            uc.reg_write(X(0), dst)
            uc.reg_write(A.UC_ARM64_REG_PC, uc.reg_read(A.UC_ARM64_REG_X30))

    mu.hook_add(UC_HOOK_CODE, hook_memset, begin=0x01715020, end=0x01715024)
    mu.hook_add(UC_HOOK_CODE, hook_code)

    def populate_valid_list():
        nonlocal valid_list_pairs
        out_buf = 0x10002000
        sh_buf = 0x10002800
        mu.mem_write(sh_buf, bytes(mu.mem_read(g_cur_shut, 0x24)))
        mu.reg_write(A.UC_ARM64_REG_SP, SP_TOP)
        mu.reg_write(A.UC_ARM64_REG_X30, STOP)
        mu.reg_write(X(0), sh_buf)
        mu.reg_write(W(1), struct.unpack("<I", mu.mem_read(g_exp_mode, 4))[0])
        mu.reg_write(W(2), struct.unpack("<I", mu.mem_read(g_limit_mode, 4))[0])
        mu.reg_write(W(3), 0)
        mu.reg_write(W(4), 0)
        mu.reg_write(X(8), out_buf)
        mu.emu_start(ADDR_BUILD_VALID_LIST, STOP)
        cnt = struct.unpack("<Q", mu.mem_read(out_buf + 8, 8))[0]
        pairs = []
        for i in range(cnt):
            q = struct.unpack("<Q", mu.mem_read(out_buf + 0x158 + i * 8, 8))[0]
            n, d = (q >> 32), (q & 0xFFFFFFFF)
            if n and d:
                pairs.append((n, d))
        valid_list_pairs = pairs
        return pairs

    def run_fn(va: int, x0=0, x1=0, x2=0, x3=0) -> int:
        mu.reg_write(A.UC_ARM64_REG_SP, SP_TOP)
        mu.reg_write(A.UC_ARM64_REG_X30, STOP)
        mu.reg_write(X(0), x0)
        mu.reg_write(X(1), x1)
        mu.reg_write(X(2), x2)
        mu.reg_write(X(3), x3)
        mu.emu_start(va, STOP)
        return mu.reg_read(X(0))

    lines = ["=== A7 IV 6.02 appFw.so Real-Binary Unicorn Emulation ==="]

    # 1. Verify real ADDR_BUILD_VALID_LIST gives expected 1/3 EV video speeds without cinema 1/24, 1/48, 1/96
    mu.mem_write(g_exp_mode, struct.pack("<I", 9))  # Movie M
    mu.mem_write(g_limit_mode, struct.pack("<I", 0))
    set_cur_shutter(1, 50, min_n=1, min_d=8000, max_n=1, max_d=4)
    pairs = populate_valid_list()
    assert len(pairs) > 20 and (1, 50) in pairs and (1, 100) in pairs and (1, 48) not in pairs
    lines.append(f"  [PASS] real ADDR_BUILD_VALID_LIST(0x{ADDR_BUILD_VALID_LIST:08x}): {len(pairs)} speeds (excludes 1/48, includes 1/50, 1/100)")

    # 2. Verify exposure mode gating
    mode_expect = [
        (0, 0, 0),   # Still P
        (3, 0, 0),   # Still M
        (6, 0, 0),   # Movie P
        (7, 0, 0),   # Movie A
        (8, 0, 1),   # Movie S
        (9, 0, 1),   # Movie M
        (11, 0, 0),  # S&Q P
        (12, 0, 0),  # S&Q A
        (13, 0, 1),  # S&Q S
        (14, 0, 1),  # S&Q M
        (15, 0, 0),  # Movie Flex (Tv auto)
        (15, 1, 1),  # Movie Flex (Tv manual)
        (16, 0, 0),  # S&Q Flex (Tv auto)
        (16, 1, 1),  # S&Q Flex (Tv manual)
    ]
    for em, fl, exp in mode_expect:
        mu.mem_write(g_exp_mode, struct.pack("<I", em))
        mu.mem_write(g_flex_tv, struct.pack("<I", fl))
        got = run_fn(labels["fn_is_movie_manual_tv_lockfree"]) & 1
        assert got == exp, f"mode={em} flex={fl}: got {got} != {exp}"
    lines.append("  [PASS] lock-free mode gating across 14 Movie/S&Q/Still/Flex states")

    # 3. Verify all Movie FPS formats (ff=5..12) and S&Q speeds
    fps_cases = [
        # (exp_mode, ff, rec_fps_enum, sq_fps_enum, exp_fps_x100)
        (9, 5, 4, 0, 2398),    # XAVC HS 4K 23.98p
        (9, 5, 0, 0, 5994),    # XAVC HS 4K 59.94p
        (9, 6, 1, 0, 5000),    # XAVC S 4K 50p
        (9, 7, 5, 0, 11988),   # XAVC S HD 119.88p
        (9, 8, 6, 0, 10000),   # XAVC S-I 4K 100p
        (9, 9, 2, 0, 2997),    # XAVC S-I HD 29.97p
        (9, 10, 3, 0, 2500),   # XAVC HS/S slot 5 -> 25p
        (9, 11, 0, 0, 2398),   # ff=11 fixed 23.98p
        (9, 12, 8, 0, 2400),   # ff=12 slot 0x11c -> 24.00p
        (14, 6, 4, 2, 12000),  # S&Q M -> 120fps
        (14, 6, 4, 0, 24000),  # S&Q M -> 240fps
        (14, 6, 4, 7, 2500),   # S&Q M -> 25fps
    ]
    for em, ff, rf, sq, exp_fps in fps_cases:
        mu.mem_write(g_exp_mode, struct.pack("<I", em))
        mu.mem_write(g_file_fmt, struct.pack("<I", ff))
        if ff <= 10:
            slot_off = (ff - 5) * 0x28 + 0x2C
            mu.mem_write(g_fps_slots + slot_off, struct.pack("<I", rf))
        elif ff == 12:
            mu.mem_write(g_fps_slots + 0x11C, struct.pack("<I", rf))
        mu.mem_write(g_sq_fps, struct.pack("<I", sq))
        got_fps = run_fn(labels["fn_get_fps_x100"]) & 0xFFFFFFFF
        assert got_fps == exp_fps, f"ff={ff} rf={rf} sq={sq}: got {got_fps} != {exp_fps}"
    lines.append("  [PASS] FPS lookup verified across all File Formats (ff=5..12) and S&Q rates")

    # 4. End-to-end angle application, sync hooks, dial stepping, and bypasses
    mu.mem_write(g_exp_mode, struct.pack("<I", 9))  # Movie M
    mu.mem_write(g_file_fmt, struct.pack("<I", 6))  # XAVC S 4K
    mu.mem_write(g_fps_slots + 0x54, struct.pack("<I", 4))  # 23.98p
    set_cur_shutter(1, 30, min_n=1, min_d=8000, max_n=1, max_d=4)
    populate_valid_list()
    run_fn(ADDR_FILE_FORMAT_SYNC)
    cur_n, cur_d = struct.unpack("<II", mu.mem_read(g_cur_shut, 8))
    assert (cur_n, cur_d) == (1, 50), f"expected 1/50 at 23.98p 180deg, got {cur_n}/{cur_d}"

    # Switch to 59.94p via standalone sync A -> should step to 1/125
    mu.mem_write(g_fps_slots + 0x54, struct.pack("<I", 0))
    run_fn(ADDR_MOVIE_FPS_SYNC_A)
    cur_n, cur_d = struct.unpack("<II", mu.mem_read(g_cur_shut, 8))
    assert (cur_n, cur_d) == (1, 125), f"expected 1/125 at 59.94p 180deg, got {cur_n}/{cur_d}"

    # Switch to 100p via bulk sync B -> should step to 1/200
    mu.mem_write(g_fps_slots + 0x54, struct.pack("<I", 6))
    run_fn(ADDR_MOVIE_FPS_SYNC_B)
    cur_n, cur_d = struct.unpack("<II", mu.mem_read(g_cur_shut, 8))
    assert (cur_n, cur_d) == (1, 200), f"expected 1/200 at 100p 180deg, got {cur_n}/{cur_d}"

    # Switch to S&Q 240fps via SQ sync -> should step to 1/500
    mu.mem_write(g_exp_mode, struct.pack("<I", 14))
    mu.mem_write(g_sq_fps, struct.pack("<I", 0))
    run_fn(ADDR_SQ_FPS_SYNC)
    cur_n, cur_d = struct.unpack("<II", mu.mem_read(g_cur_shut, 8))
    assert (cur_n, cur_d) == (1, 500), f"expected 1/500 at 240fps S&Q 180deg, got {cur_n}/{cur_d}"

    # Dial stepping faster (+1 -> 172.8 deg idx 7, still 1/500 at 240fps? Wait go back to 25p 1/50, step +5 -> idx 11 = 90 deg -> 1/100)
    mu.mem_write(g_exp_mode, struct.pack("<I", 9))
    mu.mem_write(g_fps_slots + 0x54, struct.pack("<I", 3))  # 25p
    run_fn(ADDR_MOVIE_FPS_SYNC_A)
    assert struct.unpack("<II", mu.mem_read(g_cur_shut, 8)) == (1, 50)
    # Dial stepping with BOTH w2=0 and w2=1 wrap flag must step angle
    run_fn(ADDR_SET_SHUT_SEQ, x0=0x10000100, x1=5, x2=0)  # angle idx 6 -> 11 (90 deg)
    assert struct.unpack("<I", mu.mem_read(RW_STATE_BASE + OFF_ANGLE_IDX, 4))[0] == 11
    assert struct.unpack("<II", mu.mem_read(g_cur_shut, 8)) == (1, 100)

    run_fn(ADDR_SET_SHUT_SEQ, x0=0x10000100, x1=0xFFFFFFFF, x2=1)  # w2=1 wrap flag must step idx 11 -> 10 (120 deg)
    assert struct.unpack("<I", mu.mem_read(RW_STATE_BASE + OFF_ANGLE_IDX, 4))[0] == 10
    run_fn(ADDR_SET_SHUT_SEQ, x0=0x10000100, x1=1, x2=1)  # restore idx 10 -> 11 (90 deg)
    assert struct.unpack("<I", mu.mem_read(RW_STATE_BASE + OFF_ANGLE_IDX, 4))[0] == 11
    assert struct.unpack("<II", mu.mem_read(g_cur_shut, 8)) == (1, 100)

    # All 3 internal LR bypasses leave angle idx unchanged and forward to stock stepper
    for bypass_lr in (RET_BYPASS_MODE_SYNC, RET_BYPASS_ABS_A, RET_BYPASS_ABS_B):
        before_deltas = len(em_log["step_deltas"])
        mu.reg_write(A.UC_ARM64_REG_SP, SP_TOP)
        mu.reg_write(A.UC_ARM64_REG_X30, bypass_lr)
        mu.reg_write(X(0), 0x10000100)
        mu.reg_write(W(1), 1)
        mu.reg_write(W(2), 0)
        mu.emu_start(ADDR_SET_SHUT_SEQ, STOP)
        assert struct.unpack("<I", mu.mem_read(RW_STATE_BASE + OFF_ANGLE_IDX, 4))[0] == 11
        assert len(em_log["step_deltas"]) == before_deltas + 1
    lines.append("  [PASS] sync hooks (A/B/FF/SQ) + w2=0/1 dial stepping + 3 LR bypasses verified")

    # 5. Real key dispatch (0x01F06594..0x01F067CC + 0x0183AAA4) C1 toggle + dual-plane OSD + FooterTouch
    key_evt = 0x10004000
    key_mgr = 0x10004200
    key_out_tmp = 0x10004800

    # Regression check: stock 0x0183AAA4 remaps C1 -> 0x02070001 if not intercepted before 0x01F06690
    mu.mem_write(key_evt, struct.pack("<IIIIII", 0, 0, TOGGLE_KEY_C1, TOGGLE_KEY_C1, TOGGLE_KEY_C1, 0))
    mu.mem_write(key_out_tmp, struct.pack("<I", KEY_NONE))
    run_fn(ADDR_KEY_REMAP_FN, x0=key_mgr + 0x58, x1=key_evt + 8, x2=key_out_tmp, x3=key_evt + 8)
    assert struct.unpack("<I", mu.mem_read(key_evt + 8, 4))[0] == 0x02070001

    def run_key_dispatch(kc: int):
        mu.mem_write(key_mgr, b"\x00" * 0x500)
        mu.mem_write(key_mgr + 0x430, struct.pack("<I", 2))
        mu.mem_write(key_evt, b"\x00" * 0x178)
        mu.mem_write(key_evt + 0x00, struct.pack("<I", 0))
        mu.mem_write(key_evt + 0x08, struct.pack("<I", kc))
        em_log["key_fn_calls"].clear()
        em_log["key_post_remap_codes"].clear()
        em_log["key_buf"] = None
        em_log["key_out"] = None
        run_fn(0x01F06594, x0=key_mgr, x1=key_evt, x2=0, x3=0)
        return em_log["key_buf"], em_log["key_out"]

    # Non-C1 key passes straight through to 0x0183AAA4 and downstream 0x01F0581C
    run_key_dispatch(0x01010001)
    assert len(em_log["key_fn_calls"]) == 1 and em_log["key_post_remap_codes"] == [0x01010001]

    # Movie manual Tv: C1 toggles OFF and clears BOTH buf_key ([x29,#0x1f8]) & out_key ([x29,#0x80])
    bk, ok = run_key_dispatch(TOGGLE_KEY_C1)
    assert bk == KEY_NONE and ok == KEY_NONE
    assert em_log["key_fn_calls"] == [] and em_log["key_post_remap_codes"] == []
    assert struct.unpack("<I", mu.mem_read(RW_STATE_BASE + OFF_ENABLED, 4))[0] == 0

    for k_extra in (TOGGLE_KEY_C1_OFF, TOGGLE_KEY_C1_REPEAT):
        bk, ok = run_key_dispatch(k_extra)
        assert bk == KEY_NONE and ok == KEY_NONE
        assert em_log["key_fn_calls"] == [] and em_log["key_post_remap_codes"] == []

    # Toggle back ON
    bk, ok = run_key_dispatch(TOGGLE_KEY_C1)
    assert bk == KEY_NONE and ok == KEY_NONE
    assert em_log["key_fn_calls"] == [] and em_log["key_post_remap_codes"] == []
    assert struct.unpack("<I", mu.mem_read(RW_STATE_BASE + OFF_ENABLED, 4))[0] == 1

    # C1 in Still mode passes straight through to 0x0183AAA4 -> 0x02070001 -> 0x01F0581C
    mu.mem_write(g_exp_mode, struct.pack("<I", 3))
    run_key_dispatch(TOGGLE_KEY_C1)
    assert len(em_log["key_fn_calls"]) == 1 and em_log["key_post_remap_codes"] == [0x02070001]
    mu.mem_write(g_exp_mode, struct.pack("<I", 9))

    # OSD_FORMAT active -> sentinel 0x41 at [x19+0x43], [x19+0x40]=0, token0 = "90°"
    osd_obj = 0x10005000
    mu.mem_write(osd_obj, b"\x00" * 0x200)
    mu.mem_write(osd_obj + 0x40, b"\x01")
    mu.reg_write(A.UC_ARM64_REG_SP, SP_TOP)
    mu.reg_write(A.UC_ARM64_REG_X30, STOP)
    mu.reg_write(X(19), osd_obj)
    mu.emu_start(ADDR_OSD_FORMAT, STOP)
    assert mu.mem_read(osd_obj + 0x43, 1)[0] == OSD_SENTINEL
    assert mu.mem_read(osd_obj + 0x40, 1)[0] == 0
    s_ptr = struct.unpack("<Q", mu.mem_read(osd_obj + 0x50 + 4, 8))[0]
    s_txt = bytes(mu.mem_read(s_ptr, 12)).split(b"\x00", 1)[0].decode("utf-8")
    assert s_txt == "90\u00b0", f"expected '90°', got {s_txt!r}"

    # View MP / MP desc / MP sync suppression + LV1-3 join + View MP update
    mp_obj = 0x10006000
    mu.mem_write(mp_obj, b"\x00" * 0x900)
    mu.mem_write(mp_obj + 0x208, struct.pack("<I", 5))
    mu.mem_write(mp_obj + 0x2BB, bytes([OSD_SENTINEL]))
    assert (run_fn(ADDR_MP_DESC_MODE_BL, x0=mp_obj) & 0xFFFFFFFF) == 3
    assert (run_fn(ADDR_MP_SYNC_MODE_BL, x0=mp_obj) & 0xFFFFFFFF) == 3
    mu.reg_write(A.UC_ARM64_REG_SP, SP_TOP)
    mu.reg_write(A.UC_ARM64_REG_X30, STOP)
    mu.reg_write(X(19), mp_obj + 0x798)
    mu.reg_write(X(20), mp_obj)
    mu.emu_start(ADDR_OSD_VIEW_MP, STOP)
    assert (mu.reg_read(W(0)) & 0xFFFFFFFF) == OSD_RAW_STR_PAT
    assert struct.unpack("<I", mu.mem_read(mp_obj + 0x798 + 0x4C, 4))[0] == OSD_HALIGN_CENTER

    for idx, lv_va in enumerate((ADDR_OSD_LV1, ADDR_OSD_LV2, ADDR_OSD_LV3), 1):
        mu.reg_write(A.UC_ARM64_REG_SP, SP_TOP)
        mu.reg_write(A.UC_ARM64_REG_X30, STOP)
        mu.reg_write(X(29), SP_TOP - 0x200)
        mu.mem_write(SP_TOP - 0x200 + 0x7B, bytes([OSD_SENTINEL]))
        mu.emu_start(lv_va, STOP)
        assert (mu.reg_read(W(0)) & 0xFFFFFFFF) == OSD_RAW_STR_PAT, f"LV{idx} failed"

    # FooterTouch active vs inactive (Still mode)
    ft_item, ft_data = 0x10007000, 0x10007400
    mu.mem_write(ft_item, b"\x00" * 0x200)
    mu.mem_write(ft_data, struct.pack("<I", 1) + b"\x00" * 0x3C + struct.pack("<I", 100))
    run_fn(ADDR_FOOTER_TOUCH_SHUTTER, x1=ft_item, x3=ft_data)
    assert struct.unpack("<I", mu.mem_read(ft_item + 0x30, 4))[0] == OSD_FOOTER_PAT
    ft_ptr = struct.unpack("<Q", mu.mem_read(ft_item + 0x58 + 4, 8))[0]
    assert bytes(mu.mem_read(ft_ptr, 12)).split(b"\x00", 1)[0].decode("utf-8") == "90\u00b0"

    mu.mem_write(g_exp_mode, struct.pack("<I", 3))
    mu.reg_write(A.UC_ARM64_REG_SP, SP_TOP)
    mu.reg_write(A.UC_ARM64_REG_X30, STOP)
    mu.reg_write(X(1), ft_item)
    mu.reg_write(X(3), ft_data)
    mu.reg_write(X(4), 100)
    mu.emu_start(ADDR_FOOTER_TOUCH_SHUTTER, STOP)
    assert em_log["footer_stock_calls"] == 1
    assert OSD_RAW_STR_PAT == 0x0200A0C2 and OSD_FOOTER_PAT == 0x0200A0B3
    lines.append("  [PASS] real-dispatch C1 key toggle (buf/out cleared), dual-plane OSD (MP + LV1-3 + descriptor suppress), FooterTouch")
    return lines


def main() -> int:
    ap = argparse.ArgumentParser(description="Build & emulate shutterangle3_a7iv_v1 for A7 IV 6.02.")
    ap.add_argument("--appfw", type=Path, default=None, help="Path to A7 IV 6.02 appFw.so")
    ap.add_argument("--compile", action="store_true", help="Compile libJit_level{36,37,38}_shutterangle3_a7iv_v1.so")
    ap.add_argument("--verify-only", action="store_true", help="Run emulation verification without overwriting artifacts")
    args = ap.parse_args()

    appfw = args.appfw or (Path(os.environ["A7IV_APPFW"]) if os.environ.get("A7IV_APPFW") else None)
    if not appfw or not appfw.is_file():
        raise SystemExit("Pass --appfw /path/to/appFw.so (or set A7IV_APPFW)")

    z = appfw.read_bytes()
    sha = hashlib.sha256(z).hexdigest()
    if sha != APPFW_SHA256:
        raise SystemExit(f"appFw.so SHA-256 mismatch: {sha} != {APPFW_SHA256}")

    cave_bytes, labels, sites, h_text, design_obj = build_artifacts(z)

    if not args.verify_only:
        PB_H.write_text(h_text, encoding="ascii")
        txt = json.dumps(design_obj, indent=1) + "\n"
        (HERE / f"{NAME}.json").write_text(txt, encoding="utf8")
        (DESIGNS / f"{NAME}.json").write_text(txt, encoding="utf8")
        print(f"Wrote {PB_H.relative_to(REPO)}, {NAME}.json ({len(cave_bytes)} B RX cave, {len(sites)} PB_S0 entries)")

    if args.compile:
        helpers = compile_helpers()
        for lvl, p in sorted(helpers.items()):
            print(f"  level {lvl}: {hashlib.sha256(p.read_bytes()).hexdigest()}  {p.stat().st_size} B  {p.name}")
    else:
        helpers = {lvl: HELPER / f"libJit_level{lvl}_{NAME}.so" for lvl in (36, 37, 38)}

    emu_lines = []
    if all(p.is_file() for p in helpers.values()):
        emu_lines += emulate_elf_lifecycle(z, helpers, sites)
    emu_lines += emulate_shutter3(z, cave_bytes, labels, sites)
    summary = "\n".join(emu_lines) + "\n"
    print(summary)
    if not args.verify_only:
        (HERE / "emulation_result_shutterangle3_a7iv.txt").write_text(
            "OFFLINE-EMULATED ONLY — not yet tested on physical hardware.\n\n" + summary,
            encoding="utf8",
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
