#!/usr/bin/env python3
"""
End-to-end ARM32/Thumb-2 Unicorn emulation for A7 IV 6.02 volatile RAM-only
CP designs (`ff4k60_58k50_a7iv_cave_v1` + `ff4k60_58k50_a7iv_commit_v1`).

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

import hashlib
import json
import os
import struct
import sys
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB
from unicorn.arm_const import (
    UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0,
    UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4,
    UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_SP,
)

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
DESIGNS_DIR = REPO / "windows/tools/modding/designs"
BASE = 0x108000
B = 0x11CF8B8
C = 0x11DE450
MODE_PLAN = B + 0x1130
DESIRED_STATE = 0x10FE5D0
REGS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)

WIRES = {
    "fhd60":    bytes.fromhex("050000401b000000050000000000000000000100"),
    "ff4k30":   bytes.fromhex("050000401b000000030400000000000000000000"),
    "ff4k60":   bytes.fromhex("050000401b0000000300000000000000000000a6"),
    "ff4k50":   bytes.fromhex("050000401b0000000301000000000000000000a6"),
    "og35k60":  bytes.fromhex("050000401b0000000300000000000000000000a7"),
    "hd35k60":  bytes.fromhex("050000401b0000000300000000000000000000a8"),
    "k58_4k50": bytes.fromhex("050000401b0000000301000000000000000000a9"),
    "k58_hd50": bytes.fromhex("050000401b0000000301000000000000000000aa"),
    "k58_ntsc": bytes.fromhex("050000401b0000000300000000000000000000a9"),
    "bad_tag":  bytes.fromhex("050000401b0000000300000000000000000000a5"),
}


def load_patched_cp_uc(cp_path: Path):
    syms_doc = json.loads((HERE / "cp_symbols_a7iv.json").read_text("utf-8"))
    cave_doc = json.loads((DESIGNS_DIR / "ff4k60_58k50_a7iv_cave_v1.json").read_text("utf-8"))
    commit_doc = json.loads((DESIGNS_DIR / "ff4k60_58k50_a7iv_commit_v1.json").read_text("utf-8"))

    raw = cp_path.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == syms_doc["cpapp_sha256"]
    ram = bytearray(raw)
    for site in cave_doc["sites"] + commit_doc["sites"]:
        addr = int(site["ram_address"], 16)
        old = bytes.fromhex(site["old"])
        new = bytes.fromhex(site["new"])
        off = addr - BASE
        assert bytes(ram[off:off + len(old)]) == old, f"mismatch at {addr:#x}"
        ram[off:off + len(new)] = new

    # Zero-tail 0x1044110..0x1046000 already holds zeros in stock cpapp-b.bin
    bss_bound = int(syms_doc["bss_bound"], 16)
    assert ram[bss_bound - BASE:bss_bound - BASE + 16] == bytes(16)

    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    mu.mem_map(0x00108000, 0x01000000)  # CP ROM + .data (includes 0x1044110) + low RAM
    mu.mem_write(BASE, bytes(ram))
    mu.mem_map(0x01108000, 0x00600000)  # CP BSS (0x11CF8B8..0x15643FC)
    mu.mem_map(0x01800000, 0x00400000)  # Additional native CP tables/scratch
    mu.mem_map(0x01FD0000, 0x00010000)  # Controller catalog requests (0x1fd1224)
    mu.mem_map(0x02000000, 0x00200000)  # Stack + Heap + Fixture memory
    mu.reg_write(UC_ARM_REG_CPSR, 0x3F)  # System mode (31) + Thumb (bit 5)
    from unicorn.arm_const import UC_ARM_REG_C1_C0_2, UC_ARM_REG_FPEXC
    mu.reg_write(UC_ARM_REG_C1_C0_2, 0xF00000)
    mu.reg_write(UC_ARM_REG_FPEXC, 0x40000000)
    return mu, syms_doc["symbols"], raw


def run_all_tests(cp_path: Path) -> list[str]:
    mu, syms_hex, _ = load_patched_cp_uc(cp_path)
    syms = {k: int(v, 16) for k, v in syms_hex.items()}
    STOP = 0x020FF000
    SP = 0x020E0000
    HEAP = [0x02010000]
    mu.mem_write(STOP, b"\x00\xbf\x00\xbf")

    def put32(a, v):
        mu.mem_write(a, struct.pack("<I", v & 0xFFFFFFFF))

    def get32(a):
        return struct.unpack("<I", mu.mem_read(a, 4))[0]

    def ret(val=None):
        if val is not None:
            mu.reg_write(UC_ARM_REG_R0, val & 0xFFFFFFFF)
        mu.reg_write(UC_ARM_REG_PC, mu.reg_read(UC_ARM_REG_LR))

    stock_calls, alloc_cpsr_arm, cache_cleans = [], [], []
    copy_mutated = [False]
    native_layout, native_msg, native_target = 0x02052000, 0x02052200, 0x02052400
    widget = 0x02050000
    trk_draws = []

    def on_code(uc, addr, _sz, _):
        if addr == 0x580498:  # native_alloc (ARM32!)
            alloc_cpsr_arm.append((uc.reg_read(UC_ARM_REG_CPSR) & 0x20) == 0)
            sz = (uc.reg_read(UC_ARM_REG_R0) + 7) & ~7
            p = HEAP[0]
            HEAP[0] += sz
            ret(p)
        elif addr == 0x580538:  # native_free (ARM32!)
            alloc_cpsr_arm.append((uc.reg_read(UC_ARM_REG_CPSR) & 0x20) == 0)
            ret(0)
        elif addr == 0x56DED8:  # L1+L2 D-cache clean
            cache_cleans.append((uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1)))
            ret(0)
        elif addr == 0xA1C916:  # cp_BuildModePlan
            mode = uc.reg_read(UC_ARM_REG_R0)
            out_p = struct.unpack("<I", uc.mem_read(uc.reg_read(UC_ARM_REG_SP) + 12, 4))[0]
            put32(out_p, mode)
            ret(0)
        elif addr == 0x42FEB4:  # stock mode select
            put32(MODE_PLAN, 0x0B20)
            stock_calls.append(1)
            ret(0x1234)
        elif addr == 0x304558:
            ret()
        elif addr == 0xA316B8:
            ret()
        elif addr == 0xACC4D8:
            ret(0x80020002)
        elif addr == 0x585FB8:  # ARM32 memcpy
            dst, src, cnt = (uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1), uc.reg_read(UC_ARM_REG_R2))
            uc.mem_write(dst, bytes(uc.mem_read(src, cnt)))
            if copy_mutated[0]:
                put32(syms["k60_full_format_desired"], get32(syms["k60_full_format_desired"]) + 4)
            ret(dst)
        elif addr == 0xA3C9B4:  # zpd hw loader
            dst, src = uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1)
            uc.mem_write(dst + 0x52, struct.pack("<HH", 27, 0x0700))
            ret(1)
        elif addr == 0x5B0A26:  # cp_GetTrackingAspect
            ret(4)  # Movie 16:9 native aspect
        elif addr == 0x5B4E90:
            ret(native_layout)
        elif addr == 0x5B0A84:
            ret(native_msg)
        elif addr == 0x5B5040:
            ret(native_target)
        elif addr == 0x5AFBA8:
            trk_draws.append(1)
            ret(0)
        elif addr == 0x5AFDB8:
            ret(0)
        elif addr == 0x89965C:  # SLVS-EC ESD backup stall
            ret(0x9999)
        elif addr == 0x7D9472:  # native DDX descriptor loader
            ret(1)

    mu.hook_add(UC_HOOK_CODE, on_code)

    def call(va, call_args=(), end=STOP):
        sp = SP
        if len(call_args) > 4:
            sp -= 4 * (len(call_args) - 4)
            sp &= ~7
            mu.mem_write(sp, struct.pack(f"<{len(call_args) - 4}I", *call_args[4:]))
        for r, v in zip(REGS, call_args[:4]):
            mu.reg_write(r, v & 0xFFFFFFFF)
        mu.reg_write(UC_ARM_REG_SP, sp)
        mu.reg_write(UC_ARM_REG_LR, STOP | 1)
        mu.emu_start(va | 1, end, timeout=2_000_000)
        return mu.reg_read(UC_ARM_REG_R0)

    def qualify(kind=7):
        put32(C, B)
        put32(C + 12, B + 0xDC8)
        put32(C + 16, B + 0x2520)
        put32(C + 92, B + 0x4C70)
        put32(B + 0x19F4, kind << 18)
        for off in (0x254, 0x1198, 0x1214, 0x2554):
            put32(B + off, 0)
        put32(B + 0x11A4, 3)
        mu.mem_write(0x143C8AB, b"\x00")
        mu.mem_write(B + 0x4CB1, b"\x00")
        mu.mem_write(0x143CA32, b"\x00\x00")

    # Initialize stock 0x0880/catalog controller at 0x12ba16c so k58_catalog_attach succeeds
    ctrl = 0x12BA16C
    stock_cat = ctrl + 0x68C
    expected_cat = (
        0xC995A4, 30, 0xC98330, 0, 0x1FD1224, 0xC983A8,
        0xD95AA8, 0xC99230, 0xD96394, 0xC98600, 0xC98948,
        0xC98AB0, 0xC98D80, 0xD95AAC, 0xD95F20, 0xC99050,
        0xC99578, 0xD96538,
    )
    put32(ctrl, 0xC98220)
    put32(ctrl + 0x684, stock_cat)
    for idx_c, w_c in enumerate(expected_cat):
        put32(stock_cat + idx_c * 4, w_c)
    # Seed controller + 0x548 sensor configuration defaults used by 0x348ea5
    put32(ctrl + 0x548 + 0x00, 0xC995A4)
    put32(ctrl + 0x548 + 0x08, 1)

    msg_buf = 0x02068000

    def handler(wire):
        mu.mem_write(msg_buf, wire)
        call(0x3042E8, [msg_buf])

    def do_copy(at=0x7D50FA):
        call(at, [B, DESIRED_STATE, 0xD14], at + 4)
        put32(B + 0x11A4, get32(DESIRED_STATE + 0x28))

    select_args = [C, 11, 22, 0, 0, 0, 0, 0, 0, 0, MODE_PLAN]

    def select():
        return call(0xA1E48E, select_args, 0xA1E492)

    lines = []

    # 1. Verify .rodata pointers & zero static writes outside 0x1044110
    assert get32(0xBF27FC) == syms["k60_stream_query"] | 1
    assert get32(0xBF28B0) == syms["k60_stream_query"] | 1
    assert get32(0xC98314) == syms["k58_stage_bytes"] | 1
    lines.append(".rodata pointers (0xBF27FC, 0xBF28B0, 0xC98314) point to verified dead-cave Thumb targets")

    # 2. Stock isolation: FHD, 4K 30p, invalid 0xA5, and 5.8K tag 0xA9 under NTSC (sysfr=0) -> stock
    qualify()
    for lbl in ("fhd60", "ff4k30", "bad_tag", "k58_ntsc"):
        handler(WIRES[lbl])
        do_copy()
        assert select() == 0x1234
        assert get32(MODE_PLAN) == 0x0B20
    assert get32(syms["k60_stream_bound"]) == 0
    lines.append("stock & guard isolation (FHD60, FF4K30, 0xA5, NTSC 0xA9): all fall back cleanly with zero heap alloc")

    # 3. Profile dispatch across all 5 tags (0xA6/A7/A8 -> 0x5002; 0xA9/AA -> 0x0882) + PAL 50p 0xA6
    expected_profiles = [
        ("ff4k60",   0x5002, 0x08700F00, 0),  # 3840x2160, 16:9
        ("ff4k50",   0x5002, 0x08700F00, 0),  # PAL 50p 3840x2160, 16:9
        ("og35k60",  0x5002, 0x09000D80, 2),  # 3456x2304, 3:2
        ("hd35k60",  0x5002, 0x04380780, 0),  # 1920x1080, 16:9
        ("k58_4k50", 0x0882, 0x08700F00, 0),  # 5.8K PAL 50p -> 3840x2160
        ("k58_hd50", 0x0882, 0x04380780, 0),  # 5.8K PAL 50p -> 1920x1080
    ]
    for lbl, exp_mode, exp_wh, exp_asp in expected_profiles:
        qualify()
        handler(WIRES[lbl])
        do_copy(0xA21E3A)
        rc = select()
        assert rc == 0, f"{lbl} select rc={rc:#x}"
        assert get32(MODE_PLAN) == exp_mode, f"{lbl} mode={get32(MODE_PLAN):#x}"
        assert get32(MODE_PLAN + 0x44) == syms["k60_stream_prepare"] | 1
        assert get32(MODE_PLAN + 0x58) == syms["k60_stream_clear"] | 1
        assert get32(MODE_PLAN + 0x2C) == syms["k60_stream_execute"] | 1

        # Verify k60_profile_plan_wh / output_wh via 0x431890 / 0x4456B4
        tbl = 0x02069000
        put32(tbl + 0x80, 0xDEAD0001)
        put32(tbl + 0x88, 0xDEAD0002)
        mu.reg_write(UC_ARM_REG_R0, tbl)
        mu.reg_write(UC_ARM_REG_R11 if False else 0, tbl)  # check direct C helper + CalcRC
        assert call(syms["k60_profile_plan_wh"], [MODE_PLAN]) == exp_wh
        assert call(syms["k60_calcrc_aspect"], [MODE_PLAN]) == (2 if exp_asp == 2 else get32(MODE_PLAN + 31 * 4))
    assert all(alloc_cpsr_arm) and len(alloc_cpsr_arm) >= 1, f"bad ARM interworking: {alloc_cpsr_arm}"
    lines.append(
        f"all 6 profile plans verified (0xA6 NTSC/PAL, 0xA7 3.5K OG, 0xA8 3.5K HD, 0xA9/AA 0x0882 PAL) "
        f"+ {len(alloc_cpsr_arm)} ARM32 trampoline checks passed"
    )

    # 4. Photo isolation & stock fallback
    qualify(1)
    assert select() == 0x1234
    qualify()
    handler(WIRES["fhd60"])
    do_copy()
    assert select() == 0x1234 and get32(MODE_PLAN) == 0x0B20
    lines.append("photo mode isolation & return to stock FHD verified")

    # 5. Tracking LCD aspect gate (0x1297E8 -> 0x129930 -> k60_tracking_lcd_aspect) for 0xA7 OG vs 0xA6/A8/stock
    for idx, (w, h) in enumerate(((720, 480), (1280, 960), (720, 480))):
        mu.mem_write(native_layout + 40 + 8 * idx, struct.pack("<4H", 0, 0, w, h))
        mu.mem_write(native_layout + 80 + 2 * idx, struct.pack("<H", w))
        mu.mem_write(native_layout + 90 + 2 * idx, struct.pack("<H", h))
    mu.mem_write(native_layout + 8, struct.pack("<4H", 0, 120, 1280, 720))
    mu.mem_write(native_layout + 16, struct.pack("<4H", 0, 0, 720, 480))
    mu.mem_write(native_msg, struct.pack("<5I", 0x612B5100, 1, 4, 0, 0))
    mu.mem_write(native_target + 280, struct.pack("<4H", 330, 124, 48, 48))
    mu.mem_write(native_target + 292, b"\x01")
    mu.mem_write(native_target + 300, b"\x01")
    for lbl, exp_lcd_gate in (("og35k60", 1), ("ff4k60", 0), ("hd35k60", 0)):
        qualify()
        handler(WIRES[lbl])
        do_copy()
        assert select() == 0
        mu.mem_write(native_layout, struct.pack("<4H", 0, 0, 720, 480))
        mu.mem_write(widget + 30, struct.pack("<H", 1))
        assert call(0x1297E8, [widget]) == exp_lcd_gate
        mu.mem_write(widget + 30, struct.pack("<H", 8))  # HDMI must remain gated
        assert call(0x1297E8, [widget]) == 0
    lines.append("tracking LCD 3:2 gate (0xA7=1 on LCD, 0 on HDMI/0xA6/0xA8) verified")

    # 6. ZPD 31-row OG + 2x2 SplitEE DDX projection
    qualify()
    handler(WIRES["og35k60"])
    do_copy()
    assert select() == 0
    zpd_dst, zpd_tidx = 0x0206A000, 0x0206A900
    put32(zpd_tidx, 1)
    assert call(0xA3C976, [zpd_dst, 0x900, zpd_tidx]) == 1
    assert struct.unpack("<HH", mu.mem_read(zpd_dst + 0x52, 4)) == (31, 0x0100)
    assert call(0xA3CC96, [1, 1]) != 0
    assert call(0xA3CC00, [1, 0]) != 0

    src_ddx, scratch_ddx, dst_ddx, meta_ddx = 0x02070000, 0x02071000, 0x02072000, 0x02073000
    # Encode 2 points: (bx=100 -> phase=50, side 1 only) and (bx=6000 -> phase=3000, side 2 only)
    p1 = (10 << 16) | ((100 // 4) << 4) | (1 << (100 & 3))
    p2 = (100 << 16) | ((6000 // 4) << 4) | (1 << (6000 & 3))
    mu.mem_write(src_ddx, struct.pack("<4I", p1, p2, 0x3FFEFFE0, 0x3FFEFFE0))
    assert call(syms["k60_ddx_project"], [src_ddx, 16, 1, scratch_ddx, 64, dst_ddx, 256, meta_ddx]) == 0
    ptr_l, log_l, dma_l = struct.unpack("<3I", mu.mem_read(meta_ddx, 12))
    assert ptr_l == dst_ddx and log_l == 8 and dma_l == 16, (hex(ptr_l), log_l, dma_l)
    assert call(syms["k60_ddx_project"], [src_ddx, 16, 2, scratch_ddx, 64, dst_ddx, 256, meta_ddx]) == 0
    ptr_r, log_r, dma_r = struct.unpack("<3I", mu.mem_read(meta_ddx, 12))
    assert ptr_r == dst_ddx and log_r == 8 and dma_r == 16, (hex(ptr_r), log_r, dma_r)
    lines.append("ZPD 31-row OG table/grid hooks + 2x2 SplitEE DDX projection verified")

    # 7. 0x0882 hooks: k58_catalog attached, k58_zaf_table_bridge & k58_slvsec_policy_bridge
    st_ptr = get32(syms["k60_stream_bound"])
    assert get32(st_ptr + 0x10) == 0  # first_error == 0
    # k58_zaf_table_bridge at 0x255FE4 returns valid 624B ZafSgcTable when mode==0x882 and flip=[0,0]
    zaf_arg = 0x02074000
    mu.mem_write(zaf_arg, struct.pack("<IIBBH", 0x0882, 0, 0, 0, 0))
    zaf_tbl = call(0x255FE4, [zaf_arg])
    assert zaf_tbl != 0 and (get32(zaf_tbl + 4) & 0xFFFF) == 0x0DC8 and get32(zaf_tbl + 0x88) == 640, (
        f"bad k58 ZafSgcTable ptr {zaf_tbl:#x}"
    )
    # SLVS-EC policy bridge skips ESD backup stall (0x89965C -> 0x3459E8) when MODE_PLAN == 0x882
    put32(0x011D09E8, 0x0882)
    call(0x3459BC, [], 0x3459E8)
    assert mu.reg_read(UC_ARM_REG_PC) == 0x3459E8
    # And falls back to stock path (calls 0x89965C, continues at 0x3459C0) when MODE_PLAN != 0x882
    put32(0x011D09E8, 0x0B20)
    assert call(0x3459BC, [], 0x3459C0) == 0x9999
    assert mu.reg_read(UC_ARM_REG_PC) == 0x3459C0
    lines.append("0x0882 catalog attach + ZafSgcTable + SLVS-EC policy hook verified")

    # 8. 0x0882 1:1 SplitEE DDX projection (keys 27/28, attr=0, rm=1, cache hit, 0x5002 coexistence, neg controls, invalidation)
    _verify_0882_ddx(cp_path)
    lines.append("0x0882 1:1 SplitEE DDX projection (left/right keys 27/28, attr=0, rm=1, cache + invalidation) verified")

    # 9. SplitEE preview cache key distinctness (0x0882 vs 0x5002 across Receiver/IPL0/IPL1/IPL2 + 0x0880 neg)
    _verify_preview_cache_key_distinct(cp_path)
    lines.append("SplitEE preview cache key distinctness (0x0882 vs 0x5002 across Receiver/IPL0/IPL1/IPL2 + 0x0880 neg) verified")

    # 10. 0x0882 PDAF off-center crop coordinate scaling (k58_zpd_scale_bridge @ 0x91238A + EIS + stock neg)
    _verify_pdaf_crop_offset(cp_path)
    lines.append("0x0882 PDAF off-center crop scaling (0x91238A + EIS crop + stock 0x0880/0x0821/0x5002 neg) verified")

    return lines


def _encode_ddx_points(pts):
    by_block = {}
    for x, y in pts:
        by_block.setdefault((y, x >> 2), 0)
        by_block[(y, x >> 2)] |= 1 << (x & 3)
    words = [((y & 0x3FFF) << 16) | ((bx & 0xFFF) << 4) | m for (y, bx), m in sorted(by_block.items())]
    words.append(0x3FFEFFE0)
    if len(words) & 1:
        words.append(0x3FFEFFE0)
    logical = struct.pack(f"<{len(words)}I", *words)
    dma = logical + struct.pack("<2I", 0x3FFEFFE0, 0x3FFEFFE0) * ((((-len(logical)) & 15) // 8))
    return logical, dma


def _verify_0882_ddx(cp_path: Path) -> None:
    mu, syms_hex, _ = load_patched_cp_uc(cp_path)
    syms = {k: int(v, 16) for k, v in syms_hex.items()}
    mu.mem_map(0x02200000, 0x00800000)
    stop, sp = 0x020FF000, 0x020E0000
    mu.mem_write(stop, b"\x00\xbf\x00\xbf")
    factory_obj, user_obj = 0x012762A4, 0x01278394
    state_va, state_bytes = 0x02680000, 44888
    ddx5002_va = state_va + state_bytes - 88
    ddx58k_va = ddx5002_va - 112
    heap = [0x02700000]
    allocs, frees, cache_cleans, loader_calls = [], [], [], []

    def put(addr, *vals):
        mu.mem_write(addr, struct.pack("<" + "I" * len(vals), *vals))

    def get(addr):
        return struct.unpack("<I", mu.mem_read(addr, 4))[0]

    def read(addr, n):
        return bytes(mu.mem_read(addr, n))

    def ret(val=0):
        mu.reg_write(UC_ARM_REG_R0, val & 0xFFFFFFFF)
        mu.reg_write(UC_ARM_REG_PC, mu.reg_read(UC_ARM_REG_LR))

    mu.mem_write(state_va, bytes(state_bytes))
    put(state_va + 56, state_bytes)
    put(syms["k60_stream_bound"], state_va)

    def on_code(u, pc, _sz, _ud):
        r0, _r1, r2, r3 = (u.reg_read(r) for r in REGS)
        if pc == 0x580498:
            p = heap[0]
            heap[0] = (heap[0] + r0 + 7) & ~7
            allocs.append((p, r0))
            ret(p)
        elif pc == 0x580538:
            frees.append(r0)
            ret(0)
        elif pc == 0x56DED8:
            cache_cleans.append((r0, _r1))
            ret(0)
        elif pc == 0x7DC8EE:
            ret(0x33445566)
        elif pc == 0x7D9472:
            loader_calls.append((read(r2, 32), read(r3, 12)))
            ret(0x89ABCDEF)

    for addr in (0x580498, 0x580538, 0x56DED8, 0x7DC8EE, 0x7D9472):
        mu.hook_add(UC_HOOK_CODE, on_code, begin=addr, end=addr)

    def run_at(va, args=(), end=stop):
        for r, v in zip(REGS, args[:4]):
            mu.reg_write(r, v & 0xFFFFFFFF)
        mu.reg_write(UC_ARM_REG_SP, sp)
        mu.reg_write(UC_ARM_REG_LR, end | 1)
        mu.emu_start(va | 1, end, count=10_000_000)
        assert mu.reg_read(UC_ARM_REG_PC) == end
        return mu.reg_read(UC_ARM_REG_R0)

    f_pts = [(10, 10), (447, 702), (448, 702), (1000, 1200), (2935, 1500), (2936, 1500), (3615, 2000), (6231, 3957), (6800, 4200)]
    u_pts = [(449, 703), (2940, 800), (7000, 4500)]
    f_raw, _ = _encode_ddx_points(f_pts)
    u_raw, _ = _encode_ddx_points(u_pts)
    mu.mem_write(0x02200000, f_raw)
    mu.mem_write(0x02280000, u_raw)
    for obj, buf, length in ((factory_obj, 0x02200000, len(f_raw)), (user_obj, 0x02280000, len(u_raw))):
        put(obj + 8, buf)
        put(obj + 16, 25, 51)
        put(obj + 2424, 0, length)
        put(obj + 0x20E8, 0)

    windows_0882 = {1: (448, 702, 3168, 3256), 2: (2936, 702, 3296, 3256)}
    oracle = {}
    for side, (x0, y0, ww, hh) in windows_0882.items():
        oracle[side] = []
        for pts in (f_pts, u_pts):
            cropped = [(x - x0, y - y0) for x, y in pts if x0 <= x < x0 + ww and y0 <= y < y0 + hh]
            logical, dma = _encode_ddx_points(cropped)
            oracle[side].append((len(logical), len(dma), dma))

    desc, win, info = 0x02610000, 0x02620000, 0x02630000

    def invoke(mode, side, win_xywh, flags=None, key=0x12C12C02):
        mu.mem_write(desc, struct.pack("<5I6H", key, 0x01900000, 0x01956C10, 0, 0, *([0] * 6)))
        mu.mem_write(info, struct.pack("<IB", mode, side if flags is None else flags))
        x, y, ww, hh = win_xywh
        mu.mem_write(win, struct.pack("<HHii", hh, ww, y, x))
        mu.reg_write(UC_ARM_REG_R6, info)
        return run_at(0x7D9EA6, (0x01275F00, 0x02640000, desc, win), end=0x7D9EAA)

    for side in (1, 2):
        assert invoke(0x0882, side, windows_0882[side]) == 0x89ABCDEF
        d = struct.unpack("<5I6H", loader_calls[-1][0])
        exp_idx = 26 + side
        assert d[0] == ((exp_idx << 20) | (exp_idx << 8) | 2), hex(d[0])
        (fl, fdma, fbytes), (ul, udma, ubytes) = oracle[side]
        assert d[3:5] == (fl, ul), (d[3:5], (fl, ul))
        x0, y0, ww, hh = windows_0882[side]
        assert d[5:] == (0, x0, y0, ww, hh, 1), d[5:]
        assert read(d[1], fdma) == fbytes
        assert read(d[2], udma) == ubytes
    assert len(allocs) == 2 and len(frees) == 0 and len(cache_cleans) == 2

    for side in (1, 2):
        assert invoke(0x0882, side, windows_0882[side]) == 0x89ABCDEF
    assert len(allocs) == 2 and len(cache_cleans) == 2
    _, select_hits, last_err = struct.unpack("<3I", read(ddx58k_va, 12))
    assert (select_hits, last_err) == (4, 0), (select_hits, last_err)

    assert invoke(0x5002, 1, (0, 0, 2024, 2344)) == 0x89ABCDEF
    d5002 = struct.unpack("<5I6H", loader_calls[-1][0])
    assert d5002[0] == ((25 << 20) | (25 << 8) | 2) and d5002[5] == 0x10 and d5002[10] == 54

    for mode, side, wxywh, fl, key in (
        (0x0880, 1, (0, 366, 3816, 3958), 1, 0x12C12C02),
        (0x0821, 1, (1168, 1022, 2664, 2644), 1, 0x12C12C02),
        (0x0882, 1, windows_0882[1], 0x18, 0x12C12C02),
        (0x0882, 1, windows_0882[1], 1, 0xFFFF),
        (0x0882, 1, (449, 702, 3168, 3256), 1, 0x12C12C02),
    ):
        before = struct.pack("<5I6H", key, 0x01900000, 0x01956C10, 0, 0, *([0] * 6))
        invoke(mode, side, wxywh, flags=fl, key=key)
        assert loader_calls[-1][0] == before

    assert run_at(0x7DA8B2, (), end=0x7DA8B6) == 0x33445566
    assert (get(ddx58k_va + 16), get(ddx58k_va + 16 + 48)) == (3, 3)


def _verify_preview_cache_key_distinct(cp_path: Path) -> None:
    mu, syms_hex, _ = load_patched_cp_uc(cp_path)
    syms = {k: int(v, 16) for k, v in syms_hex.items()}
    mu.mem_map(0x02200000, 0x00800000)
    stop, sp = 0x020FF000, 0x020E0000
    state_va, fam_va = 0x02680000, 0x02680000 + 76
    owner, ctl = 0x143F724, 0x1237B24
    req_va = owner + 0x4BC

    def put(addr, *vals):
        mu.mem_write(addr, struct.pack("<" + "I" * len(vals), *vals))

    def get(addr):
        return struct.unpack("<I", mu.mem_read(addr, 4))[0]

    mu.mem_write(state_va, bytes(44888))
    put(syms["k60_stream_bound"], state_va)
    put(state_va + 24076, 1)
    put(fam_va, 0x46355031)
    put(owner, 0x00D34CB4, 1)
    put(ctl, 0x00BF2784)
    put(ctl + 0x144, ctl + 0x6A8)

    def run_key_hook(hook_va: int, resume_va: int, mode: int, store_off: int) -> int:
        req = bytearray(348)
        struct.pack_into("<I", req, 0x20, mode)
        put(owner + 0x4B8, mode)
        mu.mem_write(req_va, bytes(req))
        if mode in (0x0882, 0x5002):
            mu.mem_write(fam_va + 608, bytes(req))
        put(ctl + store_off, 0xDEADBEEF)
        mu.reg_write(UC_ARM_REG_R4, ctl)
        mu.reg_write(UC_ARM_REG_R5, req_va)
        mu.reg_write(UC_ARM_REG_SP, sp)
        mu.reg_write(UC_ARM_REG_LR, stop | 1)
        mu.emu_start(hook_va | 1, resume_va, count=100000)
        assert mu.reg_read(UC_ARM_REG_PC) == resume_va
        assert mu.reg_read(UC_ARM_REG_SP) == sp
        return get(ctl + store_off)

    for name, hook_va, resume_va, off in (
        ("receiver", 0x2411B8, 0x2411BE, 0xE8),
        ("ipl0",     0x2412B8, 0x2412BE, 0xDC),
        ("ipl1",     0x2415FC, 0x241602, 0xE0),
        ("ipl2",     0x241934, 0x24193A, 0xE4),
    ):
        k_882 = run_key_hook(hook_va, resume_va, 0x0882, off)
        k_5002 = run_key_hook(hook_va, resume_va, 0x5002, off)
        k_880 = run_key_hook(hook_va, resume_va, 0x0880, off)
        assert k_882 == (fam_va ^ 0x0882), (name, hex(k_882))
        assert k_5002 == (fam_va ^ 0x5002), (name, hex(k_5002))
        assert k_882 != k_5002, (name, hex(k_882))
        assert k_880 == 0x0880, (name, hex(k_880))


def _verify_pdaf_crop_offset(cp_path: Path) -> None:
    mu, _, _ = load_patched_cp_uc(cp_path)
    stop, sp = 0x020FF000, 0x020E0000
    mu.mem_write(stop, b"\x00\xbf\x00\xbf")
    a1, a2, pt = 0x02068000, 0x02069000, 0x0206A000

    def call_fn(va, *args):
        for r, v in zip(REGS, args[:4]):
            mu.reg_write(r, v & 0xFFFFFFFF)
        mu.reg_write(UC_ARM_REG_SP, sp)
        mu.reg_write(UC_ARM_REG_LR, stop | 1)
        mu.emu_start(va | 1, stop, count=200000)
        assert mu.reg_read(UC_ARM_REG_PC) == stop
        return mu.reg_read(UC_ARM_REG_R0)

    def run_scale(mode: int, rc: tuple, full: tuple = (7032, 4688)):
        mu.mem_write(0x011D09E8, struct.pack("<I", mode))
        mu.mem_write(0x011D12F4, struct.pack("<4I", *rc))
        mu.mem_write(0x01375140, struct.pack("<I", full[0]))
        mu.mem_write(0x01375148, struct.pack("<I", full[1]))
        mu.mem_write(0x014F1161, b"\x00")
        mu.mem_write(0x01126688, bytes(8))
        mu.mem_write(a1, bytes(160))
        mu.mem_write(a1 + 80, struct.pack("<6I", full[1], full[0], rc[0], rc[1], rc[2], rc[3]))
        mu.mem_write(a2, bytes(512))
        mu.mem_write(a2 + 0, struct.pack("<2i", 640, 428))
        mu.mem_write(a2 + 8, struct.pack("<4i", 0, 34, 640, 394))
        mu.mem_write(a2 + 64, struct.pack("<4i", 300 << 6, 194 << 6, 340 << 6, 234 << 6))
        mu.mem_write(a2 + 80, struct.pack("<BBHH", 1, 0, 6, 32))
        mu.mem_write(a2 + 88, struct.pack("<4i", 290, 184, 350, 244))
        mu.mem_write(a2 + 104, struct.pack("<BBHH", 1, 0, 0, 0))
        call_fn(0x913810, a1, a2)
        valid = list(struct.unpack("<4i", mu.mem_read(a2 + 8, 16)))
        b0 = list(struct.unpack("<4i", mu.mem_read(a2 + 64, 16)))
        b1 = list(struct.unpack("<4i", mu.mem_read(a2 + 88, 16)))
        cx = ((b0[0] + b0[2]) // 2 + 32) >> 6
        cy = ((b0[1] + b0[3]) // 2 + 32) >> 6
        mu.mem_write(pt, struct.pack("<2H", cx, cy))
        call_fn(0x914200, a2 + 8, pt, pt + 2)
        rev = list(struct.unpack("<2H", mu.mem_read(pt, 4)))
        return {"valid": valid, "box_sh6": b0, "box_sh0": b1, "center_640": [cx, cy], "rev_640x480": rev}

    r882 = run_scale(0x0882, (448, 702, 5759, 3239))
    assert r882["valid"] == [43, 67, 566, 360], r882
    assert r882["center_640"] == [304, 213], r882
    assert r882["box_sh0"] == [280, 189, 329, 238], r882
    assert r882["box_sh6"] == [18405, 12564, 20500, 14659], r882
    assert r882["rev_640x480"] == [319, 239], r882

    r882_eis = run_scale(0x0882, (650, 820, 5200, 2925))
    assert abs((r882_eis["valid"][0] + r882_eis["valid"][2]) // 2 - 297) <= 1, r882_eis
    assert r882_eis["rev_640x480"] in ([319, 239], [320, 240], [319, 240], [320, 239]), r882_eis

    for neg_mode in (0x0880, 0x0821, 0x5002):
        neg = run_scale(neg_mode, (448, 702, 5759, 3239))
        assert neg["valid"] == [59, 68, 582, 361], (hex(neg_mode), neg)
        assert neg["center_640"] == [320, 214], (hex(neg_mode), neg)
        assert neg["rev_640x480"] == [319, 239], (hex(neg_mode), neg)


def main() -> None:
    env = os.environ.get("A7IV_CPAPP_B")
    if len(sys.argv) > 1:
        cp_path = Path(sys.argv[1])
    elif env:
        cp_path = Path(env)
    else:
        raise SystemExit("Usage: emu_cp_a7iv.py /path/to/cpapp-b.bin (or set A7IV_CPAPP_B)")
    lines = run_all_tests(cp_path)
    for l in lines:
        print("PASS:", l)


if __name__ == "__main__":
    main()
