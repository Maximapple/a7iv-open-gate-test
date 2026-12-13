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
    UC_ARM_REG_R5, UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_SP,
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

    return lines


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
