#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Maximapple (contributor; see NOTICE)
"""
Dual-architecture Unicorn verification for A7 IV (ILCE-7M4 6.02) 3.2K 100p PAL
RAM-only CMOS timing calculator, 129-row IMX710 register matrix builder, and
encoder stride/alignment guard.

Runs BOTH:
  1. ARM32/Thumb-2 Unicorn (mapping real cpapp-b.bin at 0x108000 if provided)
  2. AArch64 Unicorn (strict zero-SVC trap on libJit_a7iv_3k2_100p_dryrun_v1.so)

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

import hashlib
import json
import os
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_ARCH_ARM64, UC_HOOK_INTR, UC_MODE_ARM, UC_MODE_THUMB
from unicorn.arm_const import (
    UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1,
    UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP,
)
from unicorn.arm64_const import (
    UC_ARM64_REG_LR, UC_ARM64_REG_PC, UC_ARM64_REG_SP,
    UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2,
    UC_ARM64_REG_X3, UC_ARM64_REG_X4,
)

HERE = Path(__file__).resolve().parent
BUILT = HERE / "built"
SPEC = json.loads((HERE / "spec_3k2_100p_a7iv.json").read_text("utf-8"))
MANIFEST = json.loads((BUILT / "manifest_3k2_100p_a7iv.json").read_text("utf-8"))

CP_BASE = 0x108000
BODY_ID = 2
REG_TABLE_VA = 0xfb33ec
REPORT_FMT = "<12I"  # header status words
# Exact C struct k32_runner_report layout (little-endian, natural 4-byte alignment):
TIMING_OUT_FMT = "<4Ii8I"          # 13 * 4 = 52 B
WINDOW_OUT_FMT = "<3I2i6I"         # 11 * 4 = 44 B
GUARD_OUT_FMT = "<2Ii9I"           # 12 * 4 = 48 B
REPORT_SIZE = 12 * 4 + 3 * 52 + 3 * 44 + 3 * 48 + 11 * 4  # 524 B


def parse_report(buf: bytes) -> dict:
    assert len(buf) == REPORT_SIZE, f"bad report size {len(buf)} != {REPORT_SIZE}"
    off = 0
    hdr = struct.unpack_from("<12I", buf, off); off += 48
    def rd_t():
        nonlocal off
        v = struct.unpack_from(TIMING_OUT_FMT, buf, off); off += 52
        return {
            "h_bar": f"{v[0]}/{v[1]}", "t_line_ns": v[2], "t_frame_us": v[3],
            "fps_x1000": v[4], "fps_ppm_err": v[5], "period_word": f"{v[6]:08X}",
            "frac_step_ctrl": f"{v[7]:08X}", "count_den": f"{v[8]:08X}",
            "shr_total_counts": v[9], "readout_units": v[10],
            "cycle_aligned": v[11], "exact_fraction_fits": v[12],
        }
    def rd_w():
        nonlocal off
        v = struct.unpack_from(WINDOW_OUT_FMT, buf, off); off += 44
        return {
            "primary_v_sum": v[0], "aux_v_sum": v[1], "rx_v_count": v[2],
            "remaining_lines": v[3], "remaining_us": v[4], "win_start": v[5],
            "half_span": v[6], "iif_rx_word": f"{v[7]:08X}",
            "pre_overflow_risk": v[8], "hw_verified_height": v[9], "readout_active_us": v[10],
        }
    def rd_g():
        nonlocal off
        v = struct.unpack_from(GUARD_OUT_FMT, buf, off); off += 48
        return {
            "writer_row_bytes": v[0], "encoder_row_bytes": v[1],
            "row_stride_drift_bytes": v[2], "drift_at_row_101_bytes": v[3],
            "h_mod_16": v[4], "aligned_16": v[5], "nearest_h_16_up": v[6],
            "pixel_rate_hz": v[7], "coded_frame_bytes": v[8],
            "fits_stock_02d9_unit": v[9], "under_fx2_ceiling": v[10], "stride_ok": v[11],
        }
    pal = rd_t(); ntsc_bad = rd_t(); k58 = rd_t()
    w1890 = rd_w(); w1782 = rd_w(); w1792 = rd_w()
    g_bad = rd_g(); g1782 = rd_g(); g1792 = rd_g()
    tail = struct.unpack_from("<11I", buf, off); off += 44
    assert off == REPORT_SIZE
    return {
        "magic": f"{hdr[0]:08X}", "body_id": hdr[1],
        "statuses": {
            "pal_100p": hdr[2], "ntsc_mismatch": hdr[3], "k58_ref": hdr[4],
            "win_1890": hdr[5], "win_1782": hdr[6], "win_1792": hdr[7],
            "guard_c0144": hdr[8], "guard_1782": hdr[9], "guard_1792": hdr[10],
            "reg_matrix": hdr[11],
        },
        "pal_100p": pal, "ntsc_mismatch": ntsc_bad, "k58_ref": k58,
        "win_1890": w1890, "win_1782": w1782, "win_1792": w1792,
        "guard_c0144": g_bad, "guard_1782": g1782, "guard_1792": g1792,
        "regs": {
            "patched_count": tail[0], "R0001": f"{tail[1]:02X}",
            "R0004": f"{tail[2]:02X}", "R0005": f"{tail[3]:02X}",
            "R0006_07": f"{tail[4]:04X}", "R0008_09": f"{tail[5]:04X}",
            "R000E": f"{tail[6]:02X}", "R0010": f"{tail[7]:02X}",
            "R0019": f"{tail[8]:02X}", "R0581": f"{tail[9]:02X}",
            "ram_only_dryrun": tail[10],
        },
    }


def run_thumb2(cpapp_bytes: bytes | None) -> tuple[int, dict, bytes]:
    tb = MANIFEST["thumb_bin"]
    blob = (BUILT / tb["file"]).read_bytes()
    assert hashlib.sha256(blob).hexdigest() == tb["sha256"]
    base = int(tb["base_va"], 16)
    entry = int(tb["symbols"]["k32_runner_entry"], 16)

    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    mu.mem_map(base, 0x10000)
    mu.mem_write(base, blob)

    stack_base = 0x02400000
    data_base = 0x02500000
    stop_addr = 0x02600000
    mu.mem_map(stack_base, 0x10000)
    mu.mem_map(data_base, 0x10000)
    mu.mem_map(stop_addr, 0x1000)
    mu.mem_write(stop_addr, b"\x00\xbf\x00\xbf")

    rom_ptr = 0
    if cpapp_bytes is not None:
        assert hashlib.sha256(cpapp_bytes).hexdigest() == SPEC["cpapp_sha256"]
        rom_sz = (len(cpapp_bytes) + 0xFFF) & ~0xFFF
        mu.mem_map(CP_BASE, rom_sz)
        mu.mem_write(CP_BASE, cpapp_bytes)
        rom_ptr = CP_BASE

    sp = stack_base + 0xF000
    mu.mem_write(sp, struct.pack("<I", data_base))  # 5th arg on stack
    mu.reg_write(UC_ARM_REG_SP, sp)
    mu.reg_write(UC_ARM_REG_LR, stop_addr | 1)
    mu.reg_write(UC_ARM_REG_R0, BODY_ID)
    mu.reg_write(UC_ARM_REG_R1, rom_ptr)
    mu.reg_write(UC_ARM_REG_R2, CP_BASE if rom_ptr else 0)
    mu.reg_write(UC_ARM_REG_R3, REG_TABLE_VA if rom_ptr else 0)

    def no_intr(_uc, intno, _):
        raise RuntimeError(f"unexpected Thumb-2 interrupt {intno}")
    mu.hook_add(UC_HOOK_INTR, no_intr)

    mu.emu_start(entry | 1, stop_addr, timeout=5_000_000)
    rc = mu.reg_read(UC_ARM_REG_R0)
    raw = bytes(mu.mem_read(data_base, REPORT_SIZE))
    return rc, parse_report(raw), raw


def run_aarch64(cpapp_bytes: bytes | None) -> tuple[int, dict, bytes]:
    sb = MANIFEST["aarch64_so"]
    so_path = BUILT / sb["file"]
    so_bytes = so_path.read_bytes()
    assert hashlib.sha256(so_bytes).hexdigest() == sb["sha256"]

    base = 0x40000000
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(base, 0x100000)
    with so_path.open("rb") as f:
        ef = ELFFile(f)
        for seg in ef.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                mu.mem_write(base + seg["p_vaddr"], seg.data())

    stack_base = 0x50000000
    data_base = 0x51000000
    stop_addr = 0x52000000
    mu.mem_map(stack_base, 0x10000)
    mu.mem_map(data_base, 0x10000)
    mu.mem_map(stop_addr, 0x1000)

    rom_ptr = 0
    if cpapp_bytes is not None:
        assert hashlib.sha256(cpapp_bytes).hexdigest() == SPEC["cpapp_sha256"]
        rom_sz = (len(cpapp_bytes) + 0xFFF) & ~0xFFF
        mu.mem_map(CP_BASE, rom_sz)
        mu.mem_write(CP_BASE, cpapp_bytes)
        rom_ptr = CP_BASE

    entry = base + int(sb["symbols"]["k32_runner_entry"], 16)
    mu.reg_write(UC_ARM64_REG_SP, stack_base + 0xF000)
    mu.reg_write(UC_ARM64_REG_LR, stop_addr)
    mu.reg_write(UC_ARM64_REG_X0, BODY_ID)
    mu.reg_write(UC_ARM64_REG_X1, rom_ptr)
    mu.reg_write(UC_ARM64_REG_X2, CP_BASE if rom_ptr else 0)
    mu.reg_write(UC_ARM64_REG_X3, REG_TABLE_VA if rom_ptr else 0)
    mu.reg_write(UC_ARM64_REG_X4, data_base)

    def trap_svc(_uc, intno, _):
        raise RuntimeError(f"forbidden AArch64 SVC/interrupt {intno} — must be pure RAM-only")
    mu.hook_add(UC_HOOK_INTR, trap_svc)

    mu.emu_start(entry, stop_addr, timeout=5_000_000)
    rc = mu.reg_read(UC_ARM64_REG_X0)
    raw = bytes(mu.mem_read(data_base, REPORT_SIZE))
    return rc, parse_report(raw), raw


def verify_all(cpapp_path: Path | None = None) -> list[str]:
    cp_bytes = cpapp_path.read_bytes() if (cpapp_path and cpapp_path.is_file()) else None
    t_rc, t_rep, t_raw = run_thumb2(cp_bytes)
    a_rc, a_rep, a_raw = run_aarch64(cp_bytes)
    assert t_rc == a_rc, f"rc mismatch thumb={t_rc} aarch64={a_rc}"
    assert t_raw == a_raw, "Thumb-2 and AArch64 report bytes differ!"

    checks = []
    # 1. Exact PAL 5002 -> 100p
    assert t_rep["magic"] == "334B3231"
    assert t_rep["body_id"] == BODY_ID
    assert t_rep["regs"]["ram_only_dryrun"] == 1
    p = t_rep["pal_100p"]
    assert t_rep["statuses"]["pal_100p"] == 0
    assert p["h_bar"] == "36000/101"
    assert p["period_word"] == "016307E3"
    assert p["frac_step_ctrl"] == "01640001"
    assert p["count_den"] == "002C0065"
    assert p["t_line_ns"] == 4950
    assert p["t_frame_us"] == 10000
    assert p["fps_x1000"] == 100000
    assert p["fps_ppm_err"] == 0
    assert p["shr_total_counts"] == 1010
    assert p["readout_units"] == 2
    assert p["cycle_aligned"] == 1
    checks.append("pal_5002_100p_sgc_exact")

    # 2. NTSC H mismatch rejected (~100.1177 fps)
    assert t_rep["statuses"]["ntsc_mismatch"] == 4
    assert 1150 <= t_rep["ntsc_mismatch"]["fps_ppm_err"] <= 1200
    checks.append("ntsc_h_mismatch_rejected")

    # 3. 5.8K 50p cross-check
    k58 = t_rep["k58_ref"]
    assert t_rep["statuses"]["k58_ref"] == 0
    assert k58["period_word"] == "01A90D2F"
    assert k58["frac_step_ctrl"] == "01AA0001"
    assert k58["count_den"] == "007200D3"
    checks.append("k58_50p_sgc_cross_check")

    # 4. 1890 PRE overflow regression
    w1890 = t_rep["win_1890"]
    assert t_rep["statuses"]["win_1890"] == 3
    assert w1890["rx_v_count"] == 2088
    assert w1890["iif_rx_word"] == "01C10828"
    assert w1890["win_start"] == 497  # centered 2427 - 2*(4+16+1890/2) = 497
    assert w1890["remaining_lines"] == -68
    assert w1890["pre_overflow_risk"] == 1
    checks.append("win_1890_pre_overflow_caught")

    # 5. 1782 SpectraForge HW-verified geometry
    # Note: centered start is 2427 - 2*(4+16+1782/2) = 605; SpectraForge kept
    # fixed top edge 499 (phase-adjusted from 497) without re-centering!
    w1782 = t_rep["win_1782"]
    assert t_rep["statuses"]["win_1782"] == 0
    assert w1782["rx_v_count"] == 1980
    assert w1782["iif_rx_word"] == "01C107BC"
    assert w1782["win_start"] == 605
    assert w1782["half_span"] == 910
    assert w1782["remaining_lines"] == 40
    assert w1782["pre_overflow_risk"] == 0
    assert w1782["hw_verified_height"] == 1
    checks.append("win_1782_geometry_exact")

    # 6. 1792 16-aligned candidate (explicitly NOT hw-verified)
    w1792 = t_rep["win_1792"]
    assert t_rep["statuses"]["win_1792"] == 0
    assert w1792["rx_v_count"] == 1990
    assert w1792["iif_rx_word"] == "01C107C6"
    assert w1792["half_span"] == 915
    assert w1792["remaining_lines"] == 30
    assert w1792["hw_verified_height"] == 0
    checks.append("win_1792_16align_candidate_honest")

    # 7. Encoder guards (C0144 stride drift + 1782/1792 alignment/buffer/throughput)
    assert t_rep["statuses"]["guard_c0144"] == 5
    assert t_rep["guard_c0144"]["row_stride_drift_bytes"] == 40
    assert t_rep["guard_c0144"]["drift_at_row_101_bytes"] == 4000
    assert t_rep["statuses"]["guard_1782"] == 0
    assert t_rep["guard_1782"]["h_mod_16"] == 6
    assert t_rep["guard_1782"]["aligned_16"] == 0
    assert t_rep["guard_1782"]["fits_stock_02d9_unit"] == 1
    assert t_rep["statuses"]["guard_1792"] == 0
    assert t_rep["guard_1792"]["h_mod_16"] == 0
    assert t_rep["guard_1792"]["aligned_16"] == 1
    assert t_rep["guard_1792"]["pixel_rate_hz"] == 567705600
    checks.append("encoder_stride_and_align_guards")

    # 8. Real ROM 129-row register matrix (when cpapp-b.bin provided)
    if cp_bytes is not None:
        assert t_rc == 0
        r = t_rep["regs"]
        assert t_rep["statuses"]["reg_matrix"] == 0
        assert r["patched_count"] == 8  # R0005..R0009, R000E, R0010, R0019
        assert r["R0001"] == "08"
        assert r["R0004"] == "01"
        assert r["R0005"] == "05"
        assert r["R0006_07"] == "01F3"  # 499
        assert r["R0008_09"] == "038E"  # 910
        assert r["R000E"] == "10"
        assert r["R0010"] == "21"
        assert r["R0019"] == "2B"
        assert r["R0581"] == "05"
        checks.append("real_rom_129_row_reg_matrix")

        # Real ROM f7+10 readout_units and f17 stride invariants
        keys = struct.unpack_from("<30I", cp_bytes, 0xc98330 - CP_BASE)
        i5000, i5200 = keys.index(0x5000), keys.index(0x5200)
        i5001, i5201 = keys.index(0x5001), keys.index(0x5201)
        f7_ru = lambda i: struct.unpack_from("<H", cp_bytes, 0xc99230 - CP_BASE + i * 28 + 10)[0]
        assert f7_ru(i5000) == 1 and f7_ru(i5200) == 2
        assert f7_ru(i5001) == 1 and f7_ru(i5201) == 2
        assert SPEC["f17_stride_bytes"] == 18
        checks.append("real_rom_readout_units_and_f17_stride")
    else:
        assert t_rep["statuses"]["reg_matrix"] == 1

    # 9. Cross-ISA bit-exact parity
    checks.append("thumb2_aarch64_bit_exact_parity")
    return checks


def main() -> None:
    cp_env = os.environ.get("CPAPP_A7IV_BIN") or os.environ.get("CPAPP_BIN")
    cp_path = Path(cp_env) if cp_env else None
    checks = verify_all(cp_path)
    print(f"PASS ({len(checks)} checks, cpapp={'YES' if (cp_path and cp_path.is_file()) else 'NO'}):")
    for c in checks:
        print(f"  [OK] {c}")


if __name__ == "__main__":
    main()
