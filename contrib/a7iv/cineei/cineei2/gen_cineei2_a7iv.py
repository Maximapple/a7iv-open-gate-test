# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
"""Design cineei2_a7iv_v1 (A7 IV 6.02, OFFLINE-EMULATED ONLY — NOT YET TESTED ON PHYSICAL HARDWARE):
Cine EI / Cine EI Quick / Base ISO (800/2500) / Exposure Index in appFw.so RAM.

  APPFW=<appFw.so> python gen_cineei2_a7iv.py APPFW OUT_DIR ->
      OUT_DIR/expected_ci_cineei2_a7iv_v1.h and OUT_DIR/cineei2_a7iv_v1.json

Verified directly against A7 IV 6.02 appFw.so (SHA-256 1e1b9202...):
  * 192-byte RX cave (4 active clamp/force islands + 16B NOP tail) in the dead
    .rela.dyn R_AARCH64_ABS64 tail at 0x016EB3C0..0x016EB480 (8 * 24B = 12 * 16B).
  * 4 hook instruction words in .text:
      - bk4_clamp_1 (0x0270ACA8): clamps Backup stack slot > 1 -> 1 when pid == 0x59e (w20 intact)
      - bk4_clamp_2 (0x0270B944): clamps Backup stack slot != 0 -> 0 when pid == 0x664 (w20 intact)
      - step8_seq_1 (0x03222804): forces ISO enum 0x0e (800) / 0x13 (2500) when RAM Log Shooting in {2,3}
      - step8_seq_2 (0x0322305C): forces ISO enum 0x0e (800) / 0x13 (2500) when RAM Log Shooting in {2,3}
  * 6 Support predicate pointers in PT_GNU_RELRO (0x0560C110 + 24*pid) for
    {0x59e, 0x664..0x668} -> ALWAYS_YES (0x0294FF04).
  * 62 menu column-19 (SL) visibility bytes copied from column 18 (DOC = 800/2500):
    6 header bytes in PT_GNU_RELRO (+0x2c+2*col) + 56 row bytes in .rodata (+0x44+2*col).
  * 76 HAITA inhibit counter entries (0x07F90128 + 4*id) matching NAME_OK (< 28751).
  * 7 cell inhibit spans (113 bytes) from CELL_TABLE (0x055676C0 + 8*pid) for {0x59e, 0x664..0x668}.
  * 16-byte code guards around every hook and critical engine/support function.
"""
from __future__ import annotations

import collections
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

A7IV_SHA = "1e1b9202eaa69198f20df03dbfdab2f103b206cc4ebcd2e7bd817e6a710018a2"
NAME = "cineei2_a7iv_v1"

RX_END = 0x050BBA57
RELRO_LO = 0x050CC648
RELRO_HI = 0x05A57000
DATA_LO = 0x050CC648
BSS_END = 0x08F5FFD0
FOFF = 0x10000

TAKEN = {
    "pr-xml3x2": (0x0006E1C0, 0x0006E220),
    "camid_cave": (0x016D2820, 0x016D2940),
    "shutterangle3_cave": (0x016D3000, 0x016D3C00),
    "bkclamp3_cave": (0x016EC020, 0x016EC140),
}
CAVE_START = 0x016EB3C0
CAVE_SIZE = 192  # 8 * 24 = 12 * 16 bytes

UNDO_VA = 0x08F55000
UNDO_SIZE = 256

RAM_LOG_VA = 0x07FEC770
PU_PTR_VA = 0x07FEC780
RAM_BASE_ISO_VA = 0x07FEE3C0

SUPPORT = 0x0560C110
ALWAYS_YES = 0x0294FF04
NOT_SUPPORTED = 0x0294FF0C
IS_PARAM_SUPPORTED = 0x029500FC

CELL_TABLE = 0x055676C0
SPAN_PIDS = (0x59E, 0x664, 0x665, 0x666, 0x667, 0x668)
PRED_PIDS = (0x59E, 0x664, 0x665, 0x666, 0x667, 0x668)

UI_COL_SL = 19
UI_COL_DOC = 18
UI_ITEMS = (
    (0x590AAD8, "Log Shooting (0x59e)", 5, 5),
    (0x5902A00, "Base ISO (0x664)", 5, 4),
    (0x591FC28, "Switch EI (0x665)", 7, 6),
    (0x5947F78, "EI Auto (0x666)", 26, 19),
    (0x5943318, "EI Low (0x667)", 14, 14),
    (0x5948038, "EI High (0x668)", 20, 14),
)

COUNTERS = 0x07F90128
COUNTER_LIMIT = 28751
COUNTER_NAMES = 0x0575DE40
N_COUNTERS = 29729
CTR_MAX_OLD = 3

NAME_OK = re.compile(
    r"^(PRM_setting_base_iso$|PRM_setting_base_iso_switch_ei$|"
    r"PRM_setting_exposure_index_base_iso_(auto|low|high)$|"
    r"VAL_setting_log_shooting_LOG_SHOOTING_CINE_EI(_QUICK)?$|"
    r"VAL_setting_base_iso_BASE_ISO_(LOW|HIGH)$|"
    r"VAL_setting_base_iso_switch_ei_EXPOSURE_INDEX_BASE_ISO_\d+_EI$|"
    r"VAL_setting_exposure_index_base_iso_(auto|low|high)_EXPOSURE_INDEX_BASE_ISO_\d+_EI$)"
)

ISLAND_OK = {"cmp", "cbnz", "cbz", "b.ls", "b.ne", "b.eq", "mov", "str", "ldr", "adrp", "csel", "b", "nop"}

CC_EQ, CC_NE, CC_LS = 0, 1, 9
NOP = 0xD503201F


def fo(va: int) -> int:
    return va - FOFF if va >= RELRO_LO else va


def b_insn(pc: int, to: int) -> int:
    d = (to - pc) // 4
    assert (to - pc) % 4 == 0 and -(1 << 25) <= d < (1 << 25)
    return 0x14000000 | (d & 0x3FFFFFF)


def bcond_insn(pc: int, to: int, cond: int) -> int:
    d = (to - pc) // 4
    assert (to - pc) % 4 == 0 and -(1 << 18) <= d < (1 << 18)
    return 0x54000000 | ((d & 0x7FFFF) << 5) | cond


def adrp_insn(rd: int, pc: int, page: int) -> int:
    assert page % 0x1000 == 0
    imm = (page >> 12) - (pc >> 12)
    assert -(1 << 20) <= imm < (1 << 20)
    return 0x90000000 | ((imm & 3) << 29) | (((imm >> 2) & 0x7FFFF) << 5) | rd


def ldr_w_imm(rt: int, rn: int, off: int) -> int:
    assert off % 4 == 0 and 0 <= off < 0x4000
    return 0xB9400000 | ((off // 4) << 10) | (rn << 5) | rt


def str_w_imm(rt: int, rn: int, off: int) -> int:
    assert off % 4 == 0 and 0 <= off < 0x4000
    return 0xB9000000 | ((off // 4) << 10) | (rn << 5) | rt


def cmp_w_imm(rn: int, imm12: int) -> int:
    assert 0 <= imm12 < 0x1000
    return 0x7100001F | (imm12 << 10) | (rn << 5)


def mov_w_w(rd: int, rm: int) -> int:
    return 0x2A0003E0 | (rm << 16) | rd


def movz_w(rd: int, imm16: int) -> int:
    return 0x52800000 | (imm16 << 5) | rd


def csel_w(rd: int, rn: int, rm: int, cond: int) -> int:
    return 0x1A800000 | (rm << 16) | (cond << 12) | (rn << 5) | rd


def build_islands(cave_va: int):
    """Assemble all 4 hook islands sequentially starting at cave_va, padded to CAVE_SIZE."""
    words: list[int] = []
    hooks = []

    def cur_va() -> int:
        return cave_va + 4 * len(words)

    # Island 1: bk4_clamp_1 at 0x0270ACA8 (stock: str w20, [x29, #0x2c] = 0xb9002fb4)
    # Keep w20 intact for caller's live-mirror store! Clamps pid 0x59e (Log Shooting) > 1 -> 1.
    va1 = 0x0270ACA8
    t1 = cur_va()
    words.append(mov_w_w(9, 20))                               # mov w9, w20
    words.append(cmp_w_imm(1, 0x59E))                          # cmp w1, #0x59e
    words.append(bcond_insn(cur_va(), cur_va() + 16, CC_NE))   # b.ne +16 (to str)
    words.append(cmp_w_imm(9, 1))                              # cmp w9, #1
    words.append(bcond_insn(cur_va(), cur_va() + 8, CC_LS))    # b.ls +8 (to str)
    words.append(movz_w(9, 1))                                 # mov w9, #1
    words.append(str_w_imm(9, 29, 0x2C))                       # str w9, [x29, #0x2c]
    words.append(b_insn(cur_va(), va1 + 4))                    # b 0x0270acac
    hooks.append((va1, 0xB9002FB4, b_insn(va1, t1), "bk4_clamp_1", t1))

    # Island 2: bk4_clamp_2 at 0x0270B944 (stock: str w20, [x29, #0x2c] = 0xb9002fb4)
    # Keep w20 intact for caller's live-mirror store! Clamps pid 0x664 (Base ISO) != 0 -> 0.
    va2 = 0x0270B944
    t2 = cur_va()
    words.append(mov_w_w(9, 20))                               # mov w9, w20
    words.append(cmp_w_imm(1, 0x664))                          # cmp w1, #0x664
    words.append(bcond_insn(cur_va(), cur_va() + 16, CC_NE))   # b.ne +16 (to str)
    words.append(cmp_w_imm(9, 0))                              # cmp w9, #0
    words.append(bcond_insn(cur_va(), cur_va() + 8, CC_EQ))    # b.eq +8 (to str)
    words.append(movz_w(9, 0))                                 # mov w9, #0
    words.append(str_w_imm(9, 29, 0x2C))                       # str w9, [x29, #0x2c]
    words.append(b_insn(cur_va(), va2 + 4))                    # b 0x0270b948
    hooks.append((va2, 0xB9002FB4, b_insn(va2, t2), "bk4_clamp_2", t2))

    # Island 3 & 4: step8_seq_1 (0x03222804) & step8_seq_2 (0x0322305C)
    # Checks RAM_LOG_VA in {2, 3} -> forces ISO enum 0x0e (800) or 0x13 (2500) per RAM_BASE_ISO_VA.
    for va, store_off, stock_w, hname in (
        (0x03222804, 0x24, 0xB9002660, "step8_seq_1"),
        (0x0322305C, 0x28, 0xB9002A60, "step8_seq_2"),
    ):
        t = cur_va()
        words.append(adrp_insn(9, cur_va(), RAM_LOG_VA & ~0xFFF))
        words.append(ldr_w_imm(9, 9, RAM_LOG_VA & 0xFFF))
        words.append(cmp_w_imm(9, 2))
        words.append(bcond_insn(cur_va(), cur_va() + 12, CC_EQ))   # b.eq L_force
        words.append(cmp_w_imm(9, 3))
        words.append(bcond_insn(cur_va(), cur_va() + 28, CC_NE))   # b.ne L_store
        # L_force:
        words.append(adrp_insn(10, cur_va(), RAM_BASE_ISO_VA & ~0xFFF))
        words.append(ldr_w_imm(10, 10, RAM_BASE_ISO_VA & 0xFFF))
        words.append(movz_w(0, 0x0E))                              # ISO 800
        words.append(movz_w(11, 0x13))                             # ISO 2500
        words.append(cmp_w_imm(10, 1))
        words.append(csel_w(0, 11, 0, CC_EQ))                      # w0 = (base_iso==1) ? 0x13 : 0x0e
        # L_store:
        words.append(str_w_imm(0, 19, store_off))
        words.append(b_insn(cur_va(), va + 4))
        hooks.append((va, stock_w, b_insn(va, t), hname, t))

    assert len(words) * 4 <= CAVE_SIZE, f"{len(words) * 4} > {CAVE_SIZE}"
    while len(words) * 4 < CAVE_SIZE:
        words.append(NOP)
    patch = b"".join(struct.pack("<I", w) for w in words)
    return patch, hooks


def rela_section(z: bytes):
    shoff = struct.unpack_from("<Q", z, 0x28)[0]
    es, n, si = struct.unpack_from("<HHH", z, 0x3A)
    secs = [struct.unpack_from("<IIQQQQIIQQ", z, shoff + i * es) for i in range(n)]
    shstr = secs[si][4]
    def nm(s):
        end = z.find(b"\x00", shstr + s, shstr + s + 128)
        assert end >= 0
        return z[shstr + s:end].decode()
    return [s for s in secs if nm(s[0]) == ".rela.dyn"][0]


def main(appfw_path: str, out_dir: str) -> None:
    z = Path(appfw_path).read_bytes()
    assert hashlib.sha256(z).hexdigest() == A7IV_SHA, "not A7 IV 6.02 appFw.so"
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    rela = rela_section(z)
    rel = {}
    for k in range(rela[5] // 24):
        off, info, add = struct.unpack_from("<QQq", z, rela[4] + 24 * k)
        if (info & 0xFFFFFFFF) == 1027:
            rel[off] = add

    u64 = lambda va: rel[va] if va in rel else struct.unpack_from("<Q", z, fo(va))[0]
    u32 = lambda va: struct.unpack_from("<I", z, fo(va))[0]
    u16 = lambda va: struct.unpack_from("<H", z, fo(va))[0]

    checks = []
    def check(cond, msg):
        assert cond, "CHECK FAILED: " + msg
        checks.append(msg)

    # 1. RX Cave in .rela.dyn ABS64 tail
    r_va, r_sz = rela[3], rela[5]
    cave_va = CAVE_START
    check(r_va <= cave_va and cave_va + CAVE_SIZE <= r_va + r_sz, ".rela.dyn covers cave")
    check((cave_va - r_va) % 24 == 0 and cave_va % 16 == 0, "cave aligned to 24 and 16")
    for k in range(CAVE_SIZE // 24):
        info = u32(cave_va + 8 + 24 * k)
        add = struct.unpack_from("<q", z, cave_va + 16 + 24 * k)[0]
        check(info == 0x101 and add == 0, f"dead ABS64 reloc at {cave_va + 24*k:#x}")
    for tn, (tl, th) in TAKEN.items():
        check(not (cave_va < th and tl < cave_va + CAVE_SIZE), f"clear of {tn}")

    cave_stock = z[cave_va:cave_va + CAVE_SIZE]
    cave_patch, hooks_raw = build_islands(cave_va)
    dis_map = {i.address: i for i in md.disasm(cave_patch, cave_va)}
    hooks = []
    for va, old, new, hname, tgt in hooks_raw:
        check(u32(va) == old, f"hook {va:#x} ({hname}) stock word matches {old:#010x}")
        a = tgt
        body = []
        while True:
            ins = dis_map[a]
            check(ins.mnemonic in ISLAND_OK, f"island {hname} insn {ins.mnemonic} {ins.op_str} whitelisted")
            body.append(ins)
            a += 4
            if ins.mnemonic == "b":
                break
        fin = int(body[-1].op_str.lstrip("#"), 16)
        check(fin == va + 4, f"island {hname} returns to {va + 4:#x}")
        check(any(x.mnemonic == "str" for x in body), f"island {hname} repeats store")
        for x in body:
            if x.mnemonic.startswith("b."):
                t2 = int(x.op_str.lstrip("#"), 16)
                check(tgt <= t2 < a, f"island {hname} cond branch stays inside island")
        hooks.append((va, old, new, hname))

    # 2. Code guards around hooks and critical engine/support functions
    hw = {v for v, *_ in hooks}
    guards = {}
    for va, *_ in hooks:
        lo = va
        while lo - 4 >= va - 16 and lo - 4 not in hw:
            lo -= 4
        if lo < va:
            guards[lo] = max(guards.get(lo, 0), va - lo)
        hi = va + 4
        while hi + 4 <= va + 20 and hi not in hw:
            hi += 4
        if hi > va + 4:
            guards[va + 4] = max(guards.get(va + 4, 0), hi - (va + 4))
    for va in (0x0, 0x24D0514, 0x24D03C8, NOT_SUPPORTED, ALWAYS_YES, IS_PARAM_SUPPORTED, 0x270AC7C, 0x270B918):
        guards[va] = 16
    guards_list = sorted(guards.items())
    check(all(g + n <= RX_END for g, n in guards_list), f"all {len(guards_list)} guards in RX segment")
    check(all(not any(g <= h < g + n for h in hw) for g, n in guards_list), "no guard overlaps hook")

    # 3. Predicates (ALWAYS_YES = mov w0, #1; ret)
    ay = list(md.disasm(z[ALWAYS_YES:ALWAYS_YES + 8], ALWAYS_YES))
    check([(i.mnemonic, i.op_str) for i in ay] == [("mov", "w0, #1"), ("ret", "")], "ALWAYS_YES is mov w0,#1; ret")
    preds = []
    for pid in PRED_PIDS:
        va = SUPPORT + 24 * pid
        old_fn = rel.get(va)
        check(old_fn == NOT_SUPPORTED, f"SUP[{pid:#x}] reloc {old_fn:#x} is NOT_SUPPORTED")
        check(RELRO_LO <= va and va + 8 <= RELRO_HI, f"SUP[{pid:#x}] in PT_GNU_RELRO")
        preds.append((va, old_fn, ALWAYS_YES, pid))

    # 4. UI bytes (col 18 DOC -> col 19 SL; header +0x2c+2*col in RELRO, row +0x44+2*col in .rodata)
    ui = []
    ui_breakdown = collections.Counter()
    for hdr, desc, nch, exp_cnt in UI_ITEMS:
        check(RELRO_LO <= hdr < RELRO_HI, f"UI item {hdr:#x} ({desc}) in RELRO")
        check(u32(hdr + 0x54) == nch, f"UI item {hdr:#x} nch == {nch}")
        ic18 = u16(hdr + 0x2C + 2 * UI_COL_DOC)
        ic19 = u16(hdr + 0x2C + 2 * UI_COL_SL)
        check(ic18 == 1 and ic19 == 0, f"UI item {desc} c18={ic18} c19={ic19}")
        ui.append((hdr + 0x2C + 2 * UI_COL_SL, 0, 1, f"{desc} item c19"))
        ui_breakdown[desc] += 1
        rows = u64(hdr + 0x58)
        for idx in range(nch):
            r = rows + idx * 0x80
            check(r + 0x80 <= RX_END, f"UI row {desc}[{idx}] in .rodata")
            rc18 = u16(r + 0x44 + 2 * UI_COL_DOC)
            rc19 = u16(r + 0x44 + 2 * UI_COL_SL)
            check(rc18 in (0, 1) and rc19 == 0, f"UI {desc}[{idx}] c18={rc18} c19={rc19}")
            if rc18 == 1:
                ui.append((r + 0x44 + 2 * UI_COL_SL, 0, 1, f"{desc}[{idx}] c19"))
                ui_breakdown[desc] += 1
        check(ui_breakdown[desc] == exp_cnt, f"UI {desc} count {ui_breakdown[desc]} == {exp_cnt}")
    check(len(ui) == 62, f"expected 62 UI bytes, got {len(ui)}")

    # 5. Cell spans (CELL_TABLE 8-byte pointers -> {ptr, len})
    spans = []
    bit = 0
    for pid in SPAN_PIDS:
        info = u64(CELL_TABLE + pid * 8)
        sv, sl = u64(info), u32(info + 8)
        if pid == 0x59E:
            ch4 = u64(info + 0x28)
            check((sv, sl, ch4) == (0x07FEC78C, 4, 0x07FEC790), f"pid 0x59e cell span ({sv:#x}, {sl}, {ch4:#x})")
            spans.append((sv, 4, bit, pid))
            bit += 4
            spans.append((ch4, 1, bit, pid))
            bit += 1
        else:
            check(sl >= 5, f"pid {pid:#x} len {sl}")
            spans.append((sv + 1, sl - 1, bit, pid))
            bit += sl - 1
    nflag = bit
    check(nflag == 113 and len(spans) == 7, f"cell spans total {nflag} == 113 bytes across 7 spans")
    srt = sorted((s[0], s[1]) for s in spans)
    check(all(srt[k][0] + srt[k][1] <= srt[k + 1][0] for k in range(len(srt) - 1)), "spans disjoint")
    check(all(DATA_LO <= a and a + ln <= BSS_END and not (UNDO_VA <= a < UNDO_VA + UNDO_SIZE) for a, ln in srt),
          "spans in BSS clear of UNDO")
    check(not any(a <= RAM_LOG_VA < a + ln or a <= PU_PTR_VA < a + ln or a <= RAM_BASE_ISO_VA < a + ln for a, ln in srt),
          "spans clear of RAM_LOG/PU_PTR/RAM_BASE_ISO")

    # 6. Counters (76 NAME_OK IDs matching HAITA rules, all < COUNTER_LIMIT)
    names = {}
    for i in range(N_COUNTERS):
        p = rel.get(COUNTER_NAMES + i * 8, 0)
        if p:
            end = z.find(b"\x00", fo(p), fo(p) + 256)
            if end >= 0:
                names[i] = z[fo(p):end].decode("ascii", "replace")
    sel = sorted(i for i, nme in names.items() if NAME_OK.match(nme))
    check(len(sel) == 76, f"expected 76 NAME_OK counters, got {len(sel)}")
    check(max(sel) < COUNTER_LIMIT, f"max counter id {max(sel)} < {COUNTER_LIMIT}")
    nctr = len(sel)
    check(COUNTERS + 4 * max(sel) + 4 <= UNDO_VA, "counters clear of UNDO")
    check(not any(UNDO_VA <= a < UNDO_VA + UNDO_SIZE for a in rel.values()), "UNDO clear of relocs")

    hx = lambda b: ", ".join("0x%02x" % x for x in b)
    mask_ctr_bytes = (nctr + 7) // 8
    mask_flag_bytes = (nflag + 7) // 8
    undo_bytes = 32 + ((mask_ctr_bytes + 15) // 16) * 16 + ((mask_flag_bytes + 15) // 16) * 16
    assert undo_bytes <= UNDO_SIZE
    jmax = CAVE_SIZE // 16 + len(preds) + len(ui) + nctr + nflag + undo_bytes // 16 + len(hooks) + 6 + 16

    h = [
        f"/* AUTO-GENERATED by gen_cineei2_a7iv.py ({NAME}, OFFLINE-EMULATED ONLY — not yet tested on physical hardware). Do not edit. */",
        f'#define CI_DESIGN "{NAME}"',
        '#define CI_LIB "appFw.so"',
        f"#define CI_RX_END 0x{RX_END:08x}u",
        f"#define CI_CAVE_VA 0x{cave_va:x}u",
        f"#define CI_CAVE_SIZE {CAVE_SIZE}u",
        f"#define CI_UNDO_VA 0x{UNDO_VA:x}u",
        f"#define CI_UNDO_SIZE {UNDO_SIZE}u",
        f"#define CI_RAM_LOG_VA 0x{RAM_LOG_VA:x}u",
        f"#define CI_PU_PTR_VA 0x{PU_PTR_VA:x}u",
        f"#define CI_RAM_BASE_ISO_VA 0x{RAM_BASE_ISO_VA:x}u",
        f"#define CI_CTR_MAX_OLD {CTR_MAX_OLD}u",
        "#define CI_FLAG_STOCK 1u",
        "#define CI_FLAG_TARGET 0u",
        f"#define CI_NGUARD {len(guards_list)}u",
        f"#define CI_NHOOK {len(hooks)}u",
        f"#define CI_NPRED {len(preds)}u",
        f"#define CI_NUI {len(ui)}u",
        f"#define CI_NCTR {nctr}u",
        f"#define CI_NSPAN {len(spans)}u",
        f"#define CI_NFLAG {nflag}u",
        f"#define CI_JMAX {jmax}u",
        f"static const u8 ci_cave_stock[CI_CAVE_SIZE] = {{ {hx(cave_stock)} }};",
        f"static const u8 ci_cave_patch[CI_CAVE_SIZE] = {{ {hx(cave_patch)} }};",
        "static const struct ci_guard { u32 va, n; u8 bytes[16]; } ci_guards[CI_NGUARD] = {",
    ]
    for gva, gln in guards_list:
        h.append(f"    {{ 0x{gva:x}u, {gln}u, {{ {hx(z[fo(gva):fo(gva) + gln])} }} }},")
    h += ["};", "static const struct ci_hook { u32 va, old_w, nw; } ci_hooks[CI_NHOOK] = {"]
    for va, old, new, hname in hooks:
        h.append(f"    {{ 0x{va:x}u, 0x{old:08x}u, 0x{new:08x}u }}, /* {hname} */")
    h += ["};", "static const struct ci_pred { u32 va, old_off, nw_off; } ci_preds[CI_NPRED] = {"]
    for va, old_fn, nw_fn, pid in preds:
        h.append(f"    {{ 0x{va:x}u, 0x{old_fn:x}u, 0x{nw_fn:x}u }}, /* pid {pid:#x} */")
    h += ["};", "static const struct ci_ui_byte { u32 va; u8 old_v, nw; } ci_ui[CI_NUI] = {"]
    for va, old_v, new_v, desc in ui:
        h.append(f"    {{ 0x{va:x}u, {old_v}u, {new_v}u }}, /* {desc} */")
    h += ["};", "static const struct ci_ctr { u32 va, id; } ci_ctrs[CI_NCTR] = {"]
    for cid in sel:
        h.append(f"    {{ 0x{COUNTERS + 4 * cid:x}u, {cid}u }}, /* {names[cid]} */")
    h += ["};", "static const struct ci_span { u32 va, len, bit_base; } ci_spans[CI_NSPAN] = {"]
    for sa, sl, sb, pid in spans:
        h.append(f"    {{ 0x{sa:x}u, {sl}u, {sb}u }}, /* pid {pid:#x} */")
    h.append("};")
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / f"expected_ci_{NAME}.h").write_text("\n".join(h) + "\n", encoding="utf8")

    patches = []
    for o in range(0, CAVE_SIZE, 16):
        patches.append(dict(binary="appFw.so", kind="S-cave", va=hex(cave_va + o), file_off=hex(fo(cave_va + o)),
                            old=cave_stock[o:o + 16].hex(), new=cave_patch[o:o + 16].hex(), code=True,
                            note="cineei2 cave (dead .rela.dyn ABS64 tail)"))
    for va, old, new, hname in hooks:
        patches.append(dict(binary="appFw.so", kind="S-hook", va=hex(va), file_off=hex(fo(va)),
                            old=struct.pack("<I", old).hex(), new=struct.pack("<I", new).hex(), code=True, note=hname))
    for va, old_fn, nw_fn, pid in preds:
        patches.append(dict(binary="appFw.so", kind="D-pred", va=hex(va), file_off=hex(fo(va)),
                            old=f"lo+{old_fn:#x}", new=f"lo+{nw_fn:#x}", code=False,
                            note=f"SUP[{pid:#x}] -> ALWAYS_YES ({nw_fn:#x})"))
    for va, old_v, new_v, desc in ui:
        patches.append(dict(binary="appFw.so", kind="D-ui", va=hex(va), file_off=hex(fo(va)),
                            old=f"{old_v:02x}", new=f"{new_v:02x}", code=va < RX_END, note=desc))

    des = {
        "design": NAME,
        "build": "a7iv_602",
        "camera": "A7 IV (ILCE-7M4), firmware 6.02",
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical hardware",
        "title": "Cine EI / Cine EI Quick, Base ISO (800 / 2500), and Exposure Index unlock + sequence ISO & BK4 clamps (OFFLINE-EMULATED ONLY — not yet tested on physical hardware)",
        "source": "ported from cineei2_c2_v1 / cineei2_s3_v1 for A7 IV 6.02",
        "artifact_sha256": {"appFw.so": A7IV_SHA},
        "cave": {"va": hex(cave_va), "size": CAVE_SIZE},
        "undo": {"va": hex(UNDO_VA), "size": UNDO_SIZE},
        "ram_state": {"log_shooting": hex(RAM_LOG_VA), "pu_ptr": hex(PU_PTR_VA), "base_iso": hex(RAM_BASE_ISO_VA)},
        "hooks": [hex(h[0]) for h in hooks],
        "preds": [{"pid": hex(p[3]), "va": hex(p[0]), "old": hex(p[1]), "new": hex(p[2])} for p in preds],
        "ui_count": len(ui),
        "ui_breakdown": dict(ui_breakdown),
        "counters": [{"id": cid, "va": hex(COUNTERS + 4 * cid), "name": names[cid]} for cid in sel],
        "cell_spans": [{"pid": hex(s[3]), "va": hex(s[0]), "len": s[1], "bit_base": s[2]} for s in spans],
        "patches": patches,
    }
    (out / f"{NAME}.json").write_text(json.dumps(des, indent=1) + "\n", encoding="utf8")
    print(f"generated {NAME}: cave {cave_va:#x} ({CAVE_SIZE}B), {len(hooks)} hooks, {len(preds)} preds, {len(ui)} ui bytes, {nctr} counters, {len(spans)} spans ({nflag} bits), {len(guards_list)} guards")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(f"usage: {sys.argv[0]} APPFW OUT_DIR")
    main(sys.argv[1], sys.argv[2])
