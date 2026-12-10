"""Assemble and end-to-end ARM32 Thumb-2 Unicorn emulate `hdmi32_a7iv_v1` & `hdmi32_pro_a7iv_v1`.

Target: Sony A7 IV (ILCE-7M4), firmware 6.02, cpapp-b.bin (load base 0x108000).
Status: OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.

How it works:
  - hdmi32_a7iv_v1: 5 aligned 32-bit words (20 B, all 16-bit Thumb, zero straddling) at
    0x1e4e04..0x1e4e18 inside picture_ratio (0x1e4da0):
      - When panel_type == 2 (HDMI) and fit_mode == 0 (fill), forces lr=2, r0=3 -> 0x1e4de6
        to compute a centered 3:2 pillarboxed rectangle (e.g. 1620x1080 at x=150 on 1920x1080,
        3240x2160 at x=300 on 3840x2160).
      - Rear 3:2 LCD (panel_type == 1) and 4:3 EVF (panel_type == 0) stay untouched (stock fill).
      - Exposes sentinel byte *(u8*)0x1e4e0c == 0x02 (stock 0x00) for hdmi32_pro_a7iv_v1.

  - hdmi32_pro_a7iv_v1 (atomic 2-step: hdmi32_pro_a7iv_cave_v1 + hdmi32_pro_a7iv_commit_v1):
      - Thumb-2 cave at 0x00b10e60..0x00b10f20 inside executable .text tail [0x128000..0xb11000)
        (XN=0 proven by startup MMU page-table emulation; .rodata 0xba321f..0xba66eb is XN=1!).
        Bracketed by 16 B guards 0xb10e4c and 0xb10f20, completely disjoint from ddxbase (0xb10f30..).
      - Hook 1 @ 0x1e4fac (VDF_set_layout OSD margin path): when get_panel_type(sb, sl) == 2
        and should_apply_3x2() (hdmi32 active OR IMAGER *(u32*)0x12b9ce0 -> +0x530 & 0x1fff in
        {0x8c0, 0x880}), pillarboxes the OSD-inset [sp+0x28] rect to 3:2.
      - Hook 2a @ 0x628070 (VDF_chunk17_layout): calls get_panel_type and saves result into
        unused stack padding slot [sp+0x28].
      - Hook 2b @ 0x62818c (VDF_chunk17_layout): when saved [sp+0x28] == 2 and should_apply_3x2(),
        pillarboxes [sp+0x20] rect to 3:2 before vtable+0x404.

Usage:
  python emu_hdmi32_a7iv.py [/path/to/cpapp-b.bin]
  # or set A7IV_CPAPP_B=/path/to/cpapp-b.bin
"""
import hashlib
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn import arm_const as R

BASE = 0x108000
CP_SHA256 = "7b9b137d696e5972d20db7f9119076172ed8e0730805d7f0b4c31b87689e2c2b"

# picture_ratio (0x1e4da0) patch range (5 words = 20 B)
PICT_VA = 0x1E4E04
PICT_WORDS_N = 5

# hdmi32_pro cave inside executable .text tail [0x128000..0xb11000) before ddxbase guard (0xb10f30)
CAVE_PRE_GUARD = 0x00B10E4C
CAVE = 0x00B10E60
CAVE_LIMIT = 0x00B10F20  # 192 B max; post-guard 0x00b10f20..0x00b10f2f disjoint from ddxbase 0xb10f30

# Hook commit sites (all 4-byte aligned)
H1_VA = 0x001E4FAC   # stock: ldrh.w r0, [sp, #0x2c] (bdf82c00)
H2A_VA = 0x00628070  # stock: bl #0x6279c0 (fff7a6fc)
H2B_VA = 0x0062818C  # stock: ldr.w r2, [r0, #0x404] (d0f80424)

FN_GET_PANEL_TYPE = 0x006279C0
IMAGER_PTR = 0x012B9CE0
CTRL_DRV_OFF = 0x530

MD = Cs(CS_ARCH_ARM, CS_MODE_THUMB)


def disasm_list(code: bytes, addr: int):
    return [(i.address, i.bytes, i.mnemonic, i.op_str) for i in MD.disasm(code, addr)]


def assert_disasm_full(code: bytes, addr: int, expected=None):
    insns = disasm_list(code, addr)
    covered = sum(len(b) for _, b, _, _ in insns)
    assert covered == len(code), f"incomplete disasm at {addr:#x}: {covered}/{len(code)}"
    if expected is not None:
        got = [f"{m} {o}".strip() for _, _, m, o in insns]
        assert got == expected, f"at {addr:#x}: got {got}, expected {expected}"
    return insns


def check_no_straddling_32bit(code: bytes, base_addr: int):
    for addr, b, m, o in disasm_list(code, base_addr):
        if len(b) == 4:
            assert addr % 4 == 0, f"32-bit Thumb-2 '{m} {o}' at {addr:#x} crosses 4B word boundary"


def encode_thumb_b(pc_addr: int, target: int) -> bytes:
    diff = target - (pc_addr + 4)
    assert diff % 2 == 0 and -2048 <= diff <= 2046, f"b out of range: {pc_addr:#x} -> {target:#x}"
    return struct.pack("<H", 0xE000 | ((diff >> 1) & 0x7FF))


def encode_thumb_bcc(pc_addr: int, cond: int, target: int) -> bytes:
    diff = target - (pc_addr + 4)
    assert diff % 2 == 0 and -256 <= diff <= 254, f"bcc out of range: {pc_addr:#x} -> {target:#x}"
    return struct.pack("<H", 0xD000 | (cond << 8) | ((diff >> 1) & 0xFF))


def encode_thumb2_bl(pc_addr: int, target: int) -> bytes:
    diff = target - (pc_addr + 4)
    assert diff % 2 == 0 and -(1 << 24) <= diff < (1 << 24), f"bl out of range: {pc_addr:#x} -> {target:#x}"
    s = (diff >> 24) & 1
    i1 = (diff >> 23) & 1
    i2 = (diff >> 22) & 1
    j1 = (~(i1 ^ s)) & 1
    j2 = (~(i2 ^ s)) & 1
    hw1 = 0xF000 | (s << 10) | ((diff >> 12) & 0x3FF)
    hw2 = 0xD000 | (j1 << 13) | (j2 << 11) | ((diff >> 1) & 0x7FF)
    return struct.pack("<HH", hw1, hw2)


def build_hdmi32_words(cp: bytes):
    rd = lambda a, n: cp[a - BASE:a - BASE + n]
    stock_pict = rd(PICT_VA, PICT_WORDS_N * 4)
    assert_disasm_full(
        stock_pict,
        PICT_VA,
        [
            "movs r0, #0",
            "strh.w r1, [ip, #4]",
            "b #0x1e4e68",
            "movs r0, #0",
            "strh.w r0, [ip]",
            "strh.w r0, [ip, #2]",
            "lsrs r0, r1, #0x10",
        ],
    )
    assert_disasm_full(rd(0x1E4E00, 4), 0x1E4E00, ["lsrs r1, r0, #0x10", "bhs #0x1e4e60"]) if False else None
    assert rd(0x1E4E02, 2) == b"\x2d\xd2"  # bhs #0x1e4e60
    assert rd(0x1E4E18, 4) == b"\x1d\xe0\x8a\xb2"  # b #0x1e4e56; uxth r2, r1
    assert_disasm_full(rd(0x1E4DA8, 4), 0x1E4DA8, ["cmp r3, #5", "bhi #0x1e4e0c"])
    assert_disasm_full(rd(0x1E4DE2, 4), 0x1E4DE2, ["cmp r3, #2", "bne #0x1e4e0c"])
    assert_disasm_full(rd(0x1E4DE6, 4), 0x1E4DE6, ["lsrs r3, r1, #0x10", "uxth r0, r0"])
    assert_disasm_full(rd(0x1E4E4C, 14), 0x1E4E4C, ["movs r2, #0", "strh.w r2, [ip]", "strh.w r2, [ip, #2]", "strh.w r1, [ip, #4]"])

    # Pure 16-bit Thumb patch (zero 32-bit Thumb-2 instructions, zero straddling):
    #   0x1e4e04: lsrs r0, r1, #0x10     (080c)  <- shared fill trampoline
    #   0x1e4e06: b #0x1e4e4c            (21e0)
    #   0x1e4e08: movs r0, #3            (0320)  <- 3:2 pillarbox trampoline (lr=2, r0=3 -> 0x1e4de6)
    #   0x1e4e0a: b #0x1e4de6            (ece7)
    #   0x1e4e0c: cmp r2, #2             (022a)  <- entry point + sentinel byte 0x02 for hdmi32_pro
    #   0x1e4e0e: bne #0x1e4e04          (f9d1)
    #   0x1e4e10: cmp r3, #0             (002b)
    #   0x1e4e12: bne #0x1e4e04          (f7d1)
    #   0x1e4e14: mov lr, r2             (9646)  <- r2 == 2 here, so lr = 2 in 2 bytes
    #   0x1e4e16: b #0x1e4e08            (f7e7)
    new_pict = (
        bytes.fromhex("080c")
        + encode_thumb_b(0x1E4E06, 0x1E4E4C)
        + bytes.fromhex("0320")
        + encode_thumb_b(0x1E4E0A, 0x1E4DE6)
        + bytes.fromhex("022a")
        + encode_thumb_bcc(0x1E4E0E, 1, 0x1E4E04)
        + bytes.fromhex("002b")
        + encode_thumb_bcc(0x1E4E12, 1, 0x1E4E04)
        + bytes.fromhex("9646")
        + encode_thumb_b(0x1E4E16, 0x1E4E08)
    )
    assert len(new_pict) == PICT_WORDS_N * 4
    assert_disasm_full(
        new_pict,
        PICT_VA,
        [
            "lsrs r0, r1, #0x10",
            "b #0x1e4e4c",
            "movs r0, #3",
            "b #0x1e4de6",
            "cmp r2, #2",
            "bne #0x1e4e04",
            "cmp r3, #0",
            "bne #0x1e4e04",
            "mov lr, r2",
            "b #0x1e4e08",
        ],
    )
    check_no_straddling_32bit(new_pict, PICT_VA)
    # Two-phase 0x1e4e0c write so no intermediate state in 0x1e4e04..0x1e4e17 exposes a torn strh.w or uninit rect:
    # phase 1 installs `lsrs r0, r1, #0x10; b #0x1e4e4c` (stock-equivalent full-rect path), then 0x1e4e04, 0x1e4e08,
    # 0x1e4e14, 0x1e4e10 are written while dead/safe, and phase 2 commits the final entry word at 0x1e4e0c last.
    phase1_0x1e4e0c = bytes.fromhex("080c") + encode_thumb_b(0x1E4E0E, 0x1E4E4C)
    assert phase1_0x1e4e0c == bytes.fromhex("080c1de0")
    assert_disasm_full(phase1_0x1e4e0c, 0x1E4E0C, ["lsrs r0, r1, #0x10", "b #0x1e4e4c"])
    rows = [
        (0x1E4E0C, stock_pict[8:12], phase1_0x1e4e0c, "picture_ratio 3:2 HDMI pillarbox phase-1 @ 0x1e4e0c (lsrs r0, r1, #16; b 0x1e4e4c)"),
    ]
    for a in (0x1E4E04, 0x1E4E08, 0x1E4E14, 0x1E4E10):
        off = a - PICT_VA
        rows.append((
            a,
            stock_pict[off:off + 4],
            new_pict[off:off + 4],
            f"picture_ratio 3:2 HDMI pillarbox word @ {a:#x} (4B aligned, phase-1 active)",
        ))
    rows.append((
        0x1E4E0C,
        phase1_0x1e4e0c,
        new_pict[8:12],
        "picture_ratio 3:2 HDMI pillarbox phase-2 final word @ 0x1e4e0c",
    ))
    return rows


def assemble_thumb2(asm_src: str, base_addr: int, syms: dict):
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        s_path, ld_path, elf_path = td_p / "cave.S", td_p / "cave.ld", td_p / "cave.elf"
        s_path.write_text(asm_src, encoding="ascii")
        ld_lines = [f"{k} = {v:#x};" for k, v in syms.items()]
        ld_lines.append(f"SECTIONS {{ . = {base_addr:#x}; .text : {{ *(.text*) }} }}")
        ld_path.write_text("\n".join(ld_lines) + "\n", encoding="ascii")
        subprocess.run(
            [
                sys.executable, "-m", "ziglang", "cc",
                "-target", "arm-linux-gnueabihf", "-mthumb", "-mcpu=cortex_r7",
                "-nostdlib", f"-Wl,-T,{ld_path}", "-Wl,-e,0",
                str(s_path), "-o", str(elf_path),
            ],
            check=True, capture_output=True,
        )
        elf = elf_path.read_bytes()

    e_shoff = struct.unpack_from("<I", elf, 32)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", elf, 46)
    shdrs = [struct.unpack_from("<10I", elf, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr_off = shdrs[e_shstrndx][4]
    get_name = lambda toff, idx: elf[toff + idx:elf.index(b"\x00", toff + idx)].decode("ascii", "ignore")

    text_bytes, symtab, strtab_off = None, None, None
    for sh in shdrs:
        name = get_name(shstr_off, sh[0])
        if name == ".text":
            assert sh[3] == base_addr
            text_bytes = elf[sh[4]:sh[4] + sh[5]]
        elif sh[1] == 2:
            symtab = sh
        elif name == ".strtab":
            strtab_off = sh[4]
    assert text_bytes is not None and symtab is not None and strtab_off is not None
    sym_map = {}
    for off in range(0, symtab[5], symtab[9]):
        st_name, st_value = struct.unpack_from("<II", elf, symtab[4] + off)
        if st_name:
            sym_map[get_name(strtab_off, st_name)] = st_value
    return text_bytes, sym_map


def build_hdmi32_pro_cave(cave_addr: int = CAVE):
    asm = f"""
.syntax unified
.thumb
.text

/* pillarbox_rect_3x2(u16 *rect = r0): fit 3:2 inside rect [x,y,w,h], centering and keeping even align */
.global pillarbox_rect_3x2
.thumb_func
pillarbox_rect_3x2:
    ldrh r1, [r0, #4]           /* w */
    ldrh r2, [r0, #6]           /* h */
    cbz r1, 2f
    cbz r2, 2f
    lsls r3, r1, #1             /* 2 * w */
    add.w ip, r2, r2, lsl #1    /* 3 * h */
    cmp r3, ip
    beq 2f
    bhi 1f
    /* too narrow -> shrink h = ((2*w)/3) & ~1 */
    mov.w ip, #3
    udiv r3, r3, ip
    bic r3, r3, #1
    subs.w ip, r2, r3
    ldrh r2, [r0, #2]
    add.w r2, r2, ip, lsr #1
    bic r2, r2, #1
    strh r2, [r0, #2]
    strh r3, [r0, #6]
    bx lr
1:
    /* too wide -> shrink w = ((3*h)/2) & ~3 */
    lsrs.w r3, ip, #1
    bic r3, r3, #3
    subs.w ip, r1, r3
    ldrh r1, [r0]
    add.w r1, r1, ip, lsr #1
    bic r1, r1, #1
    strh r1, [r0]
    strh r3, [r0, #4]
2:
    bx lr

/* Helper: maybe_pillarbox_3x2(u16 *rect = r0)
 * Applies 3:2 pillarboxing if hdmi32_a7iv_v1 is present (*(u8*)0x1e4e0c == 2)
 * OR active drive mode (*(u32*)0x12b9ce0 -> +0x530 & 0x1fff) is 0x8c0 (NTSC) or 0x880 (PAL).
 */
.global maybe_pillarbox_3x2
.thumb_func
maybe_pillarbox_3x2:
    movw r1, #0x4e0c
    movt r1, #0x001e
    ldrb r1, [r1]
    cmp r1, #2
    beq pillarbox_rect_3x2
    movw r1, #{IMAGER_PTR & 0xffff:#x}
    movt r1, #{IMAGER_PTR >> 16:#x}
    ldr r1, [r1]
    cmp r1, #0
    beq 2b
    ldrh.w r1, [r1, #{CTRL_DRV_OFF:#x}]
    ubfx r1, r1, #0, #13
    cmp.w r1, #0x8c0
    it ne
    cmpne.w r1, #0x880
    beq pillarbox_rect_3x2
    bx lr

/* Hook 1 @ 0x1e4fac (replaces `ldrh.w r0, [sp, #0x2c]`): VDF_set_layout OSD margin path */
.global h1_vdf_osd
.thumb_func
h1_vdf_osd:
    push {{lr}}
    mov r0, sb
    mov r1, sl
    bl fn_get_panel_type
    cmp r0, #2
    bne 1f
    add r0, sp, #0x2c           /* orig sp + 0x28 */
    bl maybe_pillarbox_3x2
1:
    ldrh.w r0, [sp, #0x30]      /* orig sp + 0x2c */
    pop {{pc}}

/* Hook 2a @ 0x628070 (replaces `bl #0x6279c0`): save panel_type into unused [sp, #0x28] */
.global h2_save_panel
.thumb_func
h2_save_panel:
    push {{lr}}
    bl fn_get_panel_type
    str r0, [sp, #0x2c]         /* orig sp + 0x28 */
    pop {{pc}}

/* Hook 2b @ 0x62818c (replaces `ldr.w r2, [r0, #0x404]`): chunk 0x17 HDMI OSD 3:2 rect */
.global h2_chunk17_osd
.thumb_func
h2_chunk17_osd:
    push {{lr}}
    ldr r1, [sp, #0x2c]         /* saved panel_type at orig sp + 0x28 */
    cmp r1, #2
    bne 1f
    add r0, sp, #0x24           /* orig sp + 0x20 */
    bl maybe_pillarbox_3x2
1:
    ldr r0, [r4]
    ldr.w r2, [r0, #0x404]
    pop {{pc}}

.balign 4
"""
    cave, syms = assemble_thumb2(asm, cave_addr, {"fn_get_panel_type": FN_GET_PANEL_TYPE})
    assert len(cave) % 4 == 0, len(cave)
    assert cave_addr + len(cave) <= CAVE_LIMIT, f"cave overflow: {len(cave)} B at {cave_addr:#x}..{cave_addr+len(cave):#x}"
    assert_disasm_full(cave, cave_addr)
    return cave, syms


def build_hdmi32_pro_words(cp: bytes):
    rd = lambda a, n: cp[a - BASE:a - BASE + n]
    cave, syms = build_hdmi32_pro_cave(CAVE)
    # Verify cave window and guards in cpapp-b.bin
    assert rd(0x00B10E5C, CAVE_LIMIT + 16 - 0x00B10E5C) == b"\x00" * (CAVE_LIMIT + 16 - 0x00B10E5C)

    old_h1 = rd(H1_VA, 4)
    assert_disasm_full(old_h1, H1_VA, ["ldrh.w r0, [sp, #0x2c]"])
    new_h1 = encode_thumb2_bl(H1_VA, syms["h1_vdf_osd"] & ~1)
    assert_disasm_full(new_h1, H1_VA, [f"bl #{syms['h1_vdf_osd'] & ~1:#x}"])

    old_h2a = rd(H2A_VA, 4)
    assert_disasm_full(old_h2a, H2A_VA, ["bl #0x6279c0"])
    new_h2a = encode_thumb2_bl(H2A_VA, syms["h2_save_panel"] & ~1)
    assert_disasm_full(new_h2a, H2A_VA, [f"bl #{syms['h2_save_panel'] & ~1:#x}"])

    old_h2b = rd(H2B_VA, 4)
    assert_disasm_full(old_h2b, H2B_VA, ["ldr.w r2, [r0, #0x404]"])
    new_h2b = encode_thumb2_bl(H2B_VA, syms["h2_chunk17_osd"] & ~1)
    assert_disasm_full(new_h2b, H2B_VA, [f"bl #{syms['h2_chunk17_osd'] & ~1:#x}"])

    cave_rows = [
        (CAVE + off, bytes(4), cave[off:off + 4], f"hdmi32_pro Thumb-2 cave word {off // 4} (+{off:#x})")
        for off in range(0, len(cave), 4)
    ]
    commit_rows = [
        (H1_VA, old_h1, new_h1, "Hook 1 VDF_set_layout OSD margin 3:2 rect @ 0x1e4fac"),
        (H2A_VA, old_h2a, new_h2a, "Hook 2a VDF_chunk17_layout save panel_type in [sp, #0x28] @ 0x628070"),
        (H2B_VA, old_h2b, new_h2b, "Hook 2b VDF_chunk17_layout HDMI OSD 3:2 rect @ 0x62818c"),
    ]
    return cave, syms, cave_rows, commit_rows


def _apply_rows(img: bytearray, rows):
    for a, old, new, _ in rows:
        off = a - BASE
        assert img[off:off + 4] == old
        img[off:off + 4] = new


def _putback_rows(img: bytearray, rows):
    for a, old, new, _ in reversed(rows):
        off = a - BASE
        assert img[off:off + 4] == new
        img[off:off + 4] = old


def _setup_arm32(ram_bytes: bytes):
    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    mu.mem_map(0x00100000, 0x01600000)
    mu.mem_write(BASE, ram_bytes)
    mu.mem_map(0x20000000, 0x00200000)  # stack + synthetic VDF objects
    return mu


def run_all_tests(cp: bytes):
    assert hashlib.sha256(cp).hexdigest() == CP_SHA256, "cpapp-b.bin SHA-256 mismatch"
    pict_rows = build_hdmi32_words(cp)
    cave, syms, cave_rows, commit_rows = build_hdmi32_pro_words(cp)

    results = []

    # --- 1. picture_ratio (0x1e4da0) emulation on real cpapp-b.bin ---
    def call_picture_ratio(img: bytes, w: int, h: int, panel_type: int, aspect_idx: int, fit: int):
        mu = _setup_arm32(img)
        sp = 0x20020000
        out_rect = 0x20030000
        mu.mem_write(out_rect, b"\xff" * 8)
        mu.mem_write(sp, struct.pack("<II", fit, out_rect))
        mu.reg_write(R.UC_ARM_REG_SP, sp)
        mu.reg_write(R.UC_ARM_REG_R0, 0)
        mu.reg_write(R.UC_ARM_REG_R1, ((h & 0xFFFF) << 16) | (w & 0xFFFF))
        mu.reg_write(R.UC_ARM_REG_R2, panel_type)
        mu.reg_write(R.UC_ARM_REG_R3, aspect_idx)
        mu.reg_write(R.UC_ARM_REG_LR, 0x20000100)
        mu.emu_start(0x1E4DA0 | 1, 0x20000100)
        return struct.unpack("<4H", mu.mem_read(out_rect, 8))

    stock_ram = bytes(cp)
    hdmi32_buf = bytearray(cp)
    _apply_rows(hdmi32_buf, pict_rows)
    hdmi32_ram = bytes(hdmi32_buf)

    # Stock 3:2 on 16:9 HDMI (panel_type=2, aspect_idx=1, fit=0): fills 1920x1080
    assert call_picture_ratio(stock_ram, 1920, 1080, 2, 1, 0) == (0, 0, 1920, 1080)
    results.append("picture_ratio stock HDMI 1080p fit=0: (0, 0, 1920, 1080)")

    # Patched 3:2 on 16:9 HDMI (panel_type=2, aspect_idx=1, fit=0): pillarboxed 1620x1080 at x=150
    assert call_picture_ratio(hdmi32_ram, 1920, 1080, 2, 1, 0) == (150, 0, 1620, 1080)
    results.append("picture_ratio patched HDMI 1080p fit=0: (150, 0, 1620, 1080)")

    # Patched 3:2 on 4K 16:9 HDMI (3840x2160): pillarboxed 3240x2160 at x=300
    assert call_picture_ratio(hdmi32_ram, 3840, 2160, 2, 1, 0) == (300, 0, 3240, 2160)
    results.append("picture_ratio patched HDMI 4K fit=0: (300, 0, 3240, 2160)")

    # Rear 3:2 LCD (panel_type=1, aspect_idx=1, fit=0): fills 720x480 untouched
    assert call_picture_ratio(hdmi32_ram, 720, 480, 1, 1, 0) == (0, 0, 720, 480)
    # Rear 3:2 LCD with 16:9 picture (aspect_idx=2, fit=3): letterboxes 720x404 at y=38 untouched
    assert call_picture_ratio(hdmi32_ram, 720, 480, 1, 2, 3) == (0, 38, 720, 404)
    # 4:3 EVF with 16:9 picture (panel_type=0, fit=0): stock fill untouched
    assert call_picture_ratio(hdmi32_ram, 1024, 768, 0, 1, 0) == (0, 0, 1024, 768)
    # HDMI with fit=1 passes through to full fill; fit=2 computes 3:2 pillarbox; aspect_idx=2 (16:9 input) with fit=0 -> 3:2 pillarbox
    assert call_picture_ratio(hdmi32_ram, 1920, 1080, 2, 1, 1) == (0, 0, 1920, 1080)
    assert call_picture_ratio(hdmi32_ram, 1920, 1080, 2, 1, 2) == (150, 0, 1620, 1080)
    assert call_picture_ratio(hdmi32_ram, 1920, 1080, 2, 2, 0) == (150, 0, 1620, 1080)
    results.append("picture_ratio LCD/EVF/fit=1/2/16:9-input checks: PASS")

    # --- 2. Combined hdmi32 + hdmi32_pro (Hook 1 & Hook 2a/2b) ---
    both_buf = bytearray(hdmi32_ram)
    _apply_rows(both_buf, cave_rows)
    _apply_rows(both_buf, commit_rows)
    both_ram = bytes(both_buf)

    pro_only_buf = bytearray(cp)
    _apply_rows(pro_only_buf, cave_rows)
    _apply_rows(pro_only_buf, commit_rows)
    pro_only_ram = bytes(pro_only_buf)

    def _write_ctrl_drv(mu: Uc, drv_mode: int):
        ctrl_obj = 0x20150000
        mu.mem_write(IMAGER_PTR, struct.pack("<I", ctrl_obj))
        mu.mem_write(ctrl_obj + CTRL_DRV_OFF, struct.pack("<H", drv_mode))

    def call_h1_vdf(img: bytes, panel_type: int, rect_in, drv_mode: int, ctrl_null: bool = False):
        mu = _setup_arm32(img)
        if not ctrl_null:
            _write_ctrl_drv(mu, drv_mode)
        else:
            mu.mem_write(IMAGER_PTR, struct.pack("<I", 0))
        sp = 0x20020000
        sb, sl = 0x40, 0x20100000
        mu.mem_write(sp + 0x28, struct.pack("<4H", *rect_in))

        def hook_pt(uc, addr, _sz, _):
            if addr == FN_GET_PANEL_TYPE:
                assert uc.reg_read(R.UC_ARM_REG_R0) == sb and uc.reg_read(R.UC_ARM_REG_R1) == sl
                uc.reg_write(R.UC_ARM_REG_R0, panel_type)
                uc.reg_write(R.UC_ARM_REG_PC, uc.reg_read(R.UC_ARM_REG_LR))

        mu.hook_add(UC_HOOK_CODE, hook_pt, begin=FN_GET_PANEL_TYPE, end=FN_GET_PANEL_TYPE + 2)
        mu.reg_write(R.UC_ARM_REG_SP, sp)
        mu.reg_write(R.UC_ARM_REG_SB, sb)
        mu.reg_write(R.UC_ARM_REG_SL, sl)
        # Execute 0x1e4fac..0x1e4fcc (hook + width/x even alignment)
        mu.emu_start(H1_VA | 1, 0x1E4FCC)
        return struct.unpack("<4H", mu.mem_read(sp + 0x28, 8))

    # Combined: HDMI OSD inset 1920x810 at y=135 -> pillarboxed 1212x810 at x=354 (3*810/2=1215 -> &~3 = 1212)
    r_osd = call_h1_vdf(both_ram, 2, (0, 135, 1920, 810), 0x100)
    assert r_osd == (354, 135, 1212, 810), r_osd
    # Narrower rect 1080x1080 -> shrinks h via udiv to 720 at y=180
    assert call_h1_vdf(both_ram, 2, (0, 0, 1080, 1080), 0x100) == (0, 180, 1080, 720)
    # Combined: HDMI 1920x1080 -> 1620x1080 at x=150
    assert call_h1_vdf(both_ram, 2, (0, 0, 1920, 1080), 0x100) == (150, 0, 1620, 1080)
    # Rear LCD (panel_type=1) stays untouched
    assert call_h1_vdf(both_ram, 1, (0, 0, 720, 480), 0x8C0) == (0, 0, 720, 480)
    # Pro-only (hdmi32 NOT applied): active on 0x08c0/0x28c0/0x0880/0x2880, stock on non-OG (0x100 or ctrl==NULL)
    assert call_h1_vdf(pro_only_ram, 2, (0, 135, 1920, 810), 0x08C0) == (354, 135, 1212, 810)
    assert call_h1_vdf(pro_only_ram, 2, (0, 135, 1920, 810), 0x28C0) == (354, 135, 1212, 810)
    assert call_h1_vdf(pro_only_ram, 2, (0, 135, 1920, 810), 0x0880) == (354, 135, 1212, 810)
    assert call_h1_vdf(pro_only_ram, 2, (0, 135, 1920, 810), 0x2880) == (354, 135, 1212, 810)
    assert call_h1_vdf(pro_only_ram, 2, (0, 135, 1920, 810), 0x0100) == (0, 135, 1920, 810)
    assert call_h1_vdf(pro_only_ram, 2, (0, 135, 1920, 810), 0x08C0, ctrl_null=True) == (0, 135, 1920, 810)
    results.append("h1_vdf_osd HDMI/LCD/OG/NULL checks: PASS")

    # --- 3. Hook 2a + Hook 2b (VDF_chunk17_layout: save panel_type + pillarbox before vtable+0x404) ---
    def call_h2_pair(img: bytes, panel_type: int, rect_in, drv_mode: int):
        mu = _setup_arm32(img)
        _write_ctrl_drv(mu, drv_mode)
        sp = 0x20020000
        vdf_obj, vtable = 0x20100000, 0x20110000
        panel_mask = 0x40
        mu.mem_write(vdf_obj, struct.pack("<I", vtable))
        mu.mem_write(vtable + 0x404, struct.pack("<I", 0xCAFEBABE))
        mu.mem_write(sp + 0x20, struct.pack("<4H", *rect_in))
        mu.mem_write(sp + 0x28, struct.pack("<I", 0xDEAD0000))  # dirty padding before H2a

        def hook_pt(uc, addr, _sz, _):
            if addr == FN_GET_PANEL_TYPE:
                assert uc.reg_read(R.UC_ARM_REG_R0) == panel_mask and uc.reg_read(R.UC_ARM_REG_R1) == vdf_obj
                uc.reg_write(R.UC_ARM_REG_R0, panel_type)
                uc.reg_write(R.UC_ARM_REG_PC, uc.reg_read(R.UC_ARM_REG_LR))

        mu.hook_add(UC_HOOK_CODE, hook_pt, begin=FN_GET_PANEL_TYPE, end=FN_GET_PANEL_TYPE + 2)
        # Step A: run 0x62806c..0x628076 (calls H2a, saves panel_type into [sp+0x28])
        mu.reg_write(R.UC_ARM_REG_SP, sp)
        mu.reg_write(R.UC_ARM_REG_R4, vdf_obj)
        mu.reg_write(R.UC_ARM_REG_R6, panel_mask)
        mu.emu_start(0x62806C | 1, 0x628076)
        assert mu.reg_read(R.UC_ARM_REG_R5) == panel_type
        assert struct.unpack("<I", mu.mem_read(sp + 0x28, 4))[0] == panel_type

        # Step B: clobber r5/r6 as chunk 0x17 loop does, load r0=[r4], run 0x62818c..0x628194
        mu.reg_write(R.UC_ARM_REG_R5, 0x12345678)
        mu.reg_write(R.UC_ARM_REG_R6, 0x12345678)
        mu.reg_write(R.UC_ARM_REG_R0, vtable)
        mu.emu_start(H2B_VA | 1, 0x628194)
        assert mu.reg_read(R.UC_ARM_REG_R2) == 0xCAFEBABE
        assert mu.reg_read(R.UC_ARM_REG_R1) == sp + 0x20
        assert mu.reg_read(R.UC_ARM_REG_R0) == vdf_obj
        return struct.unpack("<4H", mu.mem_read(sp + 0x20, 8))

    assert call_h2_pair(both_ram, 2, (0, 0, 1920, 1080), 0x100) == (150, 0, 1620, 1080)
    assert call_h2_pair(both_ram, 2, (0, 135, 1920, 810), 0x100) == (354, 135, 1212, 810)
    assert call_h2_pair(both_ram, 1, (0, 0, 720, 480), 0x8C0) == (0, 0, 720, 480)
    assert call_h2_pair(pro_only_ram, 2, (0, 0, 1920, 1080), 0x08C0) == (150, 0, 1620, 1080)
    assert call_h2_pair(pro_only_ram, 2, (0, 0, 1920, 1080), 0x0880) == (150, 0, 1620, 1080)
    assert call_h2_pair(pro_only_ram, 2, (0, 0, 1920, 1080), 0x0100) == (0, 0, 1920, 1080)
    results.append("h2_save_panel + h2_chunk17_osd HDMI/LCD/OG/vtable checks: PASS")

    # --- 4. Full putback bit-exact restoration check ---
    _putback_rows(both_buf, commit_rows)
    _putback_rows(both_buf, cave_rows)
    _putback_rows(both_buf, pict_rows)
    assert bytes(both_buf) == stock_ram, "putback did not restore exact stock cpapp-b.bin"
    results.append("putback bit-exact cpapp-b.bin restoration: PASS")

    return results, {"cave_len": len(cave), "syms": {k: hex(v) for k, v in syms.items()}}


def main():
    p = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("A7IV_CPAPP_B", "")
    if not p:
        raise SystemExit("Pass /path/to/cpapp-b.bin or set A7IV_CPAPP_B")
    cp = Path(p).read_bytes()
    lines, info = run_all_tests(cp)
    for line in lines:
        print("OK:", line)
    print(f"hdmi32_pro cave: {info['cave_len']} B at {CAVE:#x}..{CAVE + info['cave_len']:#x}, syms={info['syms']}")


if __name__ == "__main__":
    main()
