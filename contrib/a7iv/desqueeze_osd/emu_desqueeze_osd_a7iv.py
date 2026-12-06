"""Assemble and end-to-end ARM32 Thumb-2/VFP Unicorn emulate `desqueeze_af_a7iv_v1`.

Target: Sony A7 IV (ILCE-7M4), firmware 6.02, cpapp-b.bin (load base 0x108000).
Status: OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.

Why zero .text-tail bytes & why in-place 3-step atomic gate/body/commit:
  - Startup MMU proof shows .rodata (0xba321f..0xba66eb) and 0x109000..0x128000 are XN=1
    (non-executable), leaving only 0xb10e60..0xb10f20 in the .text tail before ddxbase
    (0xb10f30..), which belongs to hdmi32_pro_a7iv_v1.
  - Instead, desqueeze_af_a7iv_v1 replaces the two single-entry rect comparison tails in-place
    inside executable .text (XN=0):
      * cpActAfWindow (0x128438):       0x12853c..0x128614 (216 B available)
      * cpActTrackingFrame (0x1297e8):  0x129934..0x129a08 (212 B available)
  - Using Sony's stock readcheck.c LEVEL=16/17 in 3 atomic steps:
      1. gate   (2 words): 0x12853c -> b.w 0x128614 (movs r0, #1), 0x129934 -> b.w 0x129a06 (movs r5, #1)
                           so both bodies become dead unreachable code cleanly.
      2. body   (in-place): writes d_hook_af + d_check_common_m1 at 0x128540..0x128614 and d_hook_trk
                           at 0x129938..0x129960 while gated off.
      3. commit (2 words): switches 0x12853c -> b.w d_hook_af (0x128540) and 0x129934 -> b.w d_hook_trk (0x129938).
    Putback reverses cleanly: commit (level 17 -> restores gate) -> body (level 17 -> restores stock
    body while gated) -> gate (level 17 -> restores 0x12853c & 0x129934 to stock).

Firmware check:
  - SetDeSqueeze / DeSqueeze strings do NOT exist in A7 IV 6.02 cpapp-b.bin (0 hits), so
    anamorphic_17_18x is N/A (A7 IV de-squeeze preview uses dsqmenu_v7 in main-processor appFw.so).

Usage:
  python emu_desqueeze_osd_a7iv.py [/path/to/cpapp-b.bin]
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

# Hook entry / exit sites in cpActAfWindow (0x128438) & cpActTrackingFrame (0x1297e8)
AF_GATE_VA = 0x0012853C    # stock: b0ee423b (vmov.f64 d3, d2)
AF_BODY_VA = 0x00128540    # 212 B available up to 0x128614
AF_BODY_END = 0x00128614   # stock: 0120 (movs r0, #1)
AF_EXIT_VA = 0x00128616    # stock: add sp, #0x18

TRK_GATE_VA = 0x00129934   # stock: 0138 0728 (subs r0, #1; cmp r0, #7)
TRK_BODY_VA = 0x00129938   # 204 B available up to 0x129a04
TRK_BODY_LIMIT = 0x00129A04
TRK_RET_TRUE = 0x00129A06  # stock: 0125 (movs r5, #1)
TRK_EXIT_VA = 0x00129A08   # stock: 2846 (mov r0, r5)

TBL_DSQ_MAP = 0x00B7C380   # [2, 1, 0, 3, 0, 3, 0, 4]
TBL_AF_RECTS = 0x00D7B560
TBL_TRK_RECTS = 0x00D7B650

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


def encode_thumb2_b_w(pc_addr: int, target: int) -> bytes:
    diff = target - (pc_addr + 4)
    assert diff % 2 == 0 and -(1 << 24) <= diff < (1 << 24), f"b.w out of range: {pc_addr:#x} -> {target:#x}"
    s = (diff >> 24) & 1
    i1 = (diff >> 23) & 1
    i2 = (diff >> 22) & 1
    j1 = (~(i1 ^ s)) & 1
    j2 = (~(i2 ^ s)) & 1
    hw1 = 0xF000 | (s << 10) | ((diff >> 12) & 0x3FF)
    hw2 = 0x9000 | (j1 << 13) | (j2 << 11) | ((diff >> 1) & 0x7FF)
    return struct.pack("<HH", hw1, hw2)


def assemble_thumb2_dual(asm_src: str, af_base: int, trk_base: int, syms: dict):
    """Assemble code split across .sec_af (af_base) and .sec_trk (trk_base) with VFPv3-D16."""
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        s_path, ld_path, elf_path = td_p / "patch.S", td_p / "patch.ld", td_p / "patch.elf"
        s_path.write_text(asm_src, encoding="ascii")
        ld_lines = [f"{k} = {v:#x};" for k, v in syms.items()]
        ld_lines.append("SECTIONS {")
        ld_lines.append(f"  . = {af_base:#x};")
        ld_lines.append("  .sec_af : { *(.sec_af*) }")
        ld_lines.append(f"  . = {trk_base:#x};")
        ld_lines.append("  .sec_trk : { *(.sec_trk*) }")
        ld_lines.append("}")
        ld_path.write_text("\n".join(ld_lines) + "\n", encoding="ascii")
        subprocess.run(
            [
                sys.executable, "-m", "ziglang", "cc",
                "-target", "arm-linux-gnueabihf", "-mthumb", "-mcpu=cortex_r7", "-mfpu=vfpv3-d16",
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

    sec_af, sec_trk, symtab, strtab_off = None, None, None, None
    for sh in shdrs:
        name = get_name(shstr_off, sh[0])
        if name == ".sec_af":
            assert sh[3] == af_base
            sec_af = elf[sh[4]:sh[4] + sh[5]]
        elif name == ".sec_trk":
            assert sh[3] == trk_base
            sec_trk = elf[sh[4]:sh[4] + sh[5]]
        elif sh[1] == 2:
            symtab = sh
        elif name == ".strtab":
            strtab_off = sh[4]
    assert sec_af is not None and sec_trk is not None and symtab is not None
    sym_map = {}
    for off in range(0, symtab[5], symtab[9]):
        st_name, st_value = struct.unpack_from("<II", elf, symtab[4] + off)
        if st_name:
            sym_map[get_name(strtab_off, st_name)] = st_value
    return sec_af, sec_trk, sym_map


def build_desqueeze_af_bodies(cp: bytes):
    rd = lambda a, n: cp[a - BASE:a - BASE + n]
    assert b"SetDeSqueeze" not in cp and b"DeSqueeze" not in cp
    assert [struct.unpack_from("<I", rd(TBL_DSQ_MAP + 4 * i, 4))[0] for i in range(8)] == [2, 1, 0, 3, 0, 3, 0, 4]
    assert struct.unpack("<d", rd(0x128628, 8))[0] == 480.0
    assert struct.unpack("<d", rd(0x128630, 8))[0] == 640.0
    assert struct.unpack("<d", rd(0x129A18, 8))[0] == 480.0
    assert struct.unpack("<d", rd(0x129A20, 8))[0] == 640.0

    # Assemble AF body (d_hook_af + d_check_common_m1) into 0x128540..<=0x128614
    # and Tracking body (d_hook_trk) into 0x129938..<=0x129960.
    asm = f"""
.syntax unified
.thumb
.fpu vfpv3-d16

.section .sec_af, "ax", %progbits
/* 0x128540: r0 = panel_idx, r1 = dsq - 1, d0 = 640.0, d1 = w/scr_w, d2 = (640/scr_w)*x, d8 = scr_h, d9 = h, d10 = y */
.global d_hook_af
.thumb_func
d_hook_af:
    mov r6, r0
    movw r2, #{TBL_AF_RECTS & 0xffff:#x}
    movt r2, #{TBL_AF_RECTS >> 16:#x}
    vmul.f64 d1, d1, d0
    vmov.f64 d0, d2
    vmov.f64 d2, d10
    vmov.f64 d3, d9
    bl d_check_common_m1
    b af_exit

/* d_check_common_m1(r6=panel_idx, r1=dsq-1, r2=table, d0=scaled_x, d1=scaled_w, d2=y, d3=h, d8=scr_h) -> r0 in {{0,1}} */
.global d_check_common_m1
.thumb_func
d_check_common_m1:
    movw r3, #480
    vmov s14, r3
    vcvt.f64.s32 d7, s14
    vdiv.f64 d7, d7, d8
    vmul.f64 d2, d7, d2
    vmul.f64 d3, d7, d3
    cmp r1, #7
    bhi 1f
    movw r3, #{TBL_DSQ_MAP & 0xffff:#x}
    movt r3, #{TBL_DSQ_MAP >> 16:#x}
    ldr r1, [r3, r1, lsl #2]
    b 2f
1:
    movs r1, #0
2:
    add.w r0, r6, r6, lsl #2
    add.w r0, r2, r0, lsl #3
    add.w r0, r0, r1, lsl #3

    vcvtr.s32.f64 s0, d0
    vcvtr.s32.f64 s2, d2
    vcvtr.s32.f64 s4, d1
    vcvtr.s32.f64 s6, d3
    vmov r1, s0                 /* x */
    vmov r2, s2                 /* y */
    vmov r3, s4                 /* w */
    vmov ip, s6                 /* h */

    cmp r6, #2
    beq.w check_hdmi

    /* EVF (0) / LCD (1): match expected x & w within +-5 (handles stock & horizontal de-squeeze 3:2..2.55:1) */
    ldrsh r4, [r0, #0]
    subs r4, r1, r4
    adds r4, r4, #5
    cmp r4, #10
    bhi.w check_2b

    ldrsh r4, [r0, #4]
    subs r4, r3, r4
    adds r4, r4, #5
    cmp r4, #10
    bhi.w check_2b

    cmn r2, #5
    blt 3f
    cmp ip, #160
    blt 3f
    add r4, r2, ip
    movw r5, #485
    cmp r4, r5
    bgt 3f
    movs r0, #1
    bx lr
3:
    movs r0, #0
    bx lr
.balign 4

.section .sec_trk, "ax", %progbits
/* 0x129938: r0 = dsq, r5 = panel_idx, d8 = scr_h, d9 = y, d10 = h, d11 = scaled_x, d13 = w/scr_w, d14 = 640.0 */
.global d_hook_trk
.thumb_func
d_hook_trk:
    mov r6, r5
    subs r1, r0, #1
    mov r0, r6
    movw r2, #{TBL_TRK_RECTS & 0xffff:#x}
    movt r2, #{TBL_TRK_RECTS >> 16:#x}
    vmov.f64 d0, d11
    vmul.f64 d1, d13, d14
    vmov.f64 d2, d9
    vmov.f64 d3, d10
    bl d_check_common_m1
    mov r5, r0
    b trk_exit

check_hdmi:
    cmn r1, #5
    blt ret_fail
    cmn r2, #5
    blt ret_fail
    cmp r3, #160
    blt ret_fail
    cmp ip, #160
    blt ret_fail
    add r4, r1, r3
    movw r5, #645
    cmp r4, r5
    bgt ret_fail
    add r4, r2, ip
    movw r5, #485
    cmp r4, r5
    ble ret_ok
    b ret_fail

check_2b:
    subs r4, r1, #60
    cmp r4, #60
    bhi ret_fail
    movw r5, #430
    subs r4, r3, r5
    cmp r4, #70
    bhi ret_fail
    add r4, r3, r1, lsl #1
    subw r4, r4, #632
    cmp r4, #16
    bhi ret_fail
    cmp r2, #100
    blt ret_fail
    cmp ip, #200
    blt ret_fail
    add r4, r2, ip
    movw r5, #380
    cmp r4, r5
    bgt ret_fail

ret_ok:
    movs r0, #1
    bx lr
ret_fail:
    movs r0, #0
    bx lr
.balign 4
"""
    sec_af, sec_trk, syms = assemble_thumb2_dual(
        asm,
        AF_BODY_VA,
        TRK_BODY_VA,
        {"af_exit": AF_EXIT_VA, "trk_exit": TRK_EXIT_VA},
    )
    assert len(sec_af) % 4 == 0 and AF_BODY_VA + len(sec_af) <= AF_BODY_END, (
        f"AF body overflow: {len(sec_af)} B ({AF_BODY_VA + len(sec_af):#x} > {AF_BODY_END:#x})"
    )
    assert len(sec_trk) % 4 == 0 and TRK_BODY_VA + len(sec_trk) <= TRK_BODY_LIMIT, (
        f"TRK body overflow: {len(sec_trk)} B ({TRK_BODY_VA + len(sec_trk):#x} > {TRK_BODY_LIMIT:#x})"
    )
    assert_disasm_full(sec_af, AF_BODY_VA)
    assert_disasm_full(sec_trk, TRK_BODY_VA)
    return sec_af, sec_trk, syms


def build_steps_words(cp: bytes):
    rd = lambda a, n: cp[a - BASE:a - BASE + n]
    sec_af, sec_trk, syms = build_desqueeze_af_bodies(cp)

    af_stock = rd(AF_GATE_VA, 4)
    assert af_stock == bytes.fromhex("b0ee423b"), af_stock.hex()
    trk_stock = rd(TRK_GATE_VA, 4)
    assert trk_stock == bytes.fromhex("01380728"), trk_stock.hex()

    af_gate_word = encode_thumb2_b_w(AF_GATE_VA, AF_BODY_END)
    trk_gate_word = encode_thumb2_b_w(TRK_GATE_VA, TRK_RET_TRUE)
    af_commit_word = encode_thumb2_b_w(AF_GATE_VA, syms["d_hook_af"] & ~1)
    trk_commit_word = encode_thumb2_b_w(TRK_GATE_VA, syms["d_hook_trk"] & ~1)

    assert_disasm_full(af_gate_word, AF_GATE_VA, [f"b.w #{AF_BODY_END:#x}"])
    assert_disasm_full(trk_gate_word, TRK_GATE_VA, [f"b.w #{TRK_RET_TRUE:#x}"])
    assert_disasm_full(af_commit_word, AF_GATE_VA, [f"b.w #{AF_BODY_VA:#x}"])
    assert_disasm_full(trk_commit_word, TRK_GATE_VA, [f"b.w #{TRK_BODY_VA:#x}"])

    gate_rows = [
        (AF_GATE_VA, af_stock, af_gate_word, f"gate cpActAfWindow 0x12853c -> b.w {AF_BODY_END:#x} (return 1 while updating body)"),
        (TRK_GATE_VA, trk_stock, trk_gate_word, f"gate cpActTrackingFrame 0x129934 -> b.w {TRK_RET_TRUE:#x} (return 1 while updating body)"),
    ]
    body_rows = []
    for off in range(0, len(sec_af), 4):
        a = AF_BODY_VA + off
        body_rows.append((a, rd(a, 4), sec_af[off:off + 4], f"desqueeze_af AF body word +{off:#x} @ {a:#x}"))
    for off in range(0, len(sec_trk), 4):
        a = TRK_BODY_VA + off
        body_rows.append((a, rd(a, 4), sec_trk[off:off + 4], f"desqueeze_af Tracking body word +{off:#x} @ {a:#x}"))
    commit_rows = [
        (AF_GATE_VA, af_gate_word, af_commit_word, f"commit cpActAfWindow 0x12853c -> b.w {AF_BODY_VA:#x}"),
        (TRK_GATE_VA, trk_gate_word, trk_commit_word, f"commit cpActTrackingFrame 0x129934 -> b.w {TRK_BODY_VA:#x}"),
    ]
    return sec_af, sec_trk, syms, gate_rows, body_rows, commit_rows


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
    # Enable VFPv3-D16 (CP10/CP11 + FPEXC.EN)
    cpacr = mu.reg_read(R.UC_ARM_REG_C1_C0_2)
    mu.reg_write(R.UC_ARM_REG_C1_C0_2, cpacr | (0xF << 20))
    mu.reg_write(R.UC_ARM_REG_FPEXC, 0x40000000)
    mu.mem_map(0x00100000, 0x01600000)
    mu.mem_write(BASE, ram_bytes)
    mu.mem_map(0x20000000, 0x00200000)
    return mu


def run_all_tests(cp: bytes):
    assert hashlib.sha256(cp).hexdigest() == CP_SHA256, "cpapp-b.bin SHA-256 mismatch"
    sec_af, sec_trk, syms, gate_rows, body_rows, commit_rows = build_steps_words(cp)

    gated_buf = bytearray(cp)
    _apply_rows(gated_buf, gate_rows)
    _apply_rows(gated_buf, body_rows)
    gated_ram = bytes(gated_buf)

    patched_buf = bytearray(gated_buf)
    _apply_rows(patched_buf, commit_rows)
    patched_ram = bytes(patched_buf)

    # Full end-to-end cpActAfWindow (0x128438) execution from function entry
    def run_af(img: bytes, panel_idx: int, dsq: int, scr_w: int, scr_h: int, rect):
        """rect = (x, y, w, h) in panel pixels."""
        x, y, w, h = rect
        mu = _setup_arm32(img)
        obj, sub_obj = 0x20100000, 0x20110000
        # 0x128448: r5 = r4 + 0x2148; 0x128524: [r4 + 0x1e58] = dsq
        mu.mem_write(obj + 0x1E58, struct.pack("<I", dsq))
        # Panel mapping in 0x128462..0x128520:
        #   panel 0 (EVF):  5b2dec=0, 5a455c=0 -> r0=0
        #   panel 1 (LCD):  5b2dec=0, 5a455c=1 -> r0=1 (with scr != 800x600 or == 800x600 handled)
        #   panel 2 (HDMI): 5b2dec=2, 5a455c=0 -> r0=2
        raw_pm, disp_flag = {0: (0, 0), 1: (0, 1), 2: (2, 0)}[panel_idx]

        def hook_stubs(uc, addr, _sz, _):
            if addr == 0x005A4152:
                uc.reg_write(R.UC_ARM_REG_R0, 0)
                uc.reg_write(R.UC_ARM_REG_PC, uc.reg_read(R.UC_ARM_REG_LR))
            elif addr == 0x005B2DEC:
                uc.reg_write(R.UC_ARM_REG_R0, raw_pm)
                uc.reg_write(R.UC_ARM_REG_PC, uc.reg_read(R.UC_ARM_REG_LR))
            elif addr == 0x005A433A:
                # r1 = [sp+4] = {top, bottom, left, right}, [r3] = scr_w, [[sp]] = scr_h
                r1 = uc.reg_read(R.UC_ARM_REG_R1)
                r3 = uc.reg_read(R.UC_ARM_REG_R3)
                sp_cur = uc.reg_read(R.UC_ARM_REG_SP)
                p_scr_h = struct.unpack("<I", uc.mem_read(sp_cur, 4))[0]
                uc.mem_write(r1, struct.pack("<4i", y, y + h, x, x + w))
                uc.mem_write(r3, struct.pack("<H", scr_w))
                uc.mem_write(p_scr_h, struct.pack("<H", scr_h))
                uc.reg_write(R.UC_ARM_REG_R0, 1)
                uc.reg_write(R.UC_ARM_REG_PC, uc.reg_read(R.UC_ARM_REG_LR))
            elif addr == 0x005A455C:
                uc.reg_write(R.UC_ARM_REG_R0, disp_flag)
                uc.reg_write(R.UC_ARM_REG_PC, uc.reg_read(R.UC_ARM_REG_LR))

        for a in (0x005A4152, 0x005B2DEC, 0x005A433A, 0x005A455C):
            mu.hook_add(UC_HOOK_CODE, hook_stubs, begin=a, end=a + 2)

        sp = 0x20020000
        stop = 0x20000100
        mu.reg_write(R.UC_ARM_REG_SP, sp)
        mu.reg_write(R.UC_ARM_REG_R0, obj)
        mu.reg_write(R.UC_ARM_REG_LR, stop)
        mu.emu_start(0x00128438 | 1, stop)
        return mu.reg_read(R.UC_ARM_REG_R0)

    # Full end-to-end cpActTrackingFrame (0x1297e8) execution from function entry
    def run_trk(img: bytes, panel_idx: int, dsq: int, scr_w: int, scr_h: int, rect):
        """Notice 0x12984a..0x12989e computes y*scr_h/480 (smmla 0x88888889 >> 8) and x*scr_w/640 (smmul 0x66666667 >> 8):
        0x5b06f6 returns normalized 640x480 coordinates (top, bottom in 0..480; left, right in 0..640)."""
        x, y, w, h = rect
        l_640 = round(x * 640 / scr_w)
        r_640 = round((x + w) * 640 / scr_w)
        t_480 = round(y * 480 / scr_h)
        b_480 = round((y + h) * 480 / scr_h)

        mu = _setup_arm32(img)
        obj = 0x20100000
        raw_pm, disp_flag = {0: (0, 0), 1: (0, 1), 2: (2, 0)}[panel_idx]

        def hook_stubs(uc, addr, _sz, _):
            if addr == 0x005B2DEC:
                uc.reg_write(R.UC_ARM_REG_R0, raw_pm)
                uc.reg_write(R.UC_ARM_REG_PC, uc.reg_read(R.UC_ARM_REG_LR))
            elif addr == 0x005B06F6:
                r1 = uc.reg_read(R.UC_ARM_REG_R1)
                # [sp+4]=t_480, [sp+8]=b_480, [sp+0xc]=l_640, [sp+0x10]=r_640
                uc.mem_write(r1, struct.pack("<4i", t_480, b_480, l_640, r_640))
                uc.reg_write(R.UC_ARM_REG_R0, 1)
                uc.reg_write(R.UC_ARM_REG_PC, uc.reg_read(R.UC_ARM_REG_LR))
            elif addr == 0x005B0702:
                r2 = uc.reg_read(R.UC_ARM_REG_R2)
                r3 = uc.reg_read(R.UC_ARM_REG_R3)
                uc.mem_write(r2, struct.pack("<H", scr_w))
                uc.mem_write(r3, struct.pack("<H", scr_h))
                uc.reg_write(R.UC_ARM_REG_PC, uc.reg_read(R.UC_ARM_REG_LR))
            elif addr == 0x005B0A18:
                uc.reg_write(R.UC_ARM_REG_R0, disp_flag)
                uc.reg_write(R.UC_ARM_REG_PC, uc.reg_read(R.UC_ARM_REG_LR))
            elif addr == 0x005B0A26:
                uc.reg_write(R.UC_ARM_REG_R0, dsq)
                uc.reg_write(R.UC_ARM_REG_PC, uc.reg_read(R.UC_ARM_REG_LR))

        for a in (0x005B2DEC, 0x005B06F6, 0x005B0702, 0x005B0A18, 0x005B0A26):
            mu.hook_add(UC_HOOK_CODE, hook_stubs, begin=a, end=a + 2)

        sp = 0x20020000
        stop = 0x20000100
        mu.reg_write(R.UC_ARM_REG_SP, sp)
        mu.reg_write(R.UC_ARM_REG_R0, obj)
        mu.reg_write(R.UC_ARM_REG_LR, stop)
        mu.emu_start(0x001297E8 | 1, stop)
        return mu.reg_read(R.UC_ARM_REG_R0)

    results = []

    # 1. Gated state (step 1 + step 2 before step 3 commit): both return 1 safely cleanly skipping body
    assert run_af(gated_ram, 2, 0, 1920, 1080, (150, 0, 1620, 1080)) == 1
    assert run_trk(gated_ram, 2, 0, 1920, 1080, (150, 0, 1620, 1080)) == 1
    results.append("gated state before commit: AF + Tracking cleanly bypass body -> 1")

    # 2. HDMI 3:2 pillarboxed (hdmi32_a7iv_v1: 1620x1080 at x=150 on 1920x1080) -> stock REJECTS (0), patched ACCEPTS (1)!
    assert run_af(cp, 2, 0, 1920, 1080, (150, 0, 1620, 1080)) == 0
    assert run_trk(cp, 2, 0, 1920, 1080, (150, 0, 1620, 1080)) == 0
    assert run_af(patched_ram, 2, 0, 1920, 1080, (150, 0, 1620, 1080)) == 1
    assert run_trk(patched_ram, 2, 0, 1920, 1080, (150, 0, 1620, 1080)) == 1
    results.append("HDMI 3:2 1620x1080 (stock 0 -> patched 1 on both AF & Tracking)")

    # 3. HDMI Info. Display = On (hdmi32_pro_a7iv_v1: 1212x810 at x=354, y=135 on 1920x1080) -> patched ACCEPTS (1)
    assert run_af(cp, 2, 0, 1920, 1080, (354, 135, 1212, 810)) == 0
    assert run_af(patched_ram, 2, 0, 1920, 1080, (354, 135, 1212, 810)) == 1
    assert run_trk(patched_ram, 2, 0, 1920, 1080, (354, 135, 1212, 810)) == 1
    results.append("HDMI OSD inset 1212x810 at (354,135) -> patched ACCEPTS (1)")

    # 4. Rear 3:2 LCD (panel 1, 720x480 / 800x600 / 640x480) under lcdfill_v2 / lcdcycle_v7 / dsqmenu_v7 (x=0, w=full, varied h)
    # Stock table at dsq=0..3: panel 1 expected is (0, 0, 640, 480) when dsq=3 (3:2) or (0, 38, 640, 404) when dsq=0 (16:9).
    for label, scr, rect, dsq in [
        ("LCD 3:2 fill (0,0,720,480) dsq=0", (720, 480), (0, 0, 720, 480), 0),
        ("LCD 2:1 (0,60,640,360) dsq=0", (640, 480), (0, 60, 640, 360), 0),
        ("LCD 2.25:1 (0,80,640,320) dsq=0", (640, 480), (0, 80, 640, 320), 0),
        ("LCD 2.39:1 (0,90,640,300) dsq=0", (640, 480), (0, 90, 640, 300), 0),
        ("LCD 2.55:1 (0,98,640,282) dsq=0", (640, 480), (0, 98, 640, 282), 0),
        ("LCD 800x600 rescaled (0,100,800,400) dsq=0", (800, 600), (0, 100, 800, 400), 0),
        ("EVF 1024x768 16:9 (0,96,1024,576) dsq=0", (1024, 768), (0, 96, 1024, 576), 0),
    ]:
        assert run_af(patched_ram, 1 if "LCD" in label else 0, dsq, *scr, rect) == 1, label
        assert run_trk(patched_ram, 1 if "LCD" in label else 0, dsq, *scr, rect) == 1, label
    results.append("LCD/EVF lcdfill/lcdcycle/dsqmenu 3:2..2.55:1 (7 cases x AF+Tracking): PASS")

    # 5. Turned-lens 2B pillarboxed rect on panel 0/1: (80, 120, 480, 240)
    assert run_af(cp, 1, 0, 640, 480, (80, 120, 480, 240)) == 0
    assert run_af(patched_ram, 1, 0, 640, 480, (80, 120, 480, 240)) == 1
    assert run_trk(patched_ram, 1, 0, 640, 480, (80, 120, 480, 240)) == 1
    results.append("check_2b pillarboxed (80,120,480,240): stock 0 -> patched 1")

    # 6. Out-of-bounds / bogus rect rejections (must return 0!)
    # Note: use real A7 IV rear LCD 720x480 (since 640x480 hits Sony's stock early-out at 0x1298f4)
    for bad_panel, bad_rect in [
        (2, (0, 0, 120, 120)),       # HDMI too small (< 160)
        (2, (400, 0, 1800, 1080)),   # HDMI x+w > 645 normalized
        (1, (0, 0, 720, 100)),       # LCD h < 160
        (1, (225, 120, 270, 240)),   # LCD narrow x=200 normalized fails check_2b
        (1, (90, 120, 540, 500)),    # LCD y+h > 485
    ]:
        sw, sh = (720, 480) if bad_panel == 1 else (1920, 1080)
        assert run_af(patched_ram, bad_panel, 0, sw, sh, bad_rect) == 0, bad_rect
        assert run_trk(patched_ram, bad_panel, 0, sw, sh, bad_rect) == 0, bad_rect
    results.append("out-of-bounds/tiny/off-center bogus rects (5 cases x AF+Tracking): REJECTED (0)")

    # 7. Putback bit-exact restoration check
    _putback_rows(patched_buf, commit_rows)
    _putback_rows(patched_buf, body_rows)
    _putback_rows(patched_buf, gate_rows)
    assert bytes(patched_buf) == bytes(cp), "putback did not restore exact stock cpapp-b.bin"
    results.append("putback (commit -> body -> gate) bit-exact cpapp-b.bin restoration: PASS")

    return results, {
        "af_len": len(sec_af),
        "trk_len": len(sec_trk),
        "syms": {k: hex(v) for k, v in syms.items()},
    }


def main():
    p = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("A7IV_CPAPP_B", "")
    if not p:
        raise SystemExit("Pass /path/to/cpapp-b.bin or set A7IV_CPAPP_B")
    cp = Path(p).read_bytes()
    lines, info = run_all_tests(cp)
    for line in lines:
        print("OK:", line)
    print(
        f"AF body: {info['af_len']} B at {AF_BODY_VA:#x}..{AF_BODY_VA + info['af_len']:#x} (limit {AF_BODY_END:#x}); "
        f"TRK body: {info['trk_len']} B at {TRK_BODY_VA:#x}..{TRK_BODY_VA + info['trk_len']:#x} (limit {TRK_BODY_LIMIT:#x})"
    )


if __name__ == "__main__":
    main()
