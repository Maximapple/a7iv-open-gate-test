# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
"""Design user3dlut_ap_a7iv_v1 (A7 IV 6.02, OFFLINE-EMULATED ONLY — NOT YET TESTED ON PHYSICAL HARDWARE):
100% volatile RAM-only AP-side Native 17^3 User 3D-LUT unlock + UIPC bridge + tmpfs /tmp_wbshd/l storage redirect.

  python gen_user3dlut_ap_a7iv.py --appfw <appFw.so> [--compile]

Place all code/tables inside appFw.so .rela.dyn R_AARCH64_ABS64 tail cave (0x016ED200..0x016EDC90)
and existing RX/RW segments:
  - 0x016ED200..0x016ED244 (68 B): avail_lt_{2,3,19}, pp_clamp, pp_clamp4063 stubs
  - 0x016ED280..0x016EDC90 (2576 B): a7iv_ap_lut_uipc (using g_lut_isp_state at 0x08F58000)
  - 0x04B95C59 / 0x04B95C6B: redirect /usr/data/lut[/AAA] -> RAM disk tmpfs /tmp_wbshd/l[/AAA]
  - 0x0313A8E8 / 0x0313A938: mount_lut (mkdir /tmp_wbshd/l[/AAA]) & umount_lut (nop return 0)
  - 9 Menu col-19 + 33 Menu Option col-19 + PP_TABLE[12..15] + 11 HAITA relocs
  - 4 UIPC stub redirects + 8 S-Log3 ISP / PP clamp BL hooks (written LAST, restored FIRST)
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
DESIGNS_DIR = ROOT / "windows/tools/modding/designs"

A7IV_SHA = "1e1b9202eaa69198f20df03dbfdab2f103b206cc4ebcd2e7bd817e6a710018a2"
NAME = "user3dlut_ap_a7iv_v1"
RX_END = 0x050BBA57
RW_OFF = 0x050BC648
RW_VA = 0x050CC648
RW_FSZ = 0x00CECCE0

STUB_CAVE = 0x016ED1F0
UIPC_CAVE = 0x016ED280
UIPC_CAVE_MAX = 0x0E00  # up to 0x016EE080, well inside 0x016EF010
LUT_ISP_BSS_VA = 0x08F58000

STUB_SET_DISPLAY_LUT_VA = 0x35E7A60
STUB_SET_LUT_PARAM_VA   = 0x35E7A68
STUB_APPLY_LUT_VA       = 0x35E7A70
STUB_SET_USER_LUT_VA    = 0x35E7A78
PP_CLAMP_CALL_VA        = 0x35F4A60
PP_CLAMP4063_CALL_VA    = 0x35EE5B0
PP_TRACE_CALL_VA        = 0x35F4A74
CL_TRACE_CALL_VA        = 0x35F5560
ISO_TRACE_CALL_VA       = 0x35F66FC
DRO_TRACE_CALL_VA       = 0x35F7CBC
BULK4063_TRACE_VA       = 0x35EEE70
BULK4063_POST_CALL_VA   = 0x359EFB4

MENU_COL19_PATCHES = (
    ("LogShootSet_0x9b",      0x59586C0),
    ("LogShooting_0x9c",      0x590AB2A),
    ("ColorGamut_0x9d",       0x58FF05A),
    ("EmbedLutFile_0x9e",     0x5910A3A),
    ("SelectLUT_0x1f5",       0x5907342),
    ("ManageUserLUT_0x1f6",   0x5928AB0),
    ("ManageUserLUT_1_0x1f7", 0x592F002),
    ("ManageUserLUT_2_0x1f8", 0x592AE4A),
    ("DisplayLUT_0x43c",      0x5904962),
)

MENU_OPT_COL19_GROUPS = (
    ("LogShooting_opt",    0x404B470, range(0, 2)),
    ("ColorGamut_opt",     0x4032AF0, range(0, 3)),
    ("EmbedLutFile_opt",   0x4051E70, range(0, 3)),
    ("PictureProfile_opt", 0x3FEEC70, range(12, 16)),
    ("SelectLUT_opt",      0x3FD6170, range(0, 19)),
    ("DisplayLUT_opt",     0x3FD1970, range(0, 2)),
)

OFF_560C110 = 0x560C110
FN_UNAVAIL = 0x294FF0C
HAITA_PRMID_LIMITS = (
    (1438, "setting_log_shooting",     2),
    (1439, "setting_gamut",            3),
    (1440, "setting_embed_lut_file",   3),
    (1683, "setting_select_lut",      19),
    (2068, "setting_apply_lut",        2),
    (7820, "cube_file_import_req",    19),
    (8075, "setting_base_sensitivity", 3),
    (8076, "setting_pplut1_link",     19),
    (8077, "setting_pplut2_link",     19),
    (8078, "setting_pplut3_link",     19),
    (8079, "setting_pplut4_link",     19),
)

# Custom Key/Dial Set table (dword_3F1DBC8): *item_ea is menu_id; 14-byte flags at item_va + 4 + col*14
# Layout: [0..5]=Still (menu_type 8..13), [6..11]=Movie (14..19), [12..13]=Playback (20..21).
CUSTOM_KEY_MOVIE_FLAGS = bytes((0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 1, 0, 0))
CUSTOM_KEY_MOVIE_PB_FLAGS = bytes((0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 1, 1, 1))
CUSTOM_KEY_COL19_PATCHES = (
    ("DisplayLUTSwitch_0x59c", 0x3F9E5BC, 0x3F9E6CA, 0x59C, CUSTOM_KEY_MOVIE_PB_FLAGS),
    ("SelectLUT_0x1f5",        0x3F44E90, 0x3F44F9E, 0x1F5, CUSTOM_KEY_MOVIE_FLAGS),
)

PP_TABLE_VA = 0x4AB7CB0
STR_LUT_AAA_VA = 0x4B95C59
UX_LAYER_AAA_VA = 0x4B95C67  # appFw 0x1869A84 reads "AAA" from the end of STR_LUT_AAA_VA
STR_LUT_DIR_VA = 0x4B95C6B
RAM_LUT_AAA_STR_VA = STR_LUT_AAA_VA + 1  # 0x4B95C5A: right-aligned "/tmp_wbshd/l/AAA\0" preserves "AAA\0"
MOUNT_LUT_VA = 0x313A8E8
UMOUNT_LUT_VA = 0x313A938
PLT_MKDIR_VA = 0x1717FA0
STR_LUT_AAA_ADD_SITES = (
    ("snprintf_aaa_0x313a728", 0x313A728, 0x91316463, 0x91316863),
    ("snprintf_aaa_0x313a798", 0x313A798, 0x91316463, 0x91316863),
)

RAM_AAA_PREFIX = b"\x00/tmp_wbshd/l/"    # 14 B right-aligned prefix before untouched "AAA\0" at UX_LAYER_AAA_VA
RAM_DIR_BYTES = b"/tmp_wbshd/l\x00\x00"      # 14 B matching "/usr/data/lut\0"


def va2off(va: int) -> int:
    if 0 <= va < RX_END:
        return va
    if RW_VA <= va < RW_VA + RW_FSZ:
        return RW_OFF + (va - RW_VA)
    raise ValueError(f"VA not file-backed: {va:#x}")


def encode_adrp(pc: int, target: int, rd: int) -> int:
    page_delta = (target & ~0xFFF) - (pc & ~0xFFF)
    assert page_delta % 0x1000 == 0 and -(1 << 32) <= page_delta < (1 << 32)
    imm = (page_delta >> 12) & 0x1FFFFF
    return 0x90000000 | ((imm & 3) << 29) | (((imm >> 2) & 0x7FFFF) << 5) | (rd & 0x1F)


def encode_add_imm(rd: int, rn: int, imm12: int) -> int:
    assert 0 <= imm12 < 0x1000
    return 0x91000000 | (imm12 << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F)


def encode_b(pc: int, target: int) -> int:
    d = target - pc
    assert d % 4 == 0 and -(1 << 27) <= d < (1 << 27)
    return 0x14000000 | ((d >> 2) & 0x03FFFFFF)


def encode_bl(pc: int, target: int) -> int:
    d = target - pc
    assert d % 4 == 0 and -(1 << 27) <= d < (1 << 27)
    return 0x94000000 | ((d >> 2) & 0x03FFFFFF)


def encode_avail_stub(limit: int) -> bytes:
    insns = (0x7100001F | (limit << 10), 0x1A9F27E0, 0xD65F03C0)
    blob = struct.pack("<3I", *insns)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    dec = [(i.mnemonic, i.op_str) for i in md.disasm(blob, 0)]
    exp = [("cmp", f"w0, #{limit:#x}" if limit >= 10 else f"w0, #{limit}"), ("cset", "w0, lo"), ("ret", "")]
    assert dec == exp, (dec, exp)
    return blob


def encode_pp_clamp_stub(ldr_insn: int, exp_ldr: str) -> bytes:
    insns = (ldr_insn, 0x71002C1F, 0x1A8083E0, 0xD65F03C0)
    blob = struct.pack("<4I", *insns)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    dec = [(i.mnemonic, i.op_str) for i in md.disasm(blob, 0)]
    exp = [("ldr", exp_ldr), ("cmp", "w0, #0xb"), ("csel", "w0, wzr, w0, hi"), ("ret", "")]
    assert dec == exp, (dec, exp)
    return blob


def encode_mount_lut() -> bytes:
    pc, words = MOUNT_LUT_VA, []
    def emit(w: int) -> None:
        nonlocal pc
        words.append(w)
        pc += 4
    emit(0xA9BF7BFD)                                  # stp x29, x30, [sp, #-0x10]!
    emit(0x910003FD)                                  # mov x29, sp
    emit(encode_adrp(pc, STR_LUT_DIR_VA, 0))
    emit(encode_add_imm(0, 0, STR_LUT_DIR_VA & 0xFFF))
    emit(0x52803DA1)                                  # mov w1, #0x1ed
    emit(encode_bl(pc, PLT_MKDIR_VA))
    emit(encode_adrp(pc, RAM_LUT_AAA_STR_VA, 0))
    emit(encode_add_imm(0, 0, RAM_LUT_AAA_STR_VA & 0xFFF))
    emit(0x52803DA1)
    emit(encode_bl(pc, PLT_MKDIR_VA))
    emit(0x52800000)                                  # mov w0, #0
    emit(0xA8C17BFD)                                  # ldp x29, x30, [sp], #0x10
    emit(0xD65F03C0)                                  # ret
    blob = struct.pack(f"<{len(words)}I", *words)
    assert len(blob) <= 0x50
    return blob


def compile_uipc_blob() -> tuple[bytes, dict[str, int]]:
    zig = [sys.executable, "-m", "ziglang"]
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        obj_p = tdp / "ap_lut_uipc.o"
        ld_p = tdp / "ap_lut_uipc.ld"
        elf_p = tdp / "ap_lut_uipc.elf"
        subprocess.run(
            zig + [
                "cc", "-target", "aarch64-linux-gnu", "-Oz", "-fomit-frame-pointer", "-fPIE",
                "-ffreestanding", "-fno-stack-protector", "-fno-asynchronous-unwind-tables",
                "-fno-unwind-tables", "-fno-jump-tables", "-Wall", "-Wextra", "-Werror",
                "-c", str(HERE / "a7iv_ap_lut_uipc.c"), "-o", str(obj_p),
            ],
            check=True,
        )
        ld_p.write_text(
            "osal_valloc_msg_wait = 0x1718130;\n"
            "osal_snd_msg         = 0x17169c0;\n"
            "osal_free_msg        = 0x1718450;\n"
            "ap_next_seq_token    = 0x35e7de4;\n"
            "ap_uipc_trace        = 0x37279dc;\n"
            "ap_infra_exec_wait   = 0x35ed6e0;\n"
            "ap_bulk4063_detail   = 0x35ed960;\n"
            "ap_dmm62a_open       = 0x313a1b8;\n"
            "ap_send_lut_dmm      = 0x3503930;\n"
            "dword_8A8B0FC        = 0x8a8b0fc;\n"
            "dword_8A8B114        = 0x8a8b114;\n"
            "qword_8A8B100        = 0x8a8b100;\n"
            "g_shoot_mode         = 0x7fdb4b8;\n"
            "g_direct_rec         = 0x7fe28d8;\n"
            "g_still_movie_switch = 0x8002328;\n"
            "g_log_shooting       = 0x7fec770;\n"
            "g_setting_gamut      = 0x7fec798;\n"
            "g_setting_gamut2     = 0x7fec7a0;\n"
            "g_apply_lut          = 0x7fec7d8;\n"
            "g_display_lut        = 0x7ff1908;\n"
            "g_iso                = 0x7fee2d8;\n"
            "g_picture_prof       = 0x7feeac8;\n"
            "g_select_lut         = 0x7feeaf8;\n"
            "g_iso_min            = 0x802ed68;\n"
            "g_iso_max            = 0x802ee40;\n"
            "g_exist_user_lut     = 0x806a250;\n"
            "g_user_lut_gamut     = 0x806c3e8;\n"
            "g_pplut_link         = 0x806cf78;\n"
            f"g_lut_isp_state      = {LUT_ISP_BSS_VA:#x};\n"
            "SECTIONS {\n"
            f"  .blob {UIPC_CAVE:#x} : {{ *(.text*) *(.rodata*) }}\n"
            "  /DISCARD/ : { *(.comment*) *(.note*) *(.eh_frame*) *(.ARM*) *(.data*) *(.bss*) }\n"
            "}\n",
            encoding="ascii",
        )
        subprocess.run(zig + ["ld.lld", "-T", str(ld_p), str(obj_p), "-o", str(elf_p)], check=True)
        with elf_p.open("rb") as f:
            ef = ELFFile(f)
            bsec = ef.get_section_by_name(".blob")
            assert bsec["sh_addr"] == UIPC_CAVE and bsec["sh_size"] <= UIPC_CAVE_MAX
            for s in ef.iter_sections():
                if s.name in (".got", ".got.plt", ".plt", ".data", ".bss", ".rela.dyn") and s["sh_size"] > 0:
                    raise RuntimeError(f"unexpected section {s.name} size {s['sh_size']}")
            want = (
                "ap_lut_apply", "ap_lut_set_param", "ap_lut_set_user",
                "ap_pp_hook", "ap_cl_hook", "ap_iso_hook", "ap_dro_hook",
                "ap_bulk4063_hook", "ap_bulk4063_post_lut",
            )
            symtab = ef.get_section_by_name(".symtab")
            syms = {s.name: s["st_value"] for s in symtab.iter_symbols() if s.name in want}
            assert set(syms) == set(want)
            return bsec.data(), syms


def build_sites(raw: bytes) -> tuple[list[dict], dict]:
    assert hashlib.sha256(raw).hexdigest() == A7IV_SHA
    uipc_blob, syms = compile_uipc_blob()
    elf = ELFFile(io.BytesIO(raw))

    # Verify .rela.dyn ABS64 tail in STUB_CAVE..UIPC_CAVE+len(uipc_blob)
    for va in range(STUB_CAVE, UIPC_CAVE + len(uipc_blob) + 24, 24):
        r_type = struct.unpack_from("<Q", raw, va + 8)[0] & 0xFFFFFFFF
        assert r_type == 257, f"unexpected reloc at {va:#x}: {r_type}"

    sites: list[dict] = []

    def add_chunks(va: int, new_bytes: bytes, note: str, exp_old: bytes | None = None) -> None:
        off0 = va2off(va)
        old = raw[off0:off0 + len(new_bytes)]
        if exp_old is not None:
            assert old == exp_old, (note, old.hex(), exp_old.hex())
        for i in range(0, len(new_bytes), 16):
            ch = new_bytes[i:i + 16]
            co = old[i:i + 16]
            sites.append({
                "off": hex(va + i), "len": len(ch), "kind": "site", "reloc": 0,
                "stock": co.hex(), "changed": ch.hex(),
                "note": f"{note} +{i:#x}" if len(new_bytes) > 16 else note,
            })

    def add_guard(va: int, length: int, note: str) -> None:
        off0 = va2off(va)
        b = raw[off0:off0 + length]
        sites.append({
            "off": hex(va), "len": length, "kind": "guard", "reloc": 0,
            "stock": b.hex(), "changed": b.hex(), "note": note,
        })

    # 1. Guards around caves
    add_guard(STUB_CAVE - 16, 16, "guard before stub cave")
    add_guard(UIPC_CAVE + ((len(uipc_blob) + 15) & ~15), 16, "guard after uipc cave")

    # 2. Helper stubs in STUB_CAVE (68 B)
    cur = STUB_CAVE
    stub_vas = {}
    for limit in (2, 3, 19):
        b_stub = encode_avail_stub(limit)
        add_chunks(cur, b_stub, f"avail_lt_{limit} stub")
        stub_vas[limit] = cur
        cur += len(b_stub)
    pp_clamp_va = cur
    b_pp = encode_pp_clamp_stub(0xB9400400, "w0, [x0, #4]")
    add_chunks(cur, b_pp, "pp_clamp stub")
    cur += len(b_pp)
    pp_clamp4063_va = cur
    b_pp4063 = encode_pp_clamp_stub(0xB9410660, "w0, [x19, #0x104]")
    add_chunks(cur, b_pp4063, "pp_clamp4063 stub")
    cur += len(b_pp4063)
    assert cur == STUB_CAVE + 68

    # 3. a7iv_ap_lut_uipc blob at UIPC_CAVE
    add_chunks(UIPC_CAVE, uipc_blob, "a7iv_ap_lut_uipc")

    # 4. Storage redirect to RAM disk tmpfs (/tmp_wbshd/l and /tmp_wbshd/l/AAA),
    # preserving UX_LAYER_AAA_VA ("AAA\0" for 0x1869A84 ux::core::ID::genID) and updating AAA snprintf callers.
    assert len(RAM_AAA_PREFIX) == UX_LAYER_AAA_VA - STR_LUT_AAA_VA == 14
    assert RAM_LUT_AAA_STR_VA + 17 == STR_LUT_DIR_VA
    add_chunks(STR_LUT_AAA_VA, RAM_AAA_PREFIX, "STR_LUT_AAA -> right-aligned /tmp_wbshd/l/ (preserve AAA)", b"/usr/data/lut/")
    add_guard(UX_LAYER_AAA_VA, 4, "UX_LAYER_AAA_VA ('AAA\\0' untouched for 0x1869A84)")
    add_chunks(STR_LUT_DIR_VA, RAM_DIR_BYTES, "STR_LUT_DIR -> /tmp_wbshd/l", b"/usr/data/lut\x00")
    for sname, sva, old_w, new_w in STR_LUT_AAA_ADD_SITES:
        add_chunks(sva, struct.pack("<I", new_w), sname, struct.pack("<I", old_w))
    add_chunks(MOUNT_LUT_VA, encode_mount_lut(), "mount_lut -> mkdir tmpfs /tmp_wbshd/l")
    add_chunks(UMOUNT_LUT_VA, struct.pack("<2I", 0x52800000, 0xD65F03C0), "umount_lut -> return 0")

    # 5. PP_TABLE[12..15]
    add_chunks(PP_TABLE_VA + 12, b"\x01\x01\x01\x01", "PP_TABLE[12..15] enable", b"\x00\x00\x00\x00")

    # 6. Menu col 19, Menu Option col 19 & Custom Key col 19 (Display LUT Switch 0x59C Movie+PB, Select LUT 0x1F5 Movie; Still=0)
    for name, va in MENU_COL19_PATCHES:
        add_chunks(va, b"\x01\x00", f"menu col19 {name}", b"\x00\x00")
    for gname, base_va, indices in MENU_OPT_COL19_GROUPS:
        for idx in indices:
            va = base_va + idx * 0x80 + 0x6A
            add_chunks(va, b"\x01\x00", f"opt col19 {gname}[{idx}]", b"\x00\x00")
    for name, item_va, col19_va, exp_mid, flags in CUSTOM_KEY_COL19_PATCHES:
        assert col19_va == item_va + 4 + 19 * 14 and len(flags) == 14 and flags[:6] == b"\x00" * 6
        assert struct.unpack_from("<I", raw, va2off(item_va))[0] == exp_mid
        assert raw[va2off(item_va + 4):va2off(item_va + 18)] == flags
        add_chunks(col19_va, flags, f"custom key col19 {name}", b"\x00" * 14)

    # 7. HAITA relocs (seg1 RW, 8B pointer relocated by pb_lo)
    target_by_va = {OFF_560C110 + pid * 24: (pid, name, lim) for pid, name, lim in HAITA_PRMID_LIMITS}
    rela = elf.get_section_by_name(".rela.dyn")
    matched = set()
    for rel in rela.iter_relocations():
        r_off = rel["r_offset"]
        if r_off in target_by_va:
            pid, name, lim = target_by_va[r_off]
            assert rel["r_info_type"] == 1027 and rel["r_addend"] == FN_UNAVAIL
            sites.append({
                "off": hex(r_off), "len": 8, "kind": "site", "reloc": 1,
                "stock": struct.pack("<Q", FN_UNAVAIL).hex(),
                "changed": struct.pack("<Q", stub_vas[lim]).hex(),
                "note": f"HAITA prmid {pid} ({name}) < {lim}",
            })
            matched.add(r_off)
    assert len(matched) == len(target_by_va)

    # 8. Stub & Hook sites WRITTEN LAST (restored FIRST on putback)
    stub_pre = bytes.fromhex("3f0000b9c0035fd6")
    for hname, sva, dst_va in (
        ("SetDisplayLut", STUB_SET_DISPLAY_LUT_VA, syms["ap_lut_apply"]),
        ("SetLutParam",   STUB_SET_LUT_PARAM_VA,   syms["ap_lut_set_param"]),
        ("ApplyLut",      STUB_APPLY_LUT_VA,       syms["ap_lut_apply"]),
        ("SetUserLut",    STUB_SET_USER_LUT_VA,    syms["ap_lut_set_user"]),
    ):
        assert raw[sva:sva + 8] == stub_pre, hname
        add_guard(sva + 4, 4, f"{hname}+4 ret guard")
        add_chunks(sva, struct.pack("<I", encode_b(sva, dst_va)), f"hook {hname}", stub_pre[:4])

    for hname, cva, exp_hex, dst_va in (
        ("PPClamp",      PP_CLAMP_CALL_VA,      "000440b9", pp_clamp_va),
        ("PPClamp4063",  PP_CLAMP4063_CALL_VA,  "600641b9", pp_clamp4063_va),
        ("PP4056",       PP_TRACE_CALL_VA,      "dacb0494", syms["ap_pp_hook"]),
        ("CL402F",       CL_TRACE_CALL_VA,      "1fc90494", syms["ap_cl_hook"]),
        ("ISO4029",      ISO_TRACE_CALL_VA,     "b8c40494", syms["ap_iso_hook"]),
        ("DRO4010",      DRO_TRACE_CALL_VA,     "48bf0494", syms["ap_dro_hook"]),
        ("Bulk4063",     BULK4063_TRACE_VA,     "dbe20494", syms["ap_bulk4063_hook"]),
        ("Bulk4063Post", BULK4063_POST_CALL_VA, "6b3a0194", syms["ap_bulk4063_post_lut"]),
    ):
        add_chunks(cva, struct.pack("<I", encode_bl(cva, dst_va)), f"hook {hname}", bytes.fromhex(exp_hex))

    info = {
        "uipc_cave": hex(UIPC_CAVE),
        "uipc_size": len(uipc_blob),
        "uipc_end": hex(UIPC_CAVE + len(uipc_blob)),
        "syms": {k: hex(v) for k, v in syms.items()},
        "stub_vas": {str(k): hex(v) for k, v in stub_vas.items()},
        "pp_clamp_va": hex(pp_clamp_va),
        "pp_clamp4063_va": hex(pp_clamp4063_va),
    }
    return sites, info


def write_outputs(sites: list[dict], info: dict) -> None:
    def c_bytes(hx: str) -> str:
        bs = bytes.fromhex(hx) + bytes(16 - len(hx) // 2)
        return ", ".join(f"0x{b:02x}" for b in bs)

    lines = [
        f"/* Auto-generated by gen_user3dlut_ap_a7iv.py for {NAME} (A7 IV 6.02). */",
        f'#define PB_DESIGN "{NAME}"',
        '#define PB_LIB    "appFw.so"',
        f"#define PB_RX_END {RX_END:#010x}u",
        f"#define PB_N_S0   {len(sites)}u",
        "static const struct pb_site pb_s0[PB_N_S0] = {",
    ]
    for s in sites:
        k = 1 if s["kind"] == "site" else 0
        lines.append(
            f"    {{ {s['off']}u, {s['len']}u, {k}u, {s['reloc']}u, "
            f"{{ {c_bytes(s['stock'])} }}, {{ {c_bytes(s['changed'])} }} }}, /* {s['note']} */"
        )
    lines.append("};")
    (HERE / f"expected_pb_{NAME}.h").write_text("\n".join(lines) + "\n", encoding="ascii")

    design = {
        "name": NAME,
        "camera": "ILCE-7M4",
        "firmware": "6.02",
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical hardware",
        "library": "appFw.so",
        "library_sha256": A7IV_SHA,
        "ram_lut_dir": "/tmp_wbshd/l",
        "ram_lut_aaa_dir": "/tmp_wbshd/l/AAA",
        "lut_isp_bss_va": hex(LUT_ISP_BSS_VA),
        "caves": info,
        "sites": sites,
    }
    txt = json.dumps(design, indent=1) + "\n"
    (HERE / f"{NAME}.json").write_text(txt, encoding="utf8")
    (DESIGNS_DIR / f"{NAME}.json").write_text(txt, encoding="utf8")


def compile_libs() -> None:
    base_flags = [
        sys.executable, "-m", "ziglang", "cc", "-target", "aarch64-linux-gnu",
        "-std=gnu11", "-Oz", "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
        "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-builtin",
        "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
        "-Wl,-soname,libJit.so", "-Wl,--no-undefined", "-Wl,-z,now",
        "-g0", "-s", "-Wl,-z,max-page-size=4096",
    ]
    for lvl in (36, 37, 38):
        out_so = CT6 / "helper" / f"libJit_level{lvl}_{NAME}.so"
        subprocess.run(
            base_flags + [
                f"-DLEVEL={lvl}",
                f'-DPB_H="expected_pb_{NAME}.h"',
                "-I", str(HERE),
                str(HERE / "a7iv_user3dlut_ap.c"),
                "-o", str(out_so),
            ],
            check=True,
        )
        sz = out_so.stat().st_size
        assert sz <= 65520, f"{out_so.name} too large: {sz}"
        sha = hashlib.sha256(out_so.read_bytes()).hexdigest()
        print(f"{sha} {sz:6d} {out_so.name}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--appfw", type=Path, default=None)
    ap.add_argument("--compile", action="store_true")
    args = ap.parse_args()
    appfw = args.appfw or (Path(os.environ["A7IV_APPFW_SO"]) if os.environ.get("A7IV_APPFW_SO") else None)
    if not appfw or not appfw.is_file():
        raise SystemExit("Pass --appfw <path/to/appFw.so> or set A7IV_APPFW_SO")
    sites, info = build_sites(appfw.read_bytes())
    write_outputs(sites, info)
    print(f"user3dlut_ap: {len(sites)} entries, uipc={info['uipc_size']} B ({info['uipc_cave']}..{info['uipc_end']})")
    if args.compile:
        compile_libs()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
