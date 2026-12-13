# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
"""Designs user3dlut_cp_cave_a7iv_v1 and user3dlut_cp_hooks_a7iv_v1 (A7 IV 6.02).

OFFLINE-EMULATED ONLY — NOT YET TESTED ON PHYSICAL HARDWARE.

100% volatile RAM-only CP VFX MLUT engine written via CT6 WORDS_H (levels 16/17):
  1. user3dlut_cp_cave_a7iv_v1: packs a7iv_vfx_mlut.c + a7iv_vfx_mlut_hooks.S into verified
     4-byte-aligned isolated zero-xref/zero-branch dead Thumb functions strictly inside
     cpapp-b.bin's executable XN=0 range [0x128000..0xb11000), clear of ddxbase (0xb10f40+),
     hdmi32 (0xb10e60+), and ibisroll (0x9b5xxx).
  2. user3dlut_cp_hooks_a7iv_v1: writes the 9 single-word 4-byte-aligned ROM hook branches
     (0x0A94A0C, 0x0A94A34, 0x0A94A58, 0x0A94A80, 0x0A94AA4, 0x0A95200, 0x0A97E74,
      0x0A97EA0, 0x0A64B04) AFTER cave is written, and puts hooks back FIRST on level 17.
"""
from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
DESIGNS_DIR = ROOT / "windows/tools/modding/designs"

CP_SHA = "7b9b137d696e5972d20db7f9119076172ed8e0730805d7f0b4c31b87689e2c2b"
CP_BASE = 0x108000
END_CODE = 0xB11000

NAME_CAVE = "user3dlut_cp_cave_a7iv_v1"
NAME_HOOKS = "user3dlut_cp_hooks_a7iv_v1"

# 9 verified 4-byte-aligned hook locations in cpapp-b.bin
HOOK_SPECS = (
    (0x0A94A0C, "k60_mlut_pre",                    False, "ddl_VfxSetMlutPre entry -> b.w k60_mlut_pre"),
    (0x0A94A34, "k60_mlut_lookname_skip_push",     False, "ddl_VfxSetMlutLookname +2 (mod4=0) -> skip-push trampoline"),
    (0x0A94A58, "k60_mlut_ei_gain",                False, "ddl_VfxSetMlutEiGain entry -> b.w k60_mlut_ei_gain"),
    (0x0A94A80, "k60_mlut_user_lut_skip_push",     False, "ddl_VfxSetMlutUserLut +2 (mod4=0) -> skip-push trampoline"),
    (0x0A94AA4, "k60_mlut_off",                    False, "ddl_VfxSetMlutOff entry -> b.w k60_mlut_off"),
    (0x0A95200, "k60_mlut_frame_bridge",           True,  "sub_A95144 bl sub_A95030 (mod4=0) -> bl frame_bridge"),
    (0x0A97E74, "k60_mlut_preserve_entry_bridge",  False, "sub_A97E74 entry (mod4=0) -> b.w preserve_entry_bridge"),
    (0x0A97EA0, "k60_mlut_preserve_e8e_bridge",    True,  "sub_A97E8E bl sub_A939E0 (mod4=0) -> bl preserve_e8e_bridge"),
    (0x0A64B04, "k60_mlut_uipc_bridge",            False, "sub_A64B04 entry (mod4=0) -> b.w uipc_bridge"),
)

# Forbidden ranges (other CP mods)
FORBIDDEN = (
    (0x007D9E00, 0x007DA000),  # ddxbase
    (0x009B5400, 0x009B6100),  # ibisroll
    (0x00B10E00, 0x00B11000),  # hdmi32 / ddxbase
)


def thumb_branch(va: int, target: int, link: bool = False) -> bytes:
    disp = (target & ~1) - (va + 4)
    if disp & 1 or not -(1 << 24) <= disp < (1 << 24):
        raise ValueError(f"unencodable Thumb branch: {va:#x} -> {target:#x}")
    imm = disp & 0x1FFFFFF
    s, i1, i2 = (imm >> 24) & 1, (imm >> 23) & 1, (imm >> 22) & 1
    j1, j2 = 1 ^ i1 ^ s, 1 ^ i2 ^ s
    hw1 = 0xF000 | (s << 10) | ((imm >> 12) & 0x3FF)
    hw2 = (0xD000 if link else 0x9000) | (j1 << 13) | (j2 << 11) | ((imm >> 1) & 0x7FF)
    return struct.pack("<HH", hw1, hw2)


def find_isolated_slots(cp: bytes) -> list[tuple[int, int, int]]:
    """Find 4-byte-aligned isolated Thumb dead functions in [0x128000..0xb11000)."""
    n_code = min(len(cp), END_CODE - CP_BASE)
    words = set(struct.unpack_from(f"<{len(cp) // 4}I", cp, 0))
    mov_targets = set()
    edges: list[tuple[int, int]] = []
    recent_movw: dict[int, tuple[int, int]] = {}

    for off in range(0, n_code - 4, 2):
        va = CP_BASE + off
        hw1 = cp[off] | (cp[off + 1] << 8)
        if (hw1 & 0xF800) == 0xF000:
            hw2 = cp[off + 2] | (cp[off + 3] << 8)
            if (hw2 & 0x8000) == 0:
                if (hw1 & 0xFBF0) == 0xF240:
                    rd = (hw2 >> 8) & 0xF
                    imm = ((hw1 & 0xF) << 12) | (((hw1 >> 10) & 1) << 11) | (((hw2 >> 12) & 7) << 8) | (hw2 & 0xFF)
                    recent_movw[rd] = (off, imm)
                elif (hw1 & 0xFBF0) == 0xF2C0:
                    rd = (hw2 >> 8) & 0xF
                    if rd in recent_movw and off - recent_movw[rd][0] <= 16:
                        imm_hi = ((hw1 & 0xF) << 12) | (((hw1 >> 10) & 1) << 11) | (((hw2 >> 12) & 7) << 8) | (hw2 & 0xFF)
                        mov_targets.add(((imm_hi << 16) | recent_movw[rd][1]) & ~1)
            elif (hw2 & 0xD000) == 0x8000:
                s = (hw1 >> 10) & 1; j1 = (hw2 >> 13) & 1; j2 = (hw2 >> 11) & 1
                imm = (s << 20) | (j2 << 19) | (j1 << 18) | ((hw1 & 0x3F) << 12) | ((hw2 & 0x7FF) << 1)
                if s: imm |= ~0x1FFFFF
                edges.append((va, (va + 4 + imm) & ~1))
            elif (hw2 & 0xD000) in (0x9000, 0xD000):
                s = (hw1 >> 10) & 1; j1 = (hw2 >> 13) & 1; j2 = (hw2 >> 11) & 1
                i1 = ~(j1 ^ s) & 1; i2 = ~(j2 ^ s) & 1
                imm = (s << 24) | (i1 << 23) | (i2 << 22) | ((hw1 & 0x3FF) << 12) | ((hw2 & 0x7FF) << 1)
                if s: imm |= ~0x1FFFFFF
                edges.append((va, (va + 4 + imm) & ~1))
        elif (hw1 & 0xF000) == 0xD000 and (hw1 & 0x0F00) < 0x0E00:
            imm8 = hw1 & 0xFF
            if imm8 & 0x80: imm8 -= 256
            edges.append((va, va + 4 + (imm8 << 1)))
        elif (hw1 & 0xF800) == 0xE000:
            imm11 = hw1 & 0x7FF
            if imm11 & 0x400: imm11 -= 2048
            edges.append((va, va + 4 + (imm11 << 1)))
        elif (hw1 & 0xF500) in (0xB100, 0xB900):
            i = (hw1 >> 9) & 1; imm5 = (hw1 >> 3) & 0x1F
            edges.append((va, va + 4 + ((i << 6) | (imm5 << 1))))

    for off in range(0, n_code - 4, 4):
        va = CP_BASE + off
        w = struct.unpack_from("<I", cp, off)[0]
        if (w & 0x0E000000) == 0x0A000000 and (w >> 28) != 0xF:
            imm24 = w & 0xFFFFFF
            if imm24 & 0x800000: imm24 -= 0x1000000
            edges.append((va, (va + 8 + (imm24 << 2)) & ~3))

    sorted_tgts = sorted(edges, key=lambda x: x[1])
    tgt_vas = [x[1] for x in sorted_tgts]

    def has_ext_branch(a: int, b: int) -> bool:
        idx = bisect.bisect_left(tgt_vas, a)
        while idx < len(tgt_vas) and tgt_vas[idx] < b:
            src = sorted_tgts[idx][0]
            if not (a <= src < b):
                return True
            idx += 1
        return False

    prologues = []
    for off in range(0x128000 - CP_BASE, n_code - 4, 2):
        hw1 = cp[off] | (cp[off + 1] << 8)
        if (hw1 & 0xFF00) == 0xB500:
            prologues.append((CP_BASE + off, "T"))
        elif hw1 == 0xE92D:
            hw2 = cp[off + 2] | (cp[off + 3] << 8)
            if (hw2 & 0x4000) and not (off % 4 == 0 and (struct.unpack_from("<I", cp, off)[0] & 0xFFFF0000) == 0xE92D0000):
                prologues.append((CP_BASE + off, "T"))
        if off % 4 == 0:
            w = struct.unpack_from("<I", cp, off)[0]
            if (w & 0xFFFF0000) == 0xE92D4000 or (w & 0xFFFF4000) == 0xE92D4000:
                prologues.append((CP_BASE + off, "A"))

    slots = []
    for idx in range(len(prologues) - 1):
        a, _ = prologues[idx]
        b, _ = prologues[idx + 1]
        if b - a < 24 or b - a > 4096:
            continue
        if any(not (b <= fa or a >= fb) for fa, fb in FORBIDDEN):
            continue
        if any((x in words or (x | 1) in words or x in mov_targets) for x in range(a, b, 2)):
            continue
        if has_ext_branch(a, b):
            continue
        aa = (a + 3) & ~3
        bb = b & ~3
        if bb - aa >= 20:
            slots.append((bb - aa, aa, bb))
    slots.sort(reverse=True)
    return slots


def compile_and_pack(cp: bytes) -> tuple[list[tuple[int, bytes, str]], dict[str, int]]:
    slots = find_isolated_slots(cp)
    zig = [sys.executable, "-m", "ziglang"]
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        o1 = tdp / "vfx_mlut.o"
        o2 = tdp / "vfx_mlut_hooks.o"
        elf_p = tdp / "vfx_mlut.elf"
        ld_p = tdp / "vfx_mlut.ld"
        subprocess.run(
            zig + [
                "cc", "-target", "thumb-freestanding-eabi", "-mcpu=cortex_a9", "-mfloat-abi=soft", "-Oz",
                "-ffunction-sections", "-fdata-sections", "-ffreestanding", "-fno-stack-protector",
                "-fno-jump-tables", "-Wall", "-Wextra", "-Werror", "-c",
                str(HERE / "a7iv_vfx_mlut.c"), "-o", str(o1),
            ],
            check=True,
        )
        subprocess.run(
            zig + [
                "cc", "-target", "thumb-freestanding-eabi", "-mcpu=cortex_a9", "-mfloat-abi=soft", "-c",
                str(HERE / "a7iv_vfx_mlut_hooks.S"), "-o", str(o2),
            ],
            check=True,
        )

        # Gather all .text.* and .rodata* sections
        secs: list[tuple[int, int, str]] = []
        for op in (o1, o2):
            with op.open("rb") as f:
                ef = ELFFile(f)
                for s in ef.iter_sections():
                    if (s.name.startswith(".text.") or s.name.startswith(".rodata")) and s["sh_size"] > 0:
                        secs.append((s["sh_size"], max(4, s["sh_addralign"]), s.name))
        secs.sort(key=lambda x: (-x[0], -x[1], x[2]))

        # Multi-item best-fit bin-pack into 4-byte-aligned slots
        cursors = [[aa, bb] for _sz, aa, bb in slots]
        placed: list[tuple[str, int, int, int]] = []  # (sec_name, va, sz, align)
        for sz, align, sname in secs:
            best = None
            for st in cursors:
                aligned = (st[0] + align - 1) & ~(align - 1)
                end = (aligned + sz + 3) & ~3
                if end <= st[1]:
                    rem = st[1] - end
                    if best is None or rem < best[0]:
                        best = (rem, st, aligned, end)
            if best is None:
                raise RuntimeError(f"No CP slot big enough for {sname} ({sz} B, align={align})")
            _rem, st, aligned, end = best
            placed.append((sname, aligned, sz, align))
            st[0] = end

        placed.sort(key=lambda x: x[1])
        sec_lines = []
        for idx, (sname, va, sz, _align) in enumerate(placed):
            out_name = f".pack_{idx}"
            sec_lines.append(f"  {out_name} {va:#x} : {{ *({sname}) }}")
            sec_lines.append(f"  ASSERT(SIZEOF({out_name}) == {sz:#x}, \"{sname} size mismatch\")")

        ld_p.write_text(
            "rom_sub_A97E78 = 0x00A97E78;\n"
            "rom_sub_A939E0 = 0x00A939E0;\n"
            "rom_sub_A64B08 = 0x00A64B08;\n"
            "SECTIONS {\n"
            + "\n".join(sec_lines)
            + "\n  /DISCARD/ : { *(.comment*) *(.note*) *(.ARM.attributes*) *(.ARM.exidx*) *(.ARM.extab*) *(.data*) *(.bss*) }\n"
            "}\n",
            encoding="ascii",
        )
        subprocess.run(zig + ["ld.lld", "-n", "-T", str(ld_p), str(o1), str(o2), "-o", str(elf_p)], check=True)

        chunks: list[tuple[int, bytes, str]] = []
        with elf_p.open("rb") as f:
            ef = ELFFile(f)
            for s in ef.iter_sections():
                if s.name.startswith(".pack_"):
                    idx = int(s.name.split("_")[1])
                    sname = placed[idx][0]
                    data = s.data()
                    pad = (-len(data)) & 3
                    if pad:
                        data += b"\x00" * pad
                    chunks.append((s["sh_addr"], data, sname))
                elif s.name in (".got", ".plt", ".data", ".bss", ".ARM.veneer") and s["sh_size"] > 0:
                    raise RuntimeError(f"Unexpected linker section {s.name} size={s['sh_size']}")

            symtab = ef.get_section_by_name(".symtab")
            want = {spec[1] for spec in HOOK_SPECS} | {
                "k60_mlut_uipc_ctl", "k60_mlut_config_enable", "k60_mlut_frame_apply",
                "k60_mlut_preserve_bits", "k60_mlut_preserve_bits_sub",
            }
            syms = {s.name: s["st_value"] for s in symtab.iter_symbols() if s.name in want}
            assert set(syms) == want
        chunks.sort()
        return chunks, syms


def build_words(cp: bytes) -> tuple[list[tuple[int, bytes, bytes, str]], list[tuple[int, int, bytes, str]], list[tuple[int, bytes, bytes, str]], list[tuple[int, int, bytes, str]], dict]:
    assert hashlib.sha256(cp).hexdigest() == CP_SHA
    chunks, syms = compile_and_pack(cp)

    cave_words: list[tuple[int, bytes, bytes, str]] = []
    cave_guards: list[tuple[int, int, bytes, str]] = []
    for va, data, sname in chunks:
        assert va % 4 == 0 and len(data) % 4 == 0
        assert 0x128000 <= va and va + len(data) <= END_CODE
        for off in range(0, len(data), 4):
            wva = va + off
            old = cp[wva - CP_BASE:wva - CP_BASE + 4]
            new = data[off:off + 4]
            cave_words.append((wva, old, new, f"{sname}+{off:#x}"))

    # Add boundary guards strictly outside all packed chunks
    chunk_ranges = [(va, va + len(data)) for va, data, _ in chunks]
    for va, _data, sname in chunks[:16]:
        g_va = va - 4
        if not any(a <= g_va < b for a, b in chunk_ranges):
            cave_guards.append((g_va, 4, cp[g_va - CP_BASE:g_va - CP_BASE + 4], f"guard before {sname}"))
            if len(cave_guards) >= 8:
                break

    hook_words: list[tuple[int, bytes, bytes, str]] = []
    hook_guards: list[tuple[int, int, bytes, str]] = []
    for va, sym_name, link, note in HOOK_SPECS:
        assert va % 4 == 0
        old = cp[va - CP_BASE:va - CP_BASE + 4]
        new = thumb_branch(va, syms[sym_name], link=link)
        hook_words.append((va, old, new, note))
        hook_guards.append((va - 4, 4, cp[va - CP_BASE - 4:va - CP_BASE], f"pre-guard for {va:#x}"))
        hook_guards.append((va + 4, 4, cp[va - CP_BASE + 4:va - CP_BASE + 8], f"post-guard for {va:#x}"))

    info = {
        "cave_words": len(cave_words),
        "cave_bytes": len(cave_words) * 4,
        "hook_words": len(hook_words),
        "syms": {k: hex(v) for k, v in syms.items()},
        "chunks": [{"va": hex(va), "size": len(d), "sec": n} for va, d, n in chunks],
    }
    return cave_words, cave_guards, hook_words, hook_guards, info


def hx(b: bytes) -> str:
    return ", ".join(f"0x{x:02x}" for x in b)


def emit_design(name: str, words, guards, extra_summary: dict, undo_reverse: bool) -> None:
    design = {
        "name": name,
        "camera": "ILCE-7M4",
        "firmware": "6.02",
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical hardware",
        "cpapp_sha256": CP_SHA,
        "cp_base": hex(CP_BASE),
        "sites": [
            {
                "ram_address": hex(va), "file_off": hex(va - CP_BASE),
                "old": old.hex(), "new": new.hex(), "note": note,
            }
            for va, old, new, note in words
        ],
        "guards": [
            {
                "ram_address": hex(va), "file_off": hex(va - CP_BASE),
                "len": ln, "bytes": b.hex(), "note": note,
            }
            for va, ln, b, note in guards
        ],
        "summary": extra_summary,
    }
    txt = json.dumps(design, indent=1) + "\n"
    (HERE / f"{name}.json").write_text(txt, encoding="utf8")
    (DESIGNS_DIR / f"{name}.json").write_text(txt, encoding="utf8")

    lines = [
        f"/* Auto-generated by gen_user3dlut_cp_a7iv.py for {name} (A7 IV 6.02). */",
        f'#define WORDS_DESIGN "{name}"',
    ]
    if undo_reverse:
        lines.append("#define WORDS_UNDO_REVERSE 1")
    lines += [
        "struct ram_word { u32 address; u8 stock[4]; u8 changed[4]; };",
        "static const struct ram_word ram_words[] = {",
    ]
    for va, old, new, note in words:
        lines.append(f"    {{ {va:#x}, {{ {hx(old)} }}, {{ {hx(new)} }} }}, /* {note} */")
    lines += [
        "};",
        "struct ram_guard { u32 address; u32 len; u8 bytes[16]; };",
        "static const struct ram_guard ram_guards[] = {",
    ]
    for va, ln, b, note in guards:
        padded = b + bytes(16 - len(b))
        lines.append(f"    {{ {va:#x}, {ln}, {{ {hx(padded)} }} }}, /* {note} */")
    lines.append("};")
    (HERE / f"expected_words_{name}.h").write_text("\n".join(lines) + "\n", encoding="ascii")


def compile_libs(readcheck_c: Path, sen_so: Path, name: str) -> None:
    base_flags = [
        sys.executable, "-m", "ziglang", "cc", "-target", "aarch64-linux-gnu",
        "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
        "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-builtin",
        "-fno-asynchronous-unwind-tables", "-Wl,-soname,libJit.so",
        "-Wl,--no-undefined", "-Wl,-z,now", "-g0", "-s", "-Wl,-z,max-page-size=4096",
    ]
    for lvl in (16, 17):
        out_so = CT6 / "helper" / f"libJit_level{lvl}_{name}.so"
        subprocess.run(
            base_flags + [
                f"-DLEVEL={lvl}",
                f'-DWORDS_H="expected_words_{name}.h"',
                "-I", str(HERE),
                str(readcheck_c),
                str(sen_so),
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
    ap.add_argument("--cpapp", type=Path, default=None)
    ap.add_argument("--readcheck", type=Path, default=None)
    ap.add_argument("--sencore", type=Path, default=None)
    ap.add_argument("--compile", action="store_true")
    args = ap.parse_args()

    cp_path = args.cpapp or (Path(os.environ["A7IV_CPAPP_B"]) if os.environ.get("A7IV_CPAPP_B") else None)
    if not cp_path or not cp_path.is_file():
        raise SystemExit("Pass --cpapp <path/to/cpapp-b.bin> or set A7IV_CPAPP_B")
    cp = cp_path.read_bytes()
    cw, cg, hw, hg, info = build_words(cp)
    emit_design(NAME_CAVE, cw, cg, {"chunks": info["chunks"], "syms": info["syms"]}, undo_reverse=False)
    emit_design(NAME_HOOKS, hw, hg, {"hook_count": len(hw), "syms": info["syms"]}, undo_reverse=True)
    print(f"user3dlut_cp: cave={info['cave_words']} words ({info['cave_bytes']} B in {len(info['chunks'])} slots), hooks={info['hook_words']} words")

    if args.compile:
        rc = args.readcheck or (Path(os.environ["A7IV_READCHECK_C"]) if os.environ.get("A7IV_READCHECK_C") else CT6 / "helper/readcheck.c")
        sen = args.sencore or (Path(os.environ["A7IV_LIBSENCORE"]) if os.environ.get("A7IV_LIBSENCORE") else None)
        if not rc.is_file() or not sen or not sen.is_file():
            raise SystemExit("Pass --readcheck and --sencore (or set A7IV_READCHECK_C / A7IV_LIBSENCORE)")
        compile_libs(rc, sen, NAME_CAVE)
        compile_libs(rc, sen, NAME_HOOKS)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
