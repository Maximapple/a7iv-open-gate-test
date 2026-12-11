#!/usr/bin/env python3
"""Build nrmenu_a7iv_v1: freestanding v2 async PB_BLOCK, design JSON, PB_H header, and .so helpers for A7 IV 6.02.

Requires ziglang (compile freestanding AArch64 code block and level 36/37/38 helpers) and pyelftools.
OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.

Usage:
  python build_nrmenu_a7iv.py [--appfw PATH] [--compile]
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

from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
SRC = HERE / "nr_menu_a7iv.c"
PB_C = HERE / "nrmenu_pb.c"
DESIGN_OUT = ROOT / "windows/tools/modding/designs/nrmenu_a7iv_v1.json"
CONTRIB_DESIGN_OUT = HERE / "nrmenu_a7iv_v1.json"
HEADER_OUT = HERE / "expected_pb_nrmenu_a7iv_v1.h"

APPFW_SHA256 = "1e1b9202eaa69198f20df03dbfdab2f103b206cc4ebcd2e7bd817e6a710018a2"
RW_DELTA = 0x10000

# Forbidden Sony setter/commit/getter/avail targets & strings that must never appear inside PB_BLOCK:
FORBIDDEN_U32 = (0x01C4E61C, 0x01CC14E0, 0x01CD5F98, 0x01C4E45C)
FORBIDDEN_STRINGS = (b"/dev/pcidma", b"/setting/mode", b"ld.so.preload")

# seg0 (PT_LOAD[0], file_off == VA) guards:
S0_GUARDS = [
    (0x0000000, 16, bytes.fromhex("7f454c46020101030000000000000000"), "ELF64 header magic"),
    (0x3FA005C,  8, bytes.fromhex("3c00000032600002"), "Custom Key Tab 7 group[7] (gid=0x3c) header"),
    (0x3FA0068,  8, bytes.fromhex("5604000000000000"), "Custom Key Tab 7 group[7] slot 0 data_idx 0x456"),
    (0x4017FA4,  8, bytes.fromhex("0000000017080000"), "row 0 (0xcce) val 0 & setting 0x817 guard"),
    (0x4018024,  8, bytes.fromhex("0100000017080000"), "row 1 (0xccf) val 1 & setting 0x817 guard"),
    (0x40180A4,  8, bytes.fromhex("0200000017080000"), "row 2 (0xcd0) val 2 & setting 0x817 guard"),
    (0x4018124,  8, bytes.fromhex("0300000017080000"), "row 3 (0xcd1) val 3 & setting 0x817 guard"),
    (0x40181A4,  8, bytes.fromhex("0400000017080000"), "row 4 (0xcd2) val 4 & setting 0x817 guard"),
    (0x24D30E4, 16, bytes.fromhex("00e001511fdc1f71e0879f1ac0035fd6"), "2560p fn1 pre-guard (is_fhd)"),
    (0x24D3104, 16, bytes.fromhex("e10982521f00016be0879f1ac0035fd6"), "2560p fn1 post-guard (is_6k)"),
    (0x2E297E4, 16, bytes.fromhex("e3df81522080437a2000805209010054"), "2560p fn2 pre-guard"),
    (0x2E297F8,  4, bytes.fromhex("00e08152"),                         "2560p fn2 middle-guard (mov w0, #0xf00)"),
    (0x2E29800, 16, bytes.fromhex("e0079f1a00080011c0035fd660008052"), "2560p fn2 post-guard"),
]

# seg0 patches: Custom Key group[7] (gid=0x3c) slot 3 (data index 0x43f = 1087; disjoint from big6 group[0] & dsqmenu group[6])
# + rows 0xcce..0xcd2 col-19 + 2560p playback classifier
S0_PATCHES = [
    (0x3FA03BC, "00000000", "3f040000", "custom-key Tab 7 group[7] slot 3: data index 0x43f (Video NR)"),
    (0x3FA04CA, "0000", "0101", "custom-key Tab 7 group[7] slot 3: col-19 key types 8 & 9 (stills)"),
    (0x3FA04CF, "00", "01", "custom-key Tab 7 group[7] slot 3: col-19 key type 0xd (stills)"),
    (0x3FA04D0, "0000", "0101", "custom-key Tab 7 group[7] slot 3: col-19 key types 0xe & 0xf (movie)"),
    (0x3FA04D5, "00", "01", "custom-key Tab 7 group[7] slot 3: col-19 key type 0x13 (movie)"),
    (0x3FA0064, "03000000", "04000000", "custom-key Tab 7 group[7] item count 3 -> 4 (written last)"),
    (0x4017FDA, "0000", "0100", "row 0 (0xcce) +0x6a col-19 flag 0 -> 1"),
    (0x401805A, "0000", "0100", "row 1 (0xccf) +0x6a col-19 flag 0 -> 1"),
    (0x40180DA, "0000", "0100", "row 2 (0xcd0) +0x6a col-19 flag 0 -> 1"),
    (0x401815A, "0000", "0100", "row 3 (0xcd1) +0x6a col-19 flag 0 -> 1"),
    (0x40181DA, "0000", "0100", "row 4 (0xcd2) +0x6a col-19 flag 0 -> 1"),
    (0x24D30F4, "1fc02171", "00c02151", "2560p fn1: cmp w0, #0x870 -> sub w0, w0, #0x870"),
    (0x24D30F8, "e0179f1a", "1f400671", "2560p fn1: cset w0, eq -> cmp w0, #0x190"),
    (0x24D30FC, "c0035fd6", "fcffff17", "2560p fn1: ret -> b 0x24d30ec (cset w0, ls; ret)"),
    (0x24D3100, "00c42151", "00042851", "2560p fn1: sub w0, w0, #0x871 -> sub w0, w0, #0xa01"),
    (0x2E297F4, "5fc02171", "5f002871", "2560p fn2: cmp w2, #0x870 -> cmp w2, #0xa00"),
    (0x2E297FC, "2000407a", "2090407a", "2560p fn2: ccmp w1, w0, #0, eq -> ccmp w1, w0, #0, ls"),
]

# M-label slots in seg0 (kind = 2; written in RAM by label_make() on first menu open, restored to file bytes on putback)
S0_LABELS = [
    (0x4017F78, "d0631c02", "row 0 (0xcce) +0x08 (text) -> Stock NR"),
    (0x4017F80, "ce631c02", "row 0 (0xcce) +0x10 (help) -> Stock NR"),
    (0x4017FF8, "d2631c02", "row 1 (0xccf) +0x08 (text) -> NR Off"),
    (0x4018000, "ce631c02", "row 1 (0xccf) +0x10 (help) -> NR Off"),
    (0x4018078, "d4631c02", "row 2 (0xcd0) +0x08 (text) -> NR+LIM Off"),
    (0x4018080, "ce631c02", "row 2 (0xcd0) +0x10 (help) -> NR+LIM Off"),
    (0x40180F8, "d6631c02", "row 3 (0xcd1) +0x08 (text) -> 3DNR Off"),
    (0x4018100, "ce631c02", "row 3 (0xcd1) +0x10 (help) -> 3DNR Off"),
    (0x4018178, "d8631c02", "row 4 (0xcd2) +0x08 (text) -> Spatial Off"),
    (0x4018180, "ce631c02", "row 4 (0xcd2) +0x10 (help) -> Spatial Off"),
]

# seg1 (PT_LOAD[1], file_off = VA - 0x10000): leaf 0x43f (1087, VA 0x5928450)
DS_GUARDS = [
    (0x5928470, 4, bytes.fromhex("ed020000"),         "leaf 0x43f +0x20 menu page 0x2ed guard"),
    (0x59284B0, 8, bytes.fromhex("ffffffff17080000"), "leaf 0x43f +0x60 setting 0x817 guard"),
]

DS_PATCHES = [
    (0x5928468, "0100002001000020", "8200160283001602", "leaf 0x43f press/release events 0x2160082/0x2160083"),
    (0x5928474, "cf040000",         "d4000000",         "leaf 0x43f +0x24 key selector screen 0x4cf -> 0xd4"),
    (0x59284A2, "000007000000",     "010005000000",     "leaf 0x43f +0x52 col-19 flag 0 -> 1 & +0x54 row count 7 -> 5"),
]

# Callback pointers in seg1: (va, old_target_in_appfw, sym_name, note)
PTR_SPECS = [
    (0x59284C8, 0x01C4E61C, "nr_get",    "leaf 0x43f +0x78 getter"),
    (0x59284D0, 0x01CC14E0, "nr_set",    "leaf 0x43f +0x80 setter"),
    (0x59284D8, 0x01CD5F98, "nr_commit", "leaf 0x43f +0x88 commit"),
    (0x59284F8, 0x01C4E45C, "nr_avail",  "leaf 0x43f +0xa8 availability"),
    (0x5112A58, 0x01C4E494, "nr_avail",  "row 0 (0xcce) inhibit"),
    (0x5112A50, 0x01C4E4CC, "nr_avail",  "row 1 (0xccf) inhibit"),
    (0x5112A48, 0x01C4E504, "nr_avail",  "row 2 (0xcd0) inhibit"),
    (0x5112A40, 0x01C4E53C, "nr_avail",  "row 3 (0xcd1) inhibit"),
    (0x5112A38, 0x01C4E574, "nr_avail",  "row 4 (0xcd2) inhibit"),
]

# event_container (0x76142c8): remap unused donor group 1093 (0x445, col19=0) events 0x2160082 / 0x2160083 -> 1087 (0x43f)
TREES = [
    (0x76142C8, 0x2160082, 1093, 1087, "event->group: press 0x2160082 -> Video NR group 1087"),
    (0x76142C8, 0x2160083, 1093, 1087, "event->group: release 0x2160083 -> Video NR group 1087"),
]


def compile_block() -> tuple[bytes, dict[str, int]]:
    zig = [sys.executable, "-m", "ziglang"]
    lds = (
        "ENTRY(nr_get)\nSECTIONS {\n  . = 0;\n  .text : { *(.text.0hdr) *(.text*) *(.rodata*) }\n"
        "  /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) *(.data*) *(.bss*) *(.got*) }\n}\n"
    )
    cflags = [
        "-target", "aarch64-linux-gnu", "-Oz", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
        "-fPIE", "-fno-plt", "-ffixed-x18", "-mgeneral-regs-only", "-fno-asynchronous-unwind-tables",
        "-ffunction-sections", "-Wall", "-Wextra", "-Werror",
    ]

    def build_once(offs: dict[str, int]) -> tuple[bytes, dict[str, int]]:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            src = tdp / "nr_menu_a7iv.c"
            src.write_bytes(SRC.read_bytes())
            (tdp / "link.ld").write_text(lds, encoding="ascii")
            obj, elf = tdp / "m.o", tdp / "m.elf"
            defs = [
                f"-DNR_E_AVAIL={offs['nr_avail']}u",
                f"-DNR_E_GET={offs['nr_get']}u",
                f"-DNR_E_SET={offs['nr_set']}u",
                f"-DNR_E_COMMIT={offs['nr_commit']}u",
                f"-DNR_E_COND={offs['nr_cond']}u",
            ]
            subprocess.run(zig + ["cc"] + cflags + defs + ["-c", str(src), "-o", str(obj)], check=True)
            subprocess.run(
                zig + ["cc", "-target", "aarch64-linux-gnu", "-nostdlib", "-static", "-Wl,-T," + str(tdp / "link.ld"), str(obj), "-o", str(elf)],
                check=True,
            )
            ef = ELFFile(io.BytesIO(elf.read_bytes()))
            text = ef.get_section_by_name(".text")
            symtab = ef.get_section_by_name(".symtab")
            sym = {
                s.name: s["st_value"]
                for s in symtab.iter_symbols()
                if s.name in ("nr_avail", "nr_get", "nr_set", "nr_commit", "nr_cond")
            }
            return text.data(), sym

    _, s1 = build_once({k: 0 for k in ("nr_avail", "nr_get", "nr_set", "nr_commit", "nr_cond")})
    blob, sym = build_once(s1)
    assert all(sym[k] == s1[k] for k in ("nr_avail", "nr_get", "nr_set", "nr_commit", "nr_cond"))
    for fu in FORBIDDEN_U32:
        if struct.pack("<I", fu) in blob:
            raise SystemExit(f"Forbidden Sony callback 0x{fu:x} found inside compiled block")
    for fs in FORBIDDEN_STRINGS:
        if fs in blob:
            raise SystemExit(f"Forbidden string {fs!r} found inside compiled block")
    return blob, sym


def verify_disjoint_from_other_appfw_designs() -> None:
    ours = (
        [(va, va + len(bytes.fromhex(o)), hex(va)) for va, o, _, _ in S0_PATCHES]
        + [(va, va + 4, hex(va)) for va, _, _ in S0_LABELS]
        + [(va - RW_DELTA, va - RW_DELTA + len(bytes.fromhex(o)), hex(va)) for va, o, _, _ in DS_PATCHES]
        + [(va - RW_DELTA, va - RW_DELTA + 8, hex(va)) for va, *_ in PTR_SPECS]
    )
    for jf in sorted((ROOT / "windows/tools/modding/designs").glob("*.json")):
        if jf == DESIGN_OUT:
            continue
        other = json.loads(jf.read_text(encoding="utf8"))
        if other.get("target_library") != "appFw.so" and not any(
            isinstance(it, dict) and it.get("binary") == "appFw.so"
            for k in ("patches", "s0_patches", "ds_patches", "label_slots")
            for it in other.get(k, [])
        ):
            continue
        other_spans = []
        for key in ("patches", "s0_patches", "ds_patches", "label_slots"):
            for it in other.get(key, []):
                if it.get("binary", "appFw.so") != "appFw.so":
                    continue
                off = int(it["file_off"], 16)
                ln = len(bytes.fromhex(it["old"])) if isinstance(it.get("old"), str) else int(it.get("length", 4))
                other_spans.append((off, off + ln, jf.name))
        for os_, oe, ova in ours:
            for ds, de, name in other_spans:
                if os_ < de and ds < oe:
                    raise SystemExit(f"Range overlap between nrmenu {ova} and {name}")


def verify_against_appfw(appfw_path: Path | None) -> None:
    s0_patch_ranges = (
        [(va, va + len(bytes.fromhex(o)), n) for va, o, _, n in S0_PATCHES]
        + [(va, va + 4, n) for va, _, n in S0_LABELS]
    )
    for go, gl, _, gn in S0_GUARDS:
        for po, pe, pn in s0_patch_ranges:
            if go < pe and po < go + gl:
                raise SystemExit(f"seg0 guard {go:#x} ({gn}) overlaps {pn}")
    ds_patch_ranges = (
        [(va, va + len(bytes.fromhex(o)), n) for va, o, _, n in DS_PATCHES]
        + [(va, va + 8, n) for va, *_, n in PTR_SPECS]
    )
    for go, gl, _, gn in DS_GUARDS:
        for po, pe, pn in ds_patch_ranges:
            if go < pe and po < go + gl:
                raise SystemExit(f"seg1 guard {go:#x} ({gn}) overlaps {pn}")
    if appfw_path is None:
        return
    raw = appfw_path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    if sha != APPFW_SHA256:
        raise SystemExit(f"appFw.so SHA-256 mismatch: got {sha}, expected {APPFW_SHA256}")
    ef = ELFFile(io.BytesIO(raw))
    rels = {}
    for rel in ef.get_section_by_name(".rela.dyn").iter_relocations():
        if rel["r_info_type"] == 1027:
            rels[rel["r_offset"]] = rel["r_addend"]
    for off, length, expected, note in S0_GUARDS:
        if raw[off:off + length] != expected:
            raise SystemExit(f"seg0 guard mismatch at {off:#x} ({note})")
    for va, old_h, _, note in S0_PATCHES:
        ob = bytes.fromhex(old_h)
        if raw[va:va + len(ob)] != ob:
            raise SystemExit(f"seg0 site mismatch at {va:#x} ({note})")
    for va, old_h, note in S0_LABELS:
        ob = bytes.fromhex(old_h)
        if raw[va:va + 4] != ob:
            raise SystemExit(f"label mismatch at {va:#x} ({note})")
    for va, length, expected, note in DS_GUARDS:
        fo = va - RW_DELTA
        if raw[fo:fo + length] != expected:
            raise SystemExit(f"seg1 guard mismatch at {va:#x} ({note})")
    for va, old_h, _, note in DS_PATCHES:
        fo, ob = va - RW_DELTA, bytes.fromhex(old_h)
        if raw[fo:fo + len(ob)] != ob:
            raise SystemExit(f"seg1 site mismatch at {va:#x} ({note})")
    for va, old_t, _, note in PTR_SPECS:
        got = rels.get(va)
        if got != old_t:
            raise SystemExit(f"ptr reloc mismatch at {va:#x} ({note}): got {got}, expected {old_t:#x}")


def fmt16(b: bytes) -> str:
    arr = list(b) + [0] * (16 - len(b))
    return "{ " + ", ".join(f"0x{x:02x}" for x in arr) + " }"


def write_outputs(blob: bytes, sym: dict[str, int]) -> str:
    design = {
        "schema_version": 1,
        "design": "nrmenu_a7iv_v1",
        "build": "a7iv_602",
        "camera": "ILCE-7M4 (A7 IV), firmware 6.02",
        "title": "RAM-only Video NR native menu + Custom Key + 2560p playback classifier (v2 async, volatile RAM)",
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical hardware",
        "target_library": "appFw.so",
        "persistent_writes": False,
        "artifact_sha256": {
            "appFw.so": APPFW_SHA256,
        },
        "custom_key": {
            "tab": 7,
            "group_index": 7,
            "group_id": "0x3c",
            "slot": 3,
            "data_index": "0x43f",
            "disjoint_from": ["big6_v1 (group 0 slot 7)", "dsqmenu_v7 (group 6 slot 5)"],
        },
        "coprocessor_lines": {
            "nrv_line": "0x143ca40",
            "nrv_word_index": 5,
            "nrv_ram_address": "0x143ca54",
            "nrs_line": "0x1a39180",
            "nrs_word_index": 2,
            "nrs_ram_address": "0x1a39188",
            "states": [
                {"alias": "0xcce", "label": "Stock NR",    "nrv": "0x00000000", "nrs": "0x00000000"},
                {"alias": "0xccf", "label": "NR Off",      "nrv": "0x00000100", "nrs": "0x00000100"},
                {"alias": "0xcd0", "label": "NR+LIM Off",  "nrv": "0x00000100", "nrs": "0x01000100"},
                {"alias": "0xcd1", "label": "3DNR Off",    "nrv": "0x00000100", "nrs": "0x00000000"},
                {"alias": "0xcd2", "label": "Spatial Off", "nrv": "0x00000000", "nrs": "0x00000100"},
            ],
        },
        "s0_guards": [
            {"file_off": hex(off), "va": hex(off), "length": length, "bytes": exp.hex(), "note": note}
            for off, length, exp, note in S0_GUARDS
        ],
        "s0_patches": [
            {"file_off": hex(va), "va": hex(va), "old": o, "new": n, "note": note}
            for va, o, n, note in S0_PATCHES
        ],
        "label_slots": [
            {"file_off": hex(va), "va": hex(va), "old": o, "note": note}
            for va, o, note in S0_LABELS
        ],
        "ds_guards": [
            {"file_off": hex(va - RW_DELTA), "va": hex(va), "length": length, "bytes": exp.hex(), "note": note}
            for va, length, exp, note in DS_GUARDS
        ],
        "ds_patches": [
            {"file_off": hex(va - RW_DELTA), "va": hex(va), "old": o, "new": n, "note": note}
            for va, o, n, note in DS_PATCHES
        ],
        "ptrs": [
            {"file_off": hex(va - RW_DELTA), "va": hex(va), "old_target": hex(ot), "symbol": s, "block_off": hex(sym[s]), "note": note}
            for va, ot, s, note in PTR_SPECS
        ],
        "trees": [
            {"container_va": hex(c), "key": hex(k), "old_group": old_g, "new_group": new_g, "note": note}
            for c, k, old_g, new_g, note in TREES
        ],
        "block": {
            "magic": "0x41374e52",
            "bytes": len(blob),
            "sha256": hashlib.sha256(blob).hexdigest(),
            "entries": {k: hex(sym[k]) for k in ("nr_avail", "nr_get", "nr_set", "nr_commit", "nr_cond")},
            "image": blob.hex(),
        },
    }
    txt = json.dumps(design, indent=1) + "\n"
    build_id = hashlib.md5(txt.encode("utf8")).hexdigest()
    design["build_id"] = build_id
    txt = json.dumps(design, indent=1) + "\n"
    DESIGN_OUT.write_text(txt, encoding="utf8")
    CONTRIB_DESIGN_OUT.write_text(txt, encoding="utf8")

    s0_rows = [
        f"    {{ 0x{off:08x}, {length:2d}, 0, {fmt16(exp)}, {{ 0 }} }},"
        for off, length, exp, _ in S0_GUARDS
    ] + [
        f"    {{ 0x{va:08x}, {len(bytes.fromhex(o)):2d}, 1, {fmt16(bytes.fromhex(o))}, {fmt16(bytes.fromhex(n))} }},"
        for va, o, n, _ in S0_PATCHES
    ] + [
        f"    {{ 0x{va:08x},  4, 2, {fmt16(bytes.fromhex(o))}, {{ 0 }} }},"
        for va, o, _ in S0_LABELS
    ]

    ds_rows = [
        f"    {{ 0x{va:08x}, {length:2d}, 0, {fmt16(exp)}, {{ 0 }} }},"
        for va, length, exp, _ in DS_GUARDS
    ] + [
        f"    {{ 0x{va:08x}, {len(bytes.fromhex(o)):2d}, 1, {fmt16(bytes.fromhex(o))}, {fmt16(bytes.fromhex(n))} }},"
        for va, o, n, _ in DS_PATCHES
    ]
    ds_foff = [f"0x{va - RW_DELTA:08x}" for va, *_ in DS_GUARDS] + [f"0x{va - RW_DELTA:08x}" for va, *_ in DS_PATCHES]
    ptr_rows = [f"    {{ 0x{va:08x}, 0x{va - RW_DELTA:08x}, 0x{ot:08x}, 0x{sym[s]:x} }}," for va, ot, s, _ in PTR_SPECS]
    tree_rows = [f"    {{ 0x{c:08x}, 0x{k:x}, {old_g}, {new_g} }}," for c, k, old_g, new_g, _ in TREES]
    blk_rows = [
        "    " + ", ".join(f"0x{b:02x}" for b in blob[i:i + 16]) + ","
        for i in range(0, len(blob), 16)
    ]

    hdr = "\n".join([
        "/* Generated by contrib/a7iv/nrmenu/build_nrmenu_a7iv.py. Do not edit. */",
        '#define PB_DESIGN "nrmenu_a7iv_v1"',
        '#define PB_LIB    "appFw.so"',
        f'#define PB_BUILD_ID "{build_id}"',
        f"#define PB_N_S0   {len(s0_rows)}",
        f"#define PB_N_DS   {len(ds_rows)}",
        f"#define PB_N_PTR  {len(ptr_rows)}",
        f"#define PB_N_TREE {len(tree_rows)}",
        f"#define PB_BLOCK_BYTES {len(blob)}",
        "static const struct pb_site pb_s0[PB_N_S0] = {",
        *s0_rows,
        "};",
        "static const struct pb_site pb_ds[PB_N_DS] = {",
        *ds_rows,
        "};",
        "static const u32 pb_ds_foff[PB_N_DS] = { " + ", ".join(ds_foff) + " };",
        "static const struct pb_ptr pb_ptr[PB_N_PTR] = {",
        *ptr_rows,
        "};",
        "static const struct pb_treev pb_trees[PB_N_TREE] = {",
        *tree_rows,
        "};",
        "static const u8 pb_block[PB_BLOCK_BYTES] = {",
        *blk_rows,
        "};",
        "",
    ])
    HEADER_OUT.write_text(hdr, encoding="ascii")
    return build_id


def compile_libs() -> None:
    common = [
        sys.executable, "-m", "ziglang", "cc",
        "-target", "aarch64-linux-gnu", "-std=gnu11", "-O1",
        "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
        "-nostdlib", "-ffreestanding", "-fno-stack-protector",
        "-fno-builtin", "-fno-asynchronous-unwind-tables",
        "-Wl,-soname,libJit.so", "-Wl,--no-undefined", "-Wl,-z,now",
        "-g0", "-s", "-Wl,-z,max-page-size=4096",
    ]
    for lvl in (36, 37, 38):
        out_so = CT6 / "helper" / f"libJit_level{lvl}_nrmenu_a7iv_v1.so"
        subprocess.run(
            common + [
                f"-DLEVEL={lvl}",
                '-DPB_H="expected_pb_nrmenu_a7iv_v1.h"',
                "-I", str(HERE),
                str(PB_C),
                "-o", str(out_so),
            ],
            check=True,
        )
        sz = out_so.stat().st_size
        assert sz <= 65520, f"{out_so.name} exceeds 65520 B: {sz}"
        sha = hashlib.sha256(out_so.read_bytes()).hexdigest()
        print(f"{sha} {sz} {out_so.name}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Build nrmenu_a7iv_v1 design JSON, PB_H header, and .so helpers.")
    ap.add_argument("--appfw", type=Path, default=None, help="Optional unpacked A7 IV 6.02 appFw.so path")
    ap.add_argument("--compile", action="store_true", help="Compile libJit_level{36,37,38}_nrmenu_a7iv_v1.so")
    args = ap.parse_args()

    appfw_p = args.appfw or (Path(os.environ["A7IV_APPFW"]) if os.environ.get("A7IV_APPFW") else None)
    verify_disjoint_from_other_appfw_designs()
    verify_against_appfw(appfw_p)
    blob, sym = compile_block()
    build_id = write_outputs(blob, sym)
    print(f"Wrote {DESIGN_OUT.relative_to(ROOT)} and {HEADER_OUT.relative_to(ROOT)} (block={len(blob)} B, build_id={build_id})")
    if args.compile:
        compile_libs()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
