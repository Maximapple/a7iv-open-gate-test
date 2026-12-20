#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Maximapple
"""Generate lensaf_a7iv_v1 design JSON, WORDS_H header, and level 16/17 .so helpers for ILCE-7M4 6.02.

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
Volatile DMA RAM only (cp_Mount_IsModelIdFiltered returns 0). Zero flash writes.
Reference: xcsilent/a7iv-video-extensions commit ad4f4d63 (feature=lens-af).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
HELPER_DIR = ROOT / "windows/tools/camera_tests/CT6_memory_read_check/helper"
DESIGN_OUT = ROOT / "windows/tools/modding/designs/lensaf_a7iv_v1.json"
CONTRIB_DESIGN_OUT = HERE / "lensaf_a7iv_v1.json"
HEADER_OUT = HERE / "expected_words_lensaf_a7iv_v1.h"

BASE = 0x108000
EXPECTED_CPAPP_SHA256 = "7b9b137d696e5972d20db7f9119076172ed8e0730805d7f0b4c31b87689e2c2b"

SITES_SPEC = [
    (0x00997618, "43f27470", "00207047",
     '0x997618: movw r0, #lo16(flag) (43f27470) -> movs r0, #0; bx lr (00207047); cp_Mount_IsModelIdFiltered always returns 0'),
]

GUARDS_SPEC = [
    (0x00997608, 16, "022a88bf0123184000e0012008707047", '16B guard: classifier tail before getter entry (cl_off=8)'),
    (0x0099761C, 8, "c0f24f1000787047", '8B guard: getter tail (movt/ldrb/bx lr) (cl_off=28)'),
    (0x009975D6, 8, "43f274710022c0f2", '8B guard: classifier entry (movw/movs/movt) (cl_off=22)'),
]

CLASSIFIER_VA = "0x9975d6"
GETTER_VA = "0x997618"
FLAG_VA = "0x14f3774"
CONFIG_VA = "0x104c747"
GETTER_CALLER_COUNT = 12
CLASSIFIER_CALLER_COUNT = 2


def verify_layout_and_binary(cp_path: Path | None) -> None:
    covered = set()
    for addr, old_hex, new_hex, _ in SITES_SPEC:
        assert addr % 4 == 0, f"unaligned site {addr:#x}"
        assert (addr & 63) <= 60, f"site crosses cache line: {addr:#x}"
        assert len(old_hex) == 8 and len(new_hex) == 8 and old_hex != new_hex
        for b in range(addr, addr + 4):
            assert b not in covered
            covered.add(b)
    for addr, ln, exp_hex, _ in GUARDS_SPEC:
        assert len(exp_hex) == ln * 2 and 1 <= ln <= 16
        assert (addr & 63) + ln <= 64, f"guard crosses cache line: {addr:#x} len={ln}"
        for b in range(addr, addr + ln):
            assert b not in covered, f"guard overlaps site at {b:#x}"

    if cp_path is None:
        return
    raw = cp_path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    if sha != EXPECTED_CPAPP_SHA256:
        raise SystemExit(f"cpapp-b.bin SHA-256 mismatch: got {sha}, expected {EXPECTED_CPAPP_SHA256}")
    for addr, old_hex, _, _ in SITES_SPEC:
        got = raw[addr - BASE:addr - BASE + 4].hex()
        if got != old_hex:
            raise SystemExit(f"Site mismatch at {addr:#x}: got {got}, expected {old_hex}")
    for addr, ln, exp_hex, note in GUARDS_SPEC:
        got = raw[addr - BASE:addr - BASE + ln].hex()
        if got != exp_hex:
            raise SystemExit(f"Guard mismatch at {addr:#x} ({note}): got {got}, expected {exp_hex}")


def hx4(b: bytes) -> str:
    return ", ".join(f"0x{x:02x}" for x in b)


def hx16(b: bytes) -> str:
    padded = list(b) + [0] * (16 - len(b))
    return ", ".join(f"0x{x:02x}" for x in padded)


def write_outputs() -> None:
    design = {
        "schema_version": 1,
        "design": "lensaf_a7iv_v1",
        "build": "a7iv_602",
        "camera": "ILCE-7M4, firmware 6.02",
        "title": "Third-party E-mount lens model-ID filter bypass (cp_Mount_IsModelIdFiltered returns 0; volatile DMA RAM only)",
        "kind": "ram_words",
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical hardware",
        "artifact": "cpapp-b.bin, RAM only (load base 0x108000)",
        "cpapp_sha256": EXPECTED_CPAPP_SHA256,
        "persistent_writes": False,
        "reference": "xcsilent/a7iv-video-extensions@ad4f4d63 (feature=lens-af)",
        "sites": [
            {
                "ram_address": f"0x{addr:x}",
                "file_off": f"0x{addr - BASE:x}",
                "len": 4,
                "old": old_hex,
                "new": new_hex,
                "note": note,
            }
            for addr, old_hex, new_hex, note in SITES_SPEC
        ],
        "guards": [
            {
                "ram_address": f"0x{addr:x}",
                "file_off": f"0x{addr - BASE:x}",
                "len": ln,
                "bytes": exp_hex,
                "note": note,
            }
            for addr, ln, exp_hex, note in GUARDS_SPEC
        ],
        "summary": {
            "sites": len(SITES_SPEC),
            "bytes": len(SITES_SPEC) * 4,
            "patch_mode": "entry",
            "classifier_va": CLASSIFIER_VA,
            "getter_va": GETTER_VA,
            "flag_va": FLAG_VA,
            "config_va": CONFIG_VA,
            "getter_callers": GETTER_CALLER_COUNT,
            "classifier_callers": CLASSIFIER_CALLER_COUNT,
        },
    }
    txt = json.dumps(design, indent=1) + "\n"
    DESIGN_OUT.write_text(txt, encoding="utf8")
    CONTRIB_DESIGN_OUT.write_text(txt, encoding="utf8")

    lines = [
        "/* Generated by contrib/a7iv/lensaf/gen_lensaf_a7iv.py. Do not edit. */",
        f"/* cpapp-b.bin {EXPECTED_CPAPP_SHA256[:16]}... (ILCE-7M4, firmware 6.02, load base 0x108000). */",
        '#define WORDS_DESIGN "lensaf_a7iv_v1"',
        "struct ram_word { u32 address; u8 stock[4]; u8 changed[4]; };",
        "static const struct ram_word ram_words[] = {",
    ]
    for addr, old_hex, new_hex, note in SITES_SPEC:
        lines.append(
            f"    {{ 0x{addr:x}, {{ {hx4(bytes.fromhex(old_hex))} }}, {{ {hx4(bytes.fromhex(new_hex))} }} }}, /* {note} */"
        )
    lines += [
        "};",
        "struct ram_guard { u32 address; u32 len; u8 bytes[16]; };",
        "static const struct ram_guard ram_guards[] = {",
    ]
    for addr, ln, exp_hex, note in GUARDS_SPEC:
        lines.append(
            f"    {{ 0x{addr:x}, {ln}, {{ {hx16(bytes.fromhex(exp_hex))} }} }}, /* {note} */"
        )
    lines.append("};")
    HEADER_OUT.write_text("\n".join(lines) + "\n", encoding="ascii")


def compile_libs(readcheck_c: Path, sen_so: Path) -> None:
    HELPER_DIR.mkdir(parents=True, exist_ok=True)
    base_flags = [
        sys.executable, "-m", "ziglang", "cc", "-target", "aarch64-linux-gnu",
        "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
        "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-builtin",
        "-fno-asynchronous-unwind-tables", "-Wl,-soname,libJit.so",
        "-Wl,--no-undefined", "-Wl,-z,now", "-g0", "-s", "-Wl,-z,max-page-size=4096",
    ]
    for lvl in (16, 17):
        out_so = HELPER_DIR / f"libJit_level{lvl}_lensaf_a7iv_v1.so"
        subprocess.run(
            base_flags + [
                f"-DLEVEL={lvl}",
                '-DWORDS_H="expected_words_lensaf_a7iv_v1.h"',
                "-I", str(HERE),
                str(readcheck_c),
                str(sen_so),
                "-o", str(out_so),
            ],
            check=True,
        )
        sha = hashlib.sha256(out_so.read_bytes()).hexdigest()
        print(f"{sha} {out_so.stat().st_size} {out_so.name}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Build lensaf_a7iv_v1 design JSON, WORDS_H header, and .so helpers.")
    ap.add_argument("--cpapp", type=Path, default=None, help="Optional unpacked ILCE-7M4 6.02 cpapp-b.bin path")
    ap.add_argument("--sencore", type=Path, default=None, help="Path to unpacked libsencore.so when compiling")
    ap.add_argument("--readcheck", type=Path, default=None, help="Path to readcheck.c when compiling")
    ap.add_argument("--compile", action="store_true", help="Compile level 16/17 .so helpers")
    args = ap.parse_args()

    cp_path = args.cpapp or (Path(os.environ["A7IV_CPAPP_B"]) if os.environ.get("A7IV_CPAPP_B") else None)
    verify_layout_and_binary(cp_path)
    write_outputs()
    print(f"Wrote {DESIGN_OUT.relative_to(ROOT)} and {HEADER_OUT.relative_to(ROOT)}")
    if args.compile:
        default_rc = ROOT / "windows/tools/camera_tests/CT6_memory_read_check/helper/readcheck.c"
        rc = args.readcheck or (Path(os.environ["A7IV_READCHECK_C"]) if os.environ.get("A7IV_READCHECK_C") else default_rc)
        sen = args.sencore or (Path(os.environ["A7IV_LIBSENCORE"]) if os.environ.get("A7IV_LIBSENCORE") else None)
        if not sen or not sen.is_file():
            raise SystemExit("Pass --sencore /path/to/libsencore.so (or set A7IV_LIBSENCORE) when compiling")
        compile_libs(rc, sen)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
