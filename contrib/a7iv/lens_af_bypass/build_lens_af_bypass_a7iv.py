#!/usr/bin/env python3
"""Generate lens_af_bypass_a7iv_v1 design JSON, WORDS_H C header, and libJit_level{16,17}_lens_af_bypass_a7iv_v1.so for A7 IV 6.02.

Bypasses Sony Erlla Method 05 (AF/telecon capability filter in cpapp-b.bin
for lens IDs with (id >> 14) > 2 and (id & 0xfff) != 0xfff) by patching
the single filter getter 0x997618 (`movw r0, #0x3774` -> `movs r0, #0; bx lr`).
0 B cave, 0 B BK4/flash writes, volatile coprocessor RAM only (cold boot restores stock).
OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.

Usage:
  python build_lens_af_bypass_a7iv.py [--cpapp PATH] [--sencore PATH] [--compile]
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
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
COMMON_C = ROOT / "contrib/a7iv/common/cp_dma_words.c"
DESIGN_OUT = ROOT / "windows/tools/modding/designs/lens_af_bypass_a7iv_v1.json"
CONTRIB_DESIGN_OUT = HERE / "lens_af_bypass_a7iv_v1.json"
HEADER_OUT = HERE / "expected_words_lens_af_bypass_a7iv_v1.h"

BASE = 0x108000
EXPECTED_CPAPP_SHA256 = "7b9b137d696e5972d20db7f9119076172ed8e0730805d7f0b4c31b87689e2c2b"

SITES_SPEC = [
    (0x00997618, "43f27470", "00207047",
     "Erlla Method 05 filter getter 0x997618: movw r0, #0x3774 -> movs r0, #0; bx lr"),
]

GUARDS_SPEC = [
    (0x00997608, 16, "022a88bf0123184000e0012008707047",
     "Erlla Method 05 filter setter tail ((lens_id >> 14) > 2) immediately before 0x997618 (cl_off=8..23)"),
    (0x0099761C, 16, "c0f24f1000787047014611f8012f4b78",
     "Erlla Method 05 getter tail + 0x997624 filter prologue immediately after 0x997618 (cl_off=28..43)"),
]


def verify_layout_and_binary(cp_path: Path | None) -> None:
    covered = set()
    for addr, old_hex, new_hex, note in SITES_SPEC:
        assert addr % 4 == 0, f"unaligned site {addr:#x}"
        assert (addr & 63) <= 60, f"site crosses cache line: {addr:#x}"
        assert len(old_hex) == 8 and len(new_hex) == 8 and old_hex != new_hex, note
        for b in range(addr, addr + 4):
            assert b not in covered
            covered.add(b)
    for addr, ln, exp_hex, note in GUARDS_SPEC:
        assert len(exp_hex) == ln * 2 and 1 <= ln <= 16, note
        assert (addr & 63) + ln <= 64, f"guard crosses cache line: {addr:#x} len={ln}"
        for b in range(addr, addr + ln):
            assert b not in covered, f"guard overlaps site at {b:#x}"

    if cp_path is None:
        return
    raw = cp_path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    if sha != EXPECTED_CPAPP_SHA256:
        raise SystemExit(f"cpapp-b.bin SHA-256 mismatch: got {sha}, expected {EXPECTED_CPAPP_SHA256}")
    for addr, old_hex, _, note in SITES_SPEC:
        got = raw[addr - BASE:addr - BASE + 4].hex()
        if got != old_hex:
            raise SystemExit(f"Site mismatch at {addr:#x} ({note}): got {got}, expected {old_hex}")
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
        "design": "lens_af_bypass_a7iv_v1",
        "build": "a7iv_602",
        "camera": "ILCE-7M4 (A7 IV), firmware 6.02",
        "title": "Erlla Method 05 lens AF bypass (cpapp-b.bin single getter word 0x997618 -> return 0; volatile DMA RAM only)",
        "kind": "ram_words",
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical hardware",
        "artifact": "cpapp-b.bin, RAM only (load base 0x108000)",
        "cpapp_sha256": EXPECTED_CPAPP_SHA256,
        "persistent_writes": False,
        "cave_bytes": 0,
        "apply_order": [f"0x{a:x}" for a, *_ in SITES_SPEC],
        "putback_order": [f"0x{a:x}" for a, *_ in SITES_SPEC],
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
            "classifier": "0x9975d6 ((lens_id >> 14) > 2 && (lens_id & 0xfff) != 0xfff -> 0x14f3774)",
            "getter": "0x997618 (patched to movs r0, #0; bx lr)",
            "info7": "0x3b3c88 (calls 0x9975d6 -> 0x997618 -> 0x997624 filter)",
        },
    }
    txt = json.dumps(design, indent=1) + "\n"
    DESIGN_OUT.write_text(txt, encoding="utf8")
    CONTRIB_DESIGN_OUT.write_text(txt, encoding="utf8")

    lines = [
        "/* Generated by contrib/a7iv/lens_af_bypass/build_lens_af_bypass_a7iv.py. Do not edit. */",
        f"/* cpapp-b.bin {EXPECTED_CPAPP_SHA256[:16]}... (ILCE-7M4 / A7 IV, firmware 6.02, load base 0x108000). */",
        '#define WORDS_DESIGN "lens_af_bypass_a7iv_v1"',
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


def compile_libs(sen_so: Path) -> None:
    base_flags = [
        sys.executable, "-m", "ziglang", "cc", "-target", "aarch64-linux-gnu",
        "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
        "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-builtin",
        "-fno-asynchronous-unwind-tables", "-Wl,-soname,libJit.so",
        "-Wl,--no-undefined", "-Wl,-z,now", "-g0", "-s", "-Wl,-z,max-page-size=4096",
    ]
    for lvl in (16, 17):
        out_so = CT6 / "helper" / f"libJit_level{lvl}_lens_af_bypass_a7iv_v1.so"
        subprocess.run(
            base_flags + [
                f"-DLEVEL={lvl}",
                '-DWORDS_H="expected_words_lens_af_bypass_a7iv_v1.h"',
                "-I", str(HERE),
                str(COMMON_C),
                str(sen_so),
                "-o", str(out_so),
            ],
            check=True,
        )
        sz = out_so.stat().st_size
        assert sz <= 65520, f"{out_so.name} exceeds 65520 B: {sz}"
        sha = hashlib.sha256(out_so.read_bytes()).hexdigest()
        print(f"{sha} {sz} {out_so.name}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Build lens_af_bypass_a7iv_v1 design JSON, WORDS_H header, and .so helpers.")
    ap.add_argument("--cpapp", type=Path, default=None, help="Optional unpacked A7 IV 6.02 cpapp-b.bin path")
    ap.add_argument("--sencore", type=Path, default=None, help="Path to unpacked libsencore.so when compiling")
    ap.add_argument("--compile", action="store_true", help="Compile libJit_level{16,17}_lens_af_bypass_a7iv_v1.so")
    args = ap.parse_args()

    cp_path = args.cpapp or (Path(os.environ["A7IV_CPAPP_B"]) if os.environ.get("A7IV_CPAPP_B") else None)
    verify_layout_and_binary(cp_path)
    write_outputs()
    print(f"Wrote {DESIGN_OUT.relative_to(ROOT)} and {HEADER_OUT.relative_to(ROOT)}")
    if args.compile:
        sen = args.sencore or (Path(os.environ["A7IV_LIBSENCORE"]) if os.environ.get("A7IV_LIBSENCORE") else None)
        if not sen or not sen.is_file():
            raise SystemExit("Pass --sencore /path/to/libsencore.so (or set A7IV_LIBSENCORE) when compiling")
        compile_libs(sen)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
