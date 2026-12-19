#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Maximapple (contributor; see NOTICE)
"""
Build freestanding ARM32/Thumb-2 flat binary + AArch64 ELF shared library
for the A7 IV (ILCE-7M4 6.02) 3.2K 100p PAL RAM-only calculator/guard dry-run.

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
SRC = HERE / "src"
BUILT = HERE / "built"
MAX_SO_BYTES = 65520
BASE_THUMB = 0x02200000
BIN_NAME = "k32_100p_calc_a7iv.bin"
SO_NAME = "libJit_a7iv_3k2_100p_dryrun_v1.so"
SYMBOLS = (
    "k32_compute_timing",
    "k32_compute_rx_and_window",
    "k32_build_reg_matrix",
    "k32_check_encoder_guard",
    "k32_runner_entry",
)


def _find_zig() -> list[str]:
    for cand in ("python-zig", "zig"):
        p = shutil.which(cand)
        if p:
            return [p]
    env_zig = os.environ.get("ZIG")
    if env_zig:
        return [env_zig]
    # Check beside current Python interpreter (venv, without resolving symlink)
    beside = Path(sys.executable).parent / "python-zig"
    if beside.is_file():
        return [str(beside)]
    raise FileNotFoundError("zig / python-zig not found on PATH")


def _extract_flat_bin(elf_path: Path, base_va: int) -> tuple[bytes, dict[str, int]]:
    with elf_path.open("rb") as f:
        ef = ELFFile(f)
        segs = [s for s in ef.iter_segments() if s["p_type"] == "PT_LOAD" and s["p_filesz"] > 0]
        assert segs, "no PT_LOAD segments"
        lo = min(s["p_vaddr"] for s in segs)
        hi = max(s["p_vaddr"] + s["p_memsz"] for s in segs)
        assert lo == base_va, f"unexpected base {lo:#x} != {base_va:#x}"
        buf = bytearray(hi - lo)
        for s in segs:
            off = s["p_vaddr"] - lo
            data = s.data()
            buf[off:off + len(data)] = data
        symtab = ef.get_section_by_name(".symtab")
        syms = {}
        for name in SYMBOLS:
            matches = symtab.get_symbol_by_name(name)
            assert matches, f"missing symbol {name}"
            syms[name] = matches[0]["st_value"]
    return bytes(buf), syms


def _extract_so_syms(so_path: Path) -> dict[str, int]:
    with so_path.open("rb") as f:
        ef = ELFFile(f)
        dynsym = ef.get_section_by_name(".dynsym")
        syms = {}
        for name in SYMBOLS:
            matches = dynsym.get_symbol_by_name(name)
            assert matches, f"missing dynsym {name}"
            syms[name] = matches[0]["st_value"]
        needed = []
        dyn = ef.get_section_by_name(".dynamic")
        if dyn:
            for tag in dyn.iter_tags():
                if tag.entry.d_tag == "DT_NEEDED":
                    needed.append(tag.needed)
        assert not needed, f"unexpected DT_NEEDED: {needed}"
    return syms


def main() -> None:
    zig = _find_zig()
    BUILT.mkdir(parents=True, exist_ok=True)
    c_file = SRC / "k32_100p_calc.c"
    ld_file = BUILT / "_thumb.ld"
    ld_file.write_text(
        f"ENTRY(k32_runner_entry)\n"
        f"SECTIONS {{\n"
        f"  . = {BASE_THUMB:#x};\n"
        f"  .text : {{ *(.text*) }}\n"
        f"  .rodata : ALIGN(4) {{ *(.rodata*) }}\n"
        f"  .data : ALIGN(4) {{ *(.data*) }}\n"
        f"  /DISCARD/ : {{ *(.ARM.*) *(.comment) *(.note*) *(.eh_frame*) }}\n"
        f"}}\n",
        encoding="utf-8",
    )

    thumb_elf = BUILT / "_k32_thumb.elf"
    subprocess.run(
        zig + [
            "cc", "-target", "thumb-freestanding-eabi", "-mcpu=cortex_a7",
            "-O2", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
            "-nostdlib", "-Wl,--gc-sections", f"-Wl,-T,{ld_file}", "-Wl,-e,k32_runner_entry",
            "-I", str(SRC), str(c_file), "-o", str(thumb_elf),
        ],
        check=True,
    )
    flat_bytes, thumb_syms = _extract_flat_bin(thumb_elf, BASE_THUMB)
    bin_path = BUILT / BIN_NAME
    bin_path.write_bytes(flat_bytes)
    thumb_elf.unlink()
    ld_file.unlink()

    so_path = BUILT / SO_NAME
    subprocess.run(
        zig + [
            "cc", "-target", "aarch64-linux-musl",
            "-O2", "-shared", "-fPIC", "-ffreestanding", "-fno-builtin",
            "-fno-stack-protector", "-nostdlib", "-Wl,-s", "-Wl,-Bsymbolic", "-Wl,--gc-sections",
            f"-Wl,-soname,{SO_NAME}",
            "-I", str(SRC), str(c_file), "-o", str(so_path),
        ],
        check=True,
    )
    so_bytes = so_path.read_bytes()
    assert len(so_bytes) <= MAX_SO_BYTES, f"{so_path.name} too large: {len(so_bytes)}"
    so_syms = _extract_so_syms(so_path)

    manifest = {
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical hardware",
        "ram_only": True,
        "body": "a7iv",
        "model": "ILCE-7M4",
        "fw": "6.02",
        "cpapp_sha256": "7b9b137d696e5972d20db7f9119076172ed8e0730805d7f0b4c31b87689e2c2b",
        "thumb_bin": {
            "file": BIN_NAME,
            "size_bytes": len(flat_bytes),
            "sha256": hashlib.sha256(flat_bytes).hexdigest(),
            "base_va": f"{BASE_THUMB:#x}",
            "symbols": {k: f"{v:#x}" for k, v in thumb_syms.items()},
        },
        "aarch64_so": {
            "file": SO_NAME,
            "size_bytes": len(so_bytes),
            "sha256": hashlib.sha256(so_bytes).hexdigest(),
            "needed": [],
            "symbols": {k: f"{v:#x}" for k, v in so_syms.items()},
        },
    }
    manifest_path = BUILT / "manifest_3k2_100p_a7iv.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Built {bin_path.name} ({len(flat_bytes)} B) and {so_path.name} ({len(so_bytes)} B)")


if __name__ == "__main__":
    main()
