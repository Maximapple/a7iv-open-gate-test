# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Maximapple
"""Offline validation & Unicorn regression tests for lensaf_a7iv_v1 (ILCE-7M4 6.02).

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

import hashlib
import json
import os
import struct
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DESIGN_PATH = ROOT / "windows/tools/modding/designs/lensaf_a7iv_v1.json"
CONTRIB_DESIGN_PATH = ROOT / "contrib/a7iv/lensaf/lensaf_a7iv_v1.json"
HEADER_PATH = ROOT / "contrib/a7iv/lensaf/expected_words_lensaf_a7iv_v1.h"
SO16 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check/helper/libJit_level16_lensaf_a7iv_v1.so"
SO17 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check/helper/libJit_level17_lensaf_a7iv_v1.so"

EXPECTED_CPAPP_SHA256 = "7b9b137d696e5972d20db7f9119076172ed8e0730805d7f0b4c31b87689e2c2b"
EXPECTED_SO16_SHA256 = "d9723a8d8caf3f37129ddceef85e91d2d76551e781f791b0bcb9e66c1c883078"
EXPECTED_SO17_SHA256 = "3488080e03359a7f245630ec87259457f65139917d92d2931b4a36dea657b2dd"
BASE = 0x108000

LEAK_PATTERNS = (b"/Us" + b"ers/", b".para" + b"dev", b"D08D60" + b"1F53D9")


def test_design_json_and_alignment() -> None:
    design = json.loads(DESIGN_PATH.read_text(encoding="utf8"))
    contrib = json.loads(CONTRIB_DESIGN_PATH.read_text(encoding="utf8"))
    assert design == contrib
    assert design["design"] == "lensaf_a7iv_v1"
    assert design["build"] == "a7iv_602"
    assert design["persistent_writes"] is False
    assert design["cpapp_sha256"] == EXPECTED_CPAPP_SHA256
    assert len(design["sites"]) == 1
    assert len(design["guards"]) >= 3

    covered = set()
    for s in design["sites"]:
        addr = int(s["ram_address"], 16)
        assert addr % 4 == 0
        assert (addr & 63) <= 60
        assert int(s["file_off"], 16) == addr - BASE
        assert len(s["old"]) == 8 and len(s["new"]) == 8 and s["old"] != s["new"]
        covered.update(range(addr, addr + 4))

    for g in design["guards"]:
        addr = int(g["ram_address"], 16)
        ln = g["len"]
        assert 1 <= ln <= 16
        assert (addr & 63) + ln <= 64
        assert len(g["bytes"]) == ln * 2
        assert all(b not in covered for b in range(addr, addr + ln))


def test_compiled_helpers_pin_elf_and_no_leaks() -> None:
    for so_path, exp_sha in ((SO16, EXPECTED_SO16_SHA256), (SO17, EXPECTED_SO17_SHA256)):
        assert so_path.is_file(), f"Missing {so_path}"
        raw = so_path.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == exp_sha
        # ELF64 AArch64 shared object
        assert raw[:4] == b"\x7fELF"
        assert raw[4] == 2  # ELFCLASS64
        assert raw[5] == 1  # ELFDATA2LSB
        e_type, e_machine = struct.unpack_from("<HH", raw, 16)
        assert e_type == 3     # ET_DYN
        assert e_machine == 183  # EM_AARCH64
        for needle in LEAK_PATTERNS:
            assert needle not in raw, f"Leak pattern {needle!r} found in {so_path.name}"
        assert b"sen_dma_transfer" in raw
        assert b"_Z9dmm_allocjPj" in raw
        assert b"_Z8dmm_freej" in raw

    for txt_path in (DESIGN_PATH, CONTRIB_DESIGN_PATH, HEADER_PATH):
        raw = txt_path.read_bytes()
        for needle in LEAK_PATTERNS:
            assert needle not in raw, f"Leak pattern {needle!r} found in {txt_path.name}"


def test_compiled_helpers_embed_exact_tables() -> None:
    design = json.loads(DESIGN_PATH.read_text(encoding="utf8"))
    s = design["sites"][0]
    word_entry = struct.pack("<I", int(s["ram_address"], 16)) + bytes.fromhex(s["old"]) + bytes.fromhex(s["new"])
    guard_entries = [
        struct.pack("<II", int(g["ram_address"], 16), g["len"]) + bytes.fromhex(g["bytes"]).ljust(16, b"\x00")
        for g in design["guards"]
    ]
    for so_path in (SO16, SO17):
        raw = so_path.read_bytes()
        assert word_entry in raw, f"ram_word entry missing from {so_path.name}"
        for ge in guard_entries:
            assert ge in raw, f"ram_guard entry missing from {so_path.name}"


def _align_down(addr: int) -> int:
    return addr & ~0xFFF


def _align_up(addr: int) -> int:
    return (addr + 0xFFF) & ~0xFFF


def _run_unicorn_scenario(cp_bytes: bytes, cls_va: int, get_va: int, flag_va: int, cfg_va: int, patched: bool) -> None:
    from unicorn import UC_ARCH_ARM, UC_MODE_THUMB, Uc
    from unicorn import arm_const as arm

    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    code_lo = _align_down(min(cls_va, get_va) - 0x200)
    code_hi = _align_up(max(cls_va, get_va) + 0x200)
    mu.mem_map(code_lo, code_hi - code_lo)
    mu.mem_write(code_lo, cp_bytes[code_lo - BASE : code_hi - BASE])

    mapped = {(code_lo, code_hi)}
    for va in (flag_va, cfg_va):
        pg = _align_down(va)
        if not any(lo <= pg < hi for lo, hi in mapped):
            mu.mem_map(pg, 0x1000)
            mapped.add((pg, pg + 0x1000))

    stack_pg = 0x02050000
    stop_addr = 0x0200F000
    mu.mem_map(stack_pg, 0x10000)
    mu.mem_map(stop_addr, 0x1000)

    def call(fn_va: int, r0: int = 0) -> int:
        mu.reg_write(arm.UC_ARM_REG_SP, stack_pg + 0xE000)
        mu.reg_write(arm.UC_ARM_REG_LR, stop_addr | 1)
        mu.reg_write(arm.UC_ARM_REG_R0, r0)
        mu.emu_start(fn_va | 1, stop_addr, count=2000)
        assert mu.reg_read(arm.UC_ARM_REG_PC) == stop_addr
        return mu.reg_read(arm.UC_ARM_REG_R0)

    for mid in (0xC000, 0xC559, 0xC55E, 0xD123, 0xFFFF, 0x8035, 0x8050, 0x0001):
        mu.mem_write(cfg_va, b"\x00")
        mu.mem_write(flag_va, b"\x00")
        call(cls_va, mid)
        expected = 1 if (mid >= 0xC000 and (mid & 0xFFF) != 0xFFF) else 0
        assert mu.mem_read(flag_va, 1)[0] == expected
        ret = call(get_va, 0)
        assert ret == (0 if patched else expected), f"mid={mid:#x} patched={patched} got={ret}"

    if patched:
        mu.mem_write(flag_va, b"\x01")
        assert call(get_va, 0) == 0
        assert mu.mem_read(flag_va, 1)[0] == 1


def test_unicorn_firmware_roundtrip() -> None:
    cp_env = os.environ.get("A7IV_CPAPP_B")
    if not cp_env or not Path(cp_env).is_file():
        pytest.skip("Set A7IV_CPAPP_B to run full cpapp-b.bin Unicorn round-trip")
    pytest.importorskip("unicorn")

    raw = Path(cp_env).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == EXPECTED_CPAPP_SHA256

    design = json.loads(DESIGN_PATH.read_text(encoding="utf8"))
    s = design["sites"][0]
    addr = int(s["ram_address"], 16)
    old_b = bytes.fromhex(s["old"])
    new_b = bytes.fromhex(s["new"])
    assert raw[addr - BASE : addr - BASE + 4] == old_b
    for g in design["guards"]:
        ga = int(g["ram_address"], 16)
        assert raw[ga - BASE : ga - BASE + g["len"]].hex() == g["bytes"]

    cls_va = int(design["summary"]["classifier_va"], 16)
    get_va = int(design["summary"]["getter_va"], 16)
    flag_va = int(design["summary"]["flag_va"], 16)
    cfg_va = int(design["summary"]["config_va"], 16)

    # 1. Stock behavior
    _run_unicorn_scenario(raw, cls_va, get_va, flag_va, cfg_va, patched=False)
    # 2. Apply (level 16)
    patched = bytearray(raw)
    patched[addr - BASE : addr - BASE + 4] = new_b
    _run_unicorn_scenario(bytes(patched), cls_va, get_va, flag_va, cfg_va, patched=True)
    # 3. Revert (level 17)
    reverted = bytearray(patched)
    reverted[addr - BASE : addr - BASE + 4] = old_b
    assert bytes(reverted) == raw
    _run_unicorn_scenario(bytes(reverted), cls_va, get_va, flag_va, cfg_va, patched=False)
