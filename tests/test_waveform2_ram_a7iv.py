"""Offline tests for RAM-only Exposure Waveform V2 (`waveform2_a7iv_v1`) on Sony A7 IV 6.02.

Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

import hashlib
import json
import os
import struct
import sys
from pathlib import Path

import pytest
from elftools.elf.elffile import ELFFile

REPO = Path(__file__).resolve().parents[1]
MOD = REPO / "contrib" / "a7iv" / "waveform2_ram"
OUT = MOD / "out"
HELPER = REPO / "windows" / "tools" / "camera_tests" / "CT6_memory_read_check" / "helper"


def test_manifest_and_zero_flash_invariants():
    manifest = json.loads((OUT / "waveform2_a7iv_v1.json").read_text(encoding="utf-8"))
    assert manifest["ram_only"] is True
    assert manifest["flash_writes"] == 0
    assert manifest["uxc_edits"] == 0
    assert manifest["setting_writes"] == 0
    assert manifest["cp"]["size_bytes"] <= manifest["cp"]["max_bytes"] == 4096
    assert manifest["cp"]["mmu_stub_size_bytes"] <= 128
    # Relocated collision-free addresses
    assert int(manifest["cp"]["mmu_stub_va"], 16) == 0x00108F40
    assert int(manifest["ap"]["relay_base_va"], 16) == 0x050BC000
    assert int(manifest["ap"]["body_base_va"], 16) == 0x050BD000
    assert len(manifest["cp"]["hooks"]) == 5
    assert len(manifest["ap"]["hooks"]) == 5
    assert manifest["ap"]["relay_size_bytes"] == 80
    assert "mmu_stub_conflict_note" not in manifest["cp"]
    zom = manifest["zero_overlap_manifest"]
    assert all(x["overlap_bytes"] == 0 for x in zom["cp_checked_disjoint"])
    assert all(x["overlap_bytes"] == 0 for x in zom["ap_checked_disjoint"])
    assert "OFFLINE-EMULATED ONLY" in manifest["status"]


def test_libjit_so_elf_size_and_safety():
    manifest = json.loads((OUT / "waveform2_a7iv_v1.json").read_text(encoding="utf-8"))
    lj = manifest["libjit"]
    assert lj["ct6_safety_refusals"] == 15
    banned_flash = (
        b"/setting", b"Backup.bin", b"/cert", b"/dev/nflasha",
        b"/dev/pnflasha", b"/dev/cnflasha", b"/dev/mmcb",
    )
    for key in ("apply", "putback"):
        info = lj[key]
        so_path = HELPER / info["file"]
        raw = so_path.read_bytes()
        assert len(raw) == info["size_bytes"] <= 65520
        assert hashlib.sha256(raw).hexdigest() == info["sha256"]
        assert raw[:4] == b"\x7fELF" and raw[4] == 2 and raw[5] == 1
        assert struct.unpack_from("<H", raw, 18)[0] == 183  # EM_AARCH64
        for tok in banned_flash:
            assert tok not in raw, f"Forbidden flash token {tok!r} in {so_path.name}"
        assert b"/tmp_wbshd/readcheck_result.txt" in raw
        with so_path.open("rb") as f:
            ef = ELFFile(f)
            assert ef.get_section_by_name(".init_array")["sh_size"] >= 8


def test_zero_leaks_in_sources_and_outputs():
    banned = (b"/Us" + b"ers/", b".para" + b"dev", b"D08D601F" + b"53D9")
    for folder in (MOD, OUT):
        for p in folder.iterdir():
            if p.is_file():
                data = p.read_bytes()
                for tok in banned:
                    assert tok not in data, f"Leaked {tok!r} in {p.relative_to(REPO)}"
    for so_name in ("libJit_a7iv_wfm2_apply.so", "libJit_a7iv_wfm2_putback.so"):
        data = (HELPER / so_name).read_bytes()
        for tok in banned:
            assert tok not in data, f"Leaked {tok!r} in {so_name}"


def test_unicorn_cp_and_dual_aslr_ap():
    cp_env = os.environ.get("A7IV_CPAPP_B", "")
    ap_env = os.environ.get("A7IV_APPFW_SO", "")
    if not cp_env or not ap_env:
        pytest.skip("Set A7IV_CPAPP_B and A7IV_APPFW_SO to run Unicorn emulation tests")
    sys.path.insert(0, str(MOD))
    import emu_waveform2_ram_a7iv as emu

    results = emu.run_all(Path(cp_env), Path(ap_env))
    assert len(results) == 21


def test_unicorn_libjit_roundtrip_and_15_ct6_refusals():
    cp_env = os.environ.get("A7IV_CPAPP_B", "")
    ap_env = os.environ.get("A7IV_APPFW_SO", "")
    sen_env = os.environ.get("A7IV_LIBSENCORE", "")
    if not cp_env or not ap_env or not sen_env:
        pytest.skip("Set A7IV_CPAPP_B, A7IV_APPFW_SO, and A7IV_LIBSENCORE for libJit Unicorn tests")
    sys.path.insert(0, str(MOD))
    import emu_wfm2_jit_a7iv as jemu

    results = jemu.run_all(Path(cp_env), Path(ap_env), Path(sen_env))
    assert len(results) == 19
