"""Offline tests for RAM-only Exposure Waveform V2 (`waveform2_a7iv_v1`) on Sony A7 IV 6.02.

Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
MOD = REPO / "contrib" / "a7iv" / "waveform2_ram"
OUT = MOD / "out"


def test_manifest_and_zero_flash_invariants():
    manifest = json.loads((OUT / "waveform2_a7iv_v1.json").read_text(encoding="utf-8"))
    assert manifest["ram_only"] is True
    assert manifest["flash_writes"] == 0
    assert manifest["uxc_edits"] == 0
    assert manifest["setting_writes"] == 0
    assert manifest["cp"]["size_bytes"] <= manifest["cp"]["max_bytes"] == 4096
    assert manifest["cp"]["mmu_stub_size_bytes"] <= 128
    assert len(manifest["cp"]["hooks"]) == 5
    assert len(manifest["ap"]["hooks"]) == 5
    assert manifest["ap"]["relay_size_bytes"] == 80
    assert "OFFLINE-EMULATED ONLY" in manifest["status"]


def test_zero_leaks_in_sources_and_outputs():
    banned = (b"/Us" + b"ers/", b".para" + b"dev", b"D08D601F" + b"53D9")
    for folder in (MOD, OUT):
        for p in folder.iterdir():
            if p.is_file():
                data = p.read_bytes()
                for tok in banned:
                    assert tok not in data, f"Leaked {tok!r} in {p.relative_to(REPO)}"


def test_unicorn_cp_and_dual_aslr_ap():
    cp_env = os.environ.get("A7IV_CPAPP_B", "")
    ap_env = os.environ.get("A7IV_APPFW_SO", "")
    if not cp_env or not ap_env:
        pytest.skip("Set A7IV_CPAPP_B and A7IV_APPFW_SO to run Unicorn emulation tests")
    sys.path.insert(0, str(MOD))
    import emu_waveform2_ram_a7iv as emu

    results = emu.run_all(Path(cp_env), Path(ap_env))
    assert len(results) == 21
