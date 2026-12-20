"""Offline tests for ILCE-7M4 6.02 dualbaseiso_a7iv_v1 (800 <-> 3200 toggle).

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
import hashlib
import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DESIGN_PATH = ROOT / "windows/tools/modding/designs/dualbaseiso_a7iv_v1.json"
HELPER = ROOT / "windows/tools/camera_tests/CT6_memory_read_check/helper_a7iv"
CONTRIB = ROOT / "contrib/a7iv/dualbaseiso"

EXPECTED_SHA = {
    "libJit_a7iv_q36.so": (
        17152,
        "9f3bb1ea3ba08be53f091cef026b3558fb45d357eef8a43fc2ff1a57a24f344a"
    ),
    "libJit_a7iv_q37.so": (
        18704,
        "8e35a93b1eed2f8c35f280ba969267acf4e3c8907b622a34fdea97970d53552a"
    ),
    "libJit_a7iv_q38.so": (
        18736,
        "af76f4daa749cc81689bea3ad69974065ee4da37cecdceea57ccae02796443e5"
    )
}


def test_design_metadata():
    d = json.loads(DESIGN_PATH.read_text(encoding="utf8"))
    assert d["design"] == "dualbaseiso_a7iv_v1"
    assert d["build"] == "a7iv_602"
    assert d["artifact_sha256"]["appFw.so"] == "1e1b9202eaa69198f20df03dbfdab2f103b206cc4ebcd2e7bd817e6a710018a2"
    assert d["base_iso"]["low"]["iso"] == 800
    assert d["base_iso"]["high"]["iso"] == 3200
    assert len(d["patches"]) > 0


def test_pinned_helper_libs():
    for name, (sz, sha) in EXPECTED_SHA.items():
        p = HELPER / name
        assert p.is_file(), f"missing {p}"
        raw = p.read_bytes()
        assert len(raw) == sz, f"{name} size mismatch"
        assert hashlib.sha256(raw).hexdigest() == sha, f"{name} sha mismatch"


def test_zero_leaks():
    forbidden = (b"/" + b"Users/", b"." + b"paradev", b"D08D" + b"601F53D9")
    for p in (
        DESIGN_PATH,
        CONTRIB / "README.md",
        CONTRIB / "build_dualbaseiso.py",
        CONTRIB / "expected_pb_dualbaseiso_a7iv_v1.h",
        CONTRIB / "dualbaseiso_a7iv_v1.json",
        *(HELPER / n for n in EXPECTED_SHA),
    ):
        raw = p.read_bytes()
        for tok in forbidden:
            assert tok not in raw, f"leak {tok!r} in {p}"


def test_unicorn_roundtrip():
    appfw = os.environ.get("A7IV_APPFW")
    if not appfw or not Path(appfw).is_file():
        pytest.skip("set A7IV_APPFW to run live Unicorn emulation against appFw.so")
    sys.path.insert(0, str(CONTRIB))
    import build_dualbaseiso as B  # noqa: E402

    z = Path(appfw).read_bytes()
    cave_new, _, hook_specs, _, _, _ = B.build_artifacts(z)
    built = {
        f"q{lv}": (
            HELPER / f"libJit_a7iv_q{lv}.so",
            EXPECTED_SHA[f"libJit_a7iv_q{lv}.so"][1],
            EXPECTED_SHA[f"libJit_a7iv_q{lv}.so"][0],
        )
        for lv in (36, 37, 38)
    }
    log = []
    B.emu_logic(z, cave_new, hook_specs, log)
    B.emu_elf(z, built, cave_new, hook_specs, log)
    assert len(log) == 2 and all(x.startswith("PASS ") for x in log)
