# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>; Copyright (C) 2026 Maximapple (contributor; see NOTICE)
"""AGENTS.md Sections 1-6 compliance and offline emulation gates for Sony A7 IV 6.02 (a7ivboot)."""
import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SD = ROOT / "windows/tools/camera_tests/CT6_memory_read_check/helper/sdboot"
EMU = SD / "emu"
RUNNER = ROOT / "windows/tools/camera_tests/CT6_memory_read_check/ct6_level1_run.py"
HELPER_C = SD / "a7ivboot_helper.c"
HOOK_C = SD / "a7ivboot_hook.c"
DEV = Path(os.environ["A7IV_DEV"]) if os.environ.get("A7IV_DEV") else ROOT / "work/extracted/a7iv_602/0700_part_image/dev"


def _run(cmd, env=None):
    merged = os.environ.copy()
    if env:
        merged.update(env)
    return subprocess.run(cmd, capture_output=True, text=True, env=merged, timeout=300)


def test_elf_sizes_static_helper_and_docs():
    pins = json.loads((SD / "a7ivboot_pins.json").read_text(encoding="utf8"))
    assert pins["build"] == "a7ivboot_v1"
    for name in pins["files"]:
        p = SD / name
        assert p.is_file(), f"missing payload {name}"
        if name.endswith(".so"):
            assert p.stat().st_size <= 65520, f"{name} exceeds 65520 B limit"
    for step, info in pins["steps"].items():
        p = SD / info["file"]
        assert p.is_file(), f"missing step {step}: {info['file']}"
        assert p.stat().st_size <= 65520, f"{info['file']} exceeds 65520 B limit"

    # a7ivboot_helper must be static freestanding (no PT_INTERP=3, no PT_DYNAMIC=2)
    hb = (SD / "a7ivboot_helper").read_bytes()
    assert hb[:4] == b"\x7fELF"
    e_phoff, = struct.unpack_from("<Q", hb, 32)
    e_phentsize, e_phnum = struct.unpack_from("<HH", hb, 54)
    ptypes = {struct.unpack_from("<I", hb, e_phoff + i * e_phentsize)[0] for i in range(e_phnum)}
    assert 3 not in ptypes, "a7ivboot_helper must not have PT_INTERP"
    assert 2 not in ptypes, "a7ivboot_helper must not have PT_DYNAMIC"

    # AGENTS.md Section 4 & Section 6 checks
    hsrc = HELPER_C.read_text(encoding="utf8")
    m = re.search(r"#define\s+SD_FILE_CAP\s+(\d+)", hsrc)
    assert m and int(m.group(1)) <= 256, "SD_FILE_CAP must be <= 256 bytes"
    assert "30181_18.2026041801" in hsrc, "exact A7 IV 6.02 version gate missing"
    assert "/dev/mmcc1" in hsrc and "/dev/mmcc" in hsrc and "S_IFCHR" in hsrc
    assert "O_CREAT | O_EXCL" in HOOK_C.read_text(encoding="utf8")
    for doc in ("README.md", "DESIGN.md"):
        txt = (SD / doc).read_text(encoding="utf8")
        assert "OFFLINE-EMULATED ONLY" in txt
        assert "NOT" in txt and "hardware" in txt.lower()


def test_pins_and_runner_sync():
    r = _run([sys.executable, "-B", str(SD / "pins_for_runner.py"), "--check"])
    assert r.returncode == 0, r.stdout + r.stderr

    r_sel = _run([sys.executable, "-B", str(RUNNER), "--selftest", "--level", "142", "--design", "a7ivboot_w42"])
    assert r_sel.returncode == 0, r_sel.stdout + r_sel.stderr

    pins = json.loads((SD / "a7ivboot_pins.json").read_text(encoding="utf8"))
    for lvl, des, code in ((140, "a7ivboot_w40", "W40"), (141, "a7ivboot_w41", "W41"), (158, "a7ivboot_w58", "W58"), (159, "a7ivboot_w59", "W59")):
        r_ref = _run([
            sys.executable, "-B", str(RUNNER),
            "--go", "--firmware-shown", "6.02", "--library-sha256", pins["steps"][code]["sha256"],
            "--level", str(lvl), "--design", des,
        ])
        assert r_ref.returncode != 0, f"{des} should refuse without --writes-flash"
        assert "--writes-flash" in (r_ref.stdout + r_ref.stderr)


def test_agents_section5_offline_emulation():
    if not (DEV / "nflasha8_unpacked/cpapp-b.bin").is_file():
        pytest.skip("extracted A7 IV 6.02 firmware not present (set A7IV_DEV)")
    pytest.importorskip("unicorn")

    bt = DEV / "nflasha15_unpacked/bin/startBTCore.sh"
    if Path("/bin/dash").is_file() and bt.is_file():
        r_sh = _run(["/bin/dash", "-n", str(bt)])
        assert r_sh.returncode == 0, r_sh.stderr

    env = {"A7IV_DEV": str(DEV)}
    for script in ("prepare_emu.py", "emu_a7ivcp_diff.py", "emu_a7ivread_out.py", "emu_a7ivboot.py"):
        r = _run([sys.executable, "-B", str(EMU / script)], env=env)
        assert r.returncode == 0, f"{script} failed:\n{r.stdout}\n{r.stderr}"
