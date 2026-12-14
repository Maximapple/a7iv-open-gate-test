"""Tests for A7 IV 6.02 RAM-only ARRI LogC4/AWG4 and RED Log3G10/RWG steps."""
import hashlib
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

REPO = Path(__file__).resolve().parents[1]
CT6 = REPO / "windows/tools/camera_tests/CT6_memory_read_check"
HELPER = CT6 / "helper"
BUILD_SCRIPT = REPO / "contrib/a7iv/arri_red_curves/build_arri_red_curves_a7iv.py"
APPLY = CT6 / "open_gate_apply.py"
RUNNER = CT6 / "ct6_level1_run.py"

DESIGNS = ("logc4_a7iv_v1", "awg4_a7iv_v1", "log3g10_a7iv_v1", "rwg_a7iv_v1")
FLAGS = (
    "--arri-look-only", "--arri-look-putback",
    "--red-look-only", "--red-look-putback",
    "--logc4-only", "--logc4-putback",
    "--awg4-only", "--awg4-putback",
    "--log3g10-only", "--log3g10-putback",
    "--rwg-only", "--rwg-putback",
)


def _load_mod(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_curve_libraries_elf_and_pins():
    runner = _load_mod(RUNNER, "ct6_run_a7iv_test")
    builder = _load_mod(BUILD_SCRIPT, "build_arri_red_a7iv_test")
    for name in DESIGNS:
        assert name in runner.DESIGN_LIBS
        for lvl in (16, 17):
            so_name, pin_sha = runner.DESIGN_LIBS[name][lvl]
            p = HELPER / so_name
            assert p.is_file(), f"missing {p}"
            data = p.read_bytes()
            assert len(data) <= 65520
            assert hashlib.sha256(data).hexdigest() == pin_sha
            builder.audit_elf(p)
            with p.open("rb") as f:
                elf = ELFFile(f)
                dyn = elf.get_section_by_name(".dynamic")
                needed = [t.needed for t in dyn.iter_tags("DT_NEEDED")]
                assert needed == ["libsencore.so"]


def test_unicorn_emulation_all_steps():
    builder = _load_mod(BUILD_SCRIPT, "build_arri_red_a7iv_emu")
    summary = builder.verify_all_in_unicorn()
    assert summary["passed_checks"] == 32


def test_selftest_and_dry_run():
    for name in DESIGNS:
        for lvl in (16, 17):
            r = subprocess.run(
                [sys.executable, str(RUNNER), "--level", str(lvl), "--design", name, "--selftest"],
                capture_output=True, text=True, check=True,
            )
            assert "all checks passed" in r.stdout
    for flag in FLAGS:
        r_dry = subprocess.run(
            [sys.executable, str(APPLY), flag, "--dry-run"],
            capture_output=True, text=True, check=True,
        )
        assert "OFFLINE-EMULATED ONLY" in r_dry.stdout
        r_st = subprocess.run(
            [sys.executable, str(APPLY), flag, "--selftest"],
            capture_output=True, text=True, check=True,
        )
        assert "passed" in r_st.stdout.lower()


def test_desktop_and_launchers():
    opts = json.loads((REPO / "desktop/kit_options.json").read_text(encoding="utf8"))
    args_list = [tuple(a["args"]) for a in opts["actions"]]
    for flag in ("--arri-look-only", "--arri-look-putback", "--red-look-only", "--red-look-putback"):
        assert (flag,) in args_list
    for fn in ("arri_look_apply", "arri_look_putback", "red_look_apply", "red_look_putback"):
        mac = REPO / f"macos/{fn}.command"
        win = REPO / f"windows/{fn}.cmd"
        assert mac.is_file() and win.is_file()
        assert (mac.stat().st_mode & 0o111) != 0
