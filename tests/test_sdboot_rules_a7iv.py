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


def test_parity_guards_source():
    hsrc = HELPER_C.read_text(encoding="utf8")
    csrc = (SD / "a7ivboot_ctl.c").read_text(encoding="utf8")
    # H-1: clean_ram_marks only on boot helpers, never USB MODE_RUN
    assert "if (!g_is_now) clean_ram_marks();" in hsrc
    # H-2: Rule C O_RDWR|O_NOFOLLOW, ctr_dir_healthy(), install stale counter unlink, exFAT NoFatChain
    assert "O_RDWR | O_NOFOLLOW" in hsrc
    assert "ctr_dir_healthy()" in hsrc
    assert 'sys_unlink(FLASH "/nosd");' in csrc
    assert 'sys_unlink(FLASH "/try1");' in csrc
    assert 'sys_unlink(FLASH "/try2");' in csrc
    assert "(ent[1] >> 1) & 1" in hsrc
    # M-1: embedded-NUL rejection
    assert "if (raw[a + i] == 0) return 0;" in hsrc
    assert "if (raw[i] == 0) return 0;" in hsrc
    # M-2: Rule B applies even when plan->is_read; MODE_INSTALL refuses cold boot (pnum == 0)
    assert "if (on_flash && !plan->is_read)" not in hsrc
    assert "!suspend_stats_readable(&pnum) || pnum == 0" in csrc
    # M-3: run_off_putback tracks Rule B
    assert "run_off_putback(" in hsrc and "Rule B: noting put-back attempt in " in hsrc
    # L-1 & fx2#16 diagnostic output
    assert 'sys_unlink(PRELOAD ".new");' in csrc
    for tok in ('"VERDICT"', '"DIFFERS"', '" OTHER"', '"NOT READY"', "shown >= 24"):
        assert tok in csrc, f"missing {tok} in a7ivboot_ctl.c"


def test_parity_behaviors_emulated():
    if not (DEV / "nflasha8_unpacked/cpapp-b.bin").is_file():
        pytest.skip("extracted A7 IV 6.02 firmware not present (set A7IV_DEV)")
    pytest.importorskip("unicorn")
    if not (EMU / "host_cache/ld-2.25.so").is_file():
        r = _run([sys.executable, "-B", str(EMU / "prepare_emu.py")], env={"A7IV_DEV": str(DEV)})
        assert r.returncode == 0, r.stdout + r.stderr

    sys.path.insert(0, str(EMU))
    import emu_a7ivboot as E

    hc = E.load_host_cache()
    pins = json.loads((SD / "a7ivboot_pins.json").read_text(encoding="utf8"))

    # M-2: MODE_INSTALL refused at suspend_stats == 0 (cold boot)
    k = E.Kernel(hc)
    ok_cold, txt_cold = E.install_all(k, pins, suspend_n=0)
    assert not ok_cold and E.outcome(txt_cold) == "REFUSED"
    assert "/etc/ld.so.preload" not in k.nodes

    # H-1: USB MODE_RUN (g_is_now=1) preserves live boot claim & lock files
    k = E.Kernel(hc)
    assert E.install_all(k, pins, suspend_n=1)[0]
    k.write_file("/dev/mmcb1", E.make_fat32_img({"A7IVBOOTTXT": b"check"}))
    k.spawn_im_app(hc["libmpr.so"], hc["appFw.so"])
    k.power_on(1)
    E.run_process(k, ["/bin/busybox", "true"], wait_helpers=True)
    E.drain_helpers(k)
    assert "/tmp_wbshd/a7ivboot.g1" in k.nodes and "/tmp_wbshd/a7ivboot.lock.1" in k.nodes
    assert E.outcome(E.run_kit_step(k, "W50")) == "DONE"
    assert E.outcome(E.run_kit_step(k, "W30")) == "DONE"
    assert "/tmp_wbshd/a7ivboot.g1" in k.nodes and "/tmp_wbshd/a7ivboot.lock.1" in k.nodes
    execs_before = sum(1 for tr in k.trace if tr[3] == "execve" and "a7ivboot_helper" in tr[4])
    E.run_process(k, ["/bin/busybox", "true"], wait_helpers=True)
    execs_after = sum(1 for tr in k.trace if tr[3] == "execve" and "a7ivboot_helper" in tr[4])
    assert execs_after == execs_before

    # M-1: embedded-NUL plan rejected as unrecognized (no steps run, stays installed)
    k = E.Kernel(hc)
    assert E.install_all(k, pins, suspend_n=1)[0]
    k.write_file("/dev/mmcb1", E.make_fat32_img({"A7IVBOOTTXT": b"og2560\x00junk"}))
    k.spawn_im_app(hc["libmpr.so"], hc["appFw.so"])
    k.power_on(1)
    E.run_process(k, ["/bin/busybox", "true"], wait_helpers=True)
    E.drain_helpers(k)
    zlog = bytes(k.nodes["/tmp_wbshd/a7ivboot.log"].data).decode("utf8", "replace")
    assert "no recognized plan" in zlog and "plan og2560" not in zlog
    assert "/etc/ld.so.preload" in k.nodes

    # M-2: is_read plan ("check") creates Rule B try1/try2 when im.elf dies, removes on boot 3
    k = E.Kernel(hc)
    assert E.install_all(k, pins, suspend_n=1)[0]
    k.write_file("/dev/mmcb1", E.make_fat32_img({"A7IVBOOTTXT": b"check"}))
    pid1 = k.spawn_im_app(hc["libmpr.so"], hc["appFw.so"])
    k.power_on(1)
    k.events.append((k.now_ns + 20_000_000_000, lambda kr: kr.im_apps.pop(pid1, None)))
    E.run_process(k, ["/bin/busybox", "true"], wait_helpers=True)
    E.drain_helpers(k)
    assert "/etc/a7ivboot/try1" in k.nodes and "/etc/a7ivboot/try2" not in k.nodes
    k.im_apps.clear()
    pid2 = k.spawn_im_app(hc["libmpr.so"], hc["appFw.so"])
    k.power_on(2)
    k.events.append((k.now_ns + 20_000_000_000, lambda kr: kr.im_apps.pop(pid2, None)))
    E.run_process(k, ["/bin/busybox", "true"], wait_helpers=True)
    E.drain_helpers(k)
    assert "/etc/a7ivboot/try1" in k.nodes and "/etc/a7ivboot/try2" in k.nodes
    k.im_apps.clear()
    k.spawn_im_app(hc["libmpr.so"], hc["appFw.so"])
    k.power_on(3)
    E.run_process(k, ["/bin/busybox", "true"], wait_helpers=True)
    E.drain_helpers(k)
    assert "/etc/ld.so.preload" not in k.nodes

    # M-3: run_off_putback() creates Rule B attempt counter when im.elf dies during put-back
    k = E.Kernel(hc)
    assert E.install_all(k, pins, suspend_n=1)[0]
    k.set_avcam(hc["av-cam.bin"])
    k.write_file("/tmp_wbshd/a7ivboot.last_plan", b"og2560")
    pid_pb = k.spawn_im_app(hc["libmpr.so"], hc["appFw.so"])
    k.power_on(1)
    k.events.append((k.now_ns + 20_000_000_000, lambda kr: kr.im_apps.pop(pid_pb, None)))
    E.run_process(k, ["/bin/busybox", "true"], wait_helpers=True)
    E.drain_helpers(k)
    zlog = bytes(k.nodes["/tmp_wbshd/a7ivboot.log"].data).decode("utf8", "replace")
    assert "Rule B: noting put-back attempt" in zlog
    assert "/etc/a7ivboot/try1" in k.nodes

    # fx2#16: W42 surfaces bounded diagnostic lines (VERDICT, !!, DIFFERS, OTHER, NOT READY)
    k = E.Kernel(hc)
    assert E.install_all(k, pins, suspend_n=1)[0]
    k.nodes.pop("/etc/ld.so.preload", None)
    lines = ["VERDICT NOT READY", "!! synthetic check failure"]
    lines += [f"  site {i:02d} DIFFERS from the 6.02 update" for i in range(15)]
    lines += [f"  cp_site_{i:02d}  OTHER" for i in range(15)]
    k.write_file("/tmp_wbshd/a7ivboot_check.txt", ("\n".join(lines) + "\n").encode())
    st = E.run_kit_step(k, "W42")
    assert E.outcome(st) == "DONE"
    assert "VERDICT NOT READY" in st
    assert "!! synthetic check failure" in st
    assert "site 00 DIFFERS" in st
    assert "more diagnostic line(s) omitted" in st
    assert "cp_site_14  OTHER" not in st
