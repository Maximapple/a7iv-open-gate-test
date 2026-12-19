"""Offline ELF, guard, leak, and Unicorn ARM64/Thumb-2 tests for lut3d_a7iv_v1.
OFFLINE-EMULATED ONLY — not yet tested on physical hardware."""
import glob
import hashlib
import json
import os
import struct
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
AP_DESIGN = REPO / "windows/tools/modding/designs/lut3d_a7iv_v1.json"
CP_DESIGN = REPO / "windows/tools/modding/designs/lut3d_a7iv_cp_v1.json"
SO_APPLY = REPO / "windows/tools/camera_tests/CT6_memory_read_check/helper/libJit_a7iv_lut3d_apply.so"
SO_PUTBACK = REPO / "windows/tools/camera_tests/CT6_memory_read_check/helper/libJit_a7iv_lut3d_putback.so"
CP_BIN = HERE / "lut3d_a7iv_cp_mlut.bin"

FW_ROOT = Path(os.environ.get("ALPK_FW_ROOT", "")) if os.environ.get("ALPK_FW_ROOT") else None
APPFW_PATH = FW_ROOT / "a7iv_602/0700_part_image/dev/nflasha15/lib/appFw.so" if FW_ROOT else None
CPAPP_PATH = FW_ROOT / "a7iv_602/0700_part_image/dev/nflasha8/cpapp-b.bin" if FW_ROOT else None

LEAK_TOKENS = (b"/" + b"Users/", b"." + b"paradev", bytes.fromhex("443038443630314635334439"))
FORBIDDEN_FLASH_TOKENS = (b"/cert", b"/setting", b"/dev/nflasha", b"/dev/mmcb", b"Backup.bin")


@pytest.mark.parametrize("so_path", [SO_APPLY, SO_PUTBACK])
def test_so_elf_and_zero_leaks(so_path):
    raw = so_path.read_bytes()
    assert raw[:4] == b"\x7fELF"
    assert raw[4] == 2 and raw[5] == 1
    assert struct.unpack_from("<H", raw, 18)[0] == 183  # EM_AARCH64
    for tok in LEAK_TOKENS:
        assert tok not in raw
    for tok in FORBIDDEN_FLASH_TOKENS:
        assert tok not in raw
    assert b"/tmp_wbshd/readcheck_result.txt" in raw


def test_cp_mlut_bin_integrity_and_zero_leaks():
    cd = json.loads(CP_DESIGN.read_text())
    raw = CP_BIN.read_bytes()
    assert len(raw) == cd["payload"]["size"]
    assert hashlib.sha256(raw).hexdigest() == cd["payload"]["sha256"]
    for tok in LEAK_TOKENS + FORBIDDEN_FLASH_TOKENS:
        assert tok not in raw


def test_audit_isolates_flash_storage_and_boot_hook():
    ad = json.loads(AP_DESIGN.read_text())
    cd = json.loads(CP_DESIGN.read_text())
    assert ad["ram_only"] is True
    assert ad["status"] == "OFFLINE-EMULATED ONLY — not yet tested on physical hardware"
    # Verify MountLut /cert/lut (0x313a8ea..0x313a93d) is NOT in rx_runs
    for r in ad["rx_runs"]:
        va = int(r["va"], 16)
        end = va + r["len"]
        assert end <= 0x0313a8ea or va >= 0x0313a940, f"Storage hook leaked into {hex(va)}..{hex(end)}"
    assert len(ad["skipped_flash_or_superseded"]["flash_only_cert_lut"]) == 8
    # Verify CP boot hook 0x00150a66 is NOT in runtime_hooks
    rt_addrs = {h["ram_address"] for h in cd["runtime_hooks"]}
    assert "0x150a66" not in rt_addrs and "0x00150a66" not in rt_addrs
    assert cd["isolated_boot_hook"]["ram_address"] == "0x00150a66"


@pytest.mark.skipif(APPFW_PATH is None or not APPFW_PATH.exists(), reason="ALPK_FW_ROOT not set")
def test_appfw_sha_guards_and_zero_og_collision():
    ad = json.loads(AP_DESIGN.read_text())
    buf = APPFW_PATH.read_bytes()
    assert hashlib.sha256(buf).hexdigest() == ad["appfw_sha256"]

    touched = set()
    for r in ad["rx_runs"]:
        va = int(r["va"], 16)
        ob = bytes.fromhex(r["old"])
        assert buf[va:va + len(ob)] == ob, f"RX guard mismatch at {hex(va)}"
        touched.update(range(va, va + len(ob)))
    for r in ad["rw_runs"]:
        fo = int(r["va"], 16) - 0x10000
        ob = bytes.fromhex(r["old"])
        assert buf[fo:fo + len(ob)] == ob, f"RW guard mismatch at {hex(fo)}"
    for rp in ad["rel_ptr_patches"]:
        fo = int(rp["va"], 16) - 0x10000
        assert struct.unpack_from("<Q", buf, fo)[0] == int(rp["old_addend"], 16)

    # Zero overlap with existing open-gate designs
    og_addrs = set()
    for p in glob.glob(str(REPO / "windows/tools/modding/designs/*.json")):
        if "lut3d" in p or "ntsc30" in p:
            continue
        d = json.loads(Path(p).read_text())
        for k in ("sites", "patches"):
            for s in d.get(k, []):
                for ak in ("ram_address", "addr", "off"):
                    if ak in s and isinstance(s[ak], str) and s[ak].startswith("0x"):
                        og_addrs.add(int(s[ak], 16))
    assert not (touched & og_addrs)


@pytest.mark.skipif(APPFW_PATH is None or not APPFW_PATH.exists(), reason="ALPK_FW_ROOT not set")
def test_unicorn_ap_haita_wrappers_and_pplut_clamp():
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM
    from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_X19, UC_ARM64_REG_X30, UC_ARM64_REG_SP

    ad = json.loads(AP_DESIGN.read_text())
    buf = bytearray(APPFW_PATH.read_bytes())
    # Apply RX tail page (0x50bb000..0x50bc000)
    page_buf = bytearray(0x1000)
    src_tail = buf[0x50bb000:0x50bba57]
    page_buf[:len(src_tail)] = src_tail
    for r in ad["rx_runs"]:
        va = int(r["va"], 16)
        if 0x50bb000 <= va < 0x50bc000:
            nb = bytes.fromhex(r["new"])
            page_buf[va - 0x50bb000:va - 0x50bb000 + len(nb)] = nb

    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.mem_map(0x50bb000, 0x1000)
    uc.mem_write(0x50bb000, bytes(page_buf))
    uc.mem_map(0x70000000, 0x2000)
    ret_addr = 0x70001000
    uc.mem_write(ret_addr, struct.pack("<I", 0xd503201f))

    def call(fn_va, x0=0, x19=0x70000100):
        uc.reg_write(UC_ARM64_REG_X0, x0)
        uc.reg_write(UC_ARM64_REG_X19, x19)
        uc.reg_write(UC_ARM64_REG_SP, 0x70001f00)
        uc.reg_write(UC_ARM64_REG_X30, ret_addr)
        uc.emu_start(fn_va, ret_addr)
        return uc.reg_read(UC_ARM64_REG_X0)

    # HAITA wrappers: <2, <3, <0x13
    assert [call(0x50bba58, v) for v in (0, 1, 2, 3)] == [1, 1, 0, 0]
    assert [call(0x50bba64, v) for v in (0, 2, 3, 4)] == [1, 1, 0, 0]
    assert [call(0x50bba70, v) for v in (0, 18, 19, 20)] == [1, 1, 0, 0]
    # PPLUT1..4 clamp: 0..11 preserved, 12..15 clamped to 0
    for val, want in ((0, 0), (8, 8), (11, 11), (12, 0), (15, 0)):
        uc.mem_write(0x70000004, struct.pack("<I", val))
        assert call(0x50bba7c, x0=0x70000000) == want
        uc.mem_write(0x70000204, struct.pack("<I", val))
        assert call(0x50bba8c, x19=0x70000100) == want


@pytest.mark.skipif(CPAPP_PATH is None or not CPAPP_PATH.exists(), reason="ALPK_FW_ROOT not set")
def test_unicorn_cp_mlut_uipc_bridge_dispatch():
    from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB
    from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC

    cd = json.loads(CP_DESIGN.read_text())
    cp = bytearray(CPAPP_PATH.read_bytes())
    assert hashlib.sha256(cp).hexdigest() == cd["cpapp_sha256"]
    delta = 0x108000
    payload_va = int(cd["payload"]["ram_address"], 16)
    payload_fo = payload_va - delta
    raw_bin = CP_BIN.read_bytes()
    assert cp[payload_fo:payload_fo + len(raw_bin)] == b"\x00" * len(raw_bin)
    # Verify all 9 runtime hooks match stock bytes
    for h in cd["runtime_hooks"]:
        fo = int(h["file_off"], 16)
        assert cp[fo:fo + 4] == bytes.fromhex(h["old"]), f"CP hook mismatch at {h['ram_address']}"

    # Emulate k60_mlut_uipc_bridge dispatch targets:
    # Use a Unicorn memory window containing the payload + stubbed targets at stock 0x00A64B04
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(0x01044000, 0x4000)
    uc.mem_write(payload_va, raw_bin)
    uc.mem_map(0x00A64000, 0x1000)
    # Put BX LR at stock 0x00A64B04 (returns cleanly) and hook PC for dispatched targets
    uc.mem_write(0x00A64B04, struct.pack("<H", 0x4770))
    uc.mem_map(0x70000000, 0x2000)
    stop_addr = 0x70001000
    uc.mem_write(stop_addr, struct.pack("<H", 0xBF00))

    bridge = next(int(h["target_va"], 16) for h in cd["runtime_hooks"] if h["target_sym"] == "k60_mlut_uipc_bridge")

    # 1. Unknown magic -> must tail-call stock 0x00A64B04 (which does bx lr -> stop_addr)
    uc.mem_write(0x70000000, struct.pack("<I", 0x12345678))
    uc.reg_write(UC_ARM_REG_R0, 0x70000000)
    uc.reg_write(UC_ARM_REG_SP, 0x70001F00)
    uc.reg_write(UC_ARM_REG_LR, stop_addr | 1)
    uc.emu_start(bridge | 1, 0x00A64B04, count=20)
    assert (uc.reg_read(UC_ARM_REG_PC) & ~1) == 0x00A64B04

    # 2. 'LUT1' magic -> must NOT hit stock 0x00A64B04 (enters k60_mlut_uipc_ctl inside payload)
    uc.mem_write(0x70000000, struct.pack("<I", 0x4C555431))
    uc.reg_write(UC_ARM_REG_R0, 0x70000000)
    uc.reg_write(UC_ARM_REG_SP, 0x70001F00)
    uc.reg_write(UC_ARM_REG_LR, stop_addr | 1)
    uc.emu_start(bridge | 1, 0x00A64B04, count=6)
    pc = uc.reg_read(UC_ARM_REG_PC) & ~1
    assert payload_va <= pc < payload_va + len(raw_bin)
