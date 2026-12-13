#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Offline verifier for A7 IV (ILCE-7M4) 6.02 volatile HsTypeToIndex & drop-in volatile og57cp.

OFFLINE-EMULATED ONLY — not yet tested on physical hardware (zero USB, zero flash, zero network):
1. Disassembles complete HsTypeToIndex (0x00430d5c..0x00430e08) and verifies both
   volatile_hstype_a7iv_602.json and og57cp_volatile_a7iv_v1.json +
   expected_sites_vol_hstype_a7iv.h against unmodified cpapp-b.bin (SHA-256, 4x 16B
   code anchors, 0x0143c9b8==0 guard, and ZERO writes to 0x0143c9b8 / BKID 0x00030072).
2. Emulates HsTypeToIndex in Unicorn ARM32 Thumb-2 across Movie (r0==1, r5 in {2,3}),
   Movie HD, Still modes, AND S&Q modes (r0!=1), confirming Movie 4K returns
   idx=4 while Still & S&Q stay 100% stock (never hitting 0x00430dde FATAL).
3. Emulates all 4 compiled AArch64 ELF helpers (libJit_level{16,17}_volatile_hstype_a7iv_602.so
   and libJit_level{16,17}_og57cp_volatile_a7iv_v1.so) in Unicorn ARM64 across apply,
   idempotent re-run, bit-for-bit putback, 0x0143c9b8!=0 NVRAM guard refusal,
   code-anchor refusal, RAM guard refusal, O_EXCL, and DMA write/readback failures +
   rollback, validating the readcheck_result.txt contract.
4. Verifies byte-for-byte build reproducibility across two isolated build.sh runs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import (
    UC_ARCH_ARM,
    UC_ARCH_ARM64,
    UC_HOOK_CODE,
    UC_HOOK_INTR,
    UC_MODE_ARM,
    UC_MODE_THUMB,
    Uc,
    arm64_const as A64,
    arm_const as A32,
)

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
CP_BASE = 0x108000
EXPECTED_CP_SHA256 = "7b9b137d696e5972d20db7f9119076172ed8e0730805d7f0b4c31b87689e2c2b"

HSTYPE_START, HSTYPE_END = 0x00430D5C, 0x00430E08
FATAL_INSN_ADDR = 0x00430DDE
FATAL_LOG_FN = 0x00A32386
CAMSHADOW_WORD = 0x0143C9B8

ELF_BASE = 0x40000000
STUB_BASE = 0x41000000
STACK_BASE = 0x42000000
STACK_SIZE = 0x20000
DMM_PHYS_BASE = 0x440000000
DMM_BUF_PAGES = 4
RESULT_PATH = "/tmp_wbshd/readcheck_result.txt"

SC_OPENAT = 56
SC_CLOSE = 57
SC_WRITE = 64
SC_GETEUID = 175
SC_MUNMAP = 215
SC_MMAP = 222

DT_STRTAB = 5
DT_SYMTAB = 6
DT_RELA = 7
DT_RELASZ = 8
DT_RELAENT = 9
DT_JMPREL = 23
DT_PLTRELSZ = 2
DT_INIT_ARRAY = 25
DT_INIT_ARRAYSZ = 27
R_AARCH64_RELATIVE = 1027
R_AARCH64_GLOB_DAT = 1025
R_AARCH64_JUMP_SLOT = 1026


def find_cpapp(explicit: str | None) -> Path | None:
    if explicit:
        p = Path(explicit)
        if not p.is_file():
            raise FileNotFoundError(f"cpapp-b.bin not found at {p}")
        return p
    for env_key in ("A7IV_CPAPP_B", "A7IV_CPAPP"):
        if os.environ.get(env_key):
            p = Path(os.environ[env_key])
            if p.is_file():
                return p
    candidates = []
    for env_key in ("A7IV_FW_DIR", "SONY_FW_DIR"):
        env_dir = os.environ.get(env_key)
        if env_dir:
            d = Path(env_dir)
            candidates.extend([
                d / "cpapp-b.bin",
                d / "nflasha8" / "cpapp-b.bin",
                d / "nflasha8_unpacked" / "cpapp-b.bin",
            ])
    candidates.extend([
        REPO_ROOT.parent / "firmwares" / "a7iv" / "cpapp-b.bin",
        REPO_ROOT / "work" / "extracted" / "a7iv_602" / "0700_part_image" / "dev" / "nflasha8_unpacked" / "cpapp-b.bin",
    ])
    for c in candidates:
        if c.is_file():
            return c
    return None


def sparse_code_page_from_designs(standalone: dict) -> dict[int, bytearray]:
    page = bytearray(4096)
    for p in standalone["patches"]:
        a = int(p["ram_address"], 16)
        assert (a & ~0xFFF) == 0x00430000
        page[a & 0xFFF : (a & 0xFFF) + 4] = bytes.fromhex(p["old"])
    for g in standalone["guards"]:
        if g.get("kind") == "code_anchor":
            a = int(g["ram_address"], 16)
            gb = bytes.fromhex(g["bytes"])
            page[a & 0xFFF : (a & 0xFFF) + len(gb)] = gb
    return {0x00430000: page}


def verify_design_metadata(standalone: dict, combined: dict) -> None:
    assert standalone["artifact_sha256"]["cpapp-b.bin"] == combined["artifact_sha256"]["cpapp-b.bin"] == EXPECTED_CP_SHA256
    assert standalone["persistent_writes"] is False and combined["persistent_writes"] is False

    patch_addrs = set()
    for p in standalone["patches"]:
        ram = int(p["ram_address"], 16)
        foff = int(p["file_off"], 16)
        assert ram != CAMSHADOW_WORD, "Design MUST NOT write to 0x0143c9b8 (BKID 0x00030072)"
        assert ram - CP_BASE == foff
        old = bytes.fromhex(p["old"])
        new = bytes.fromhex(p["new"])
        assert len(old) == len(new) == p["length"] == 4
        patch_addrs.add(ram)

    code_guards = [g for g in standalone["guards"] if g.get("kind") == "code_anchor"]
    nvram_guards = [g for g in standalone["guards"] if g.get("kind") == "nvram_guard"]
    assert len(code_guards) == 4
    for g in code_guards:
        ram = int(g["ram_address"], 16)
        foff = int(g["file_off"], 16)
        assert ram - CP_BASE == foff
        assert len(bytes.fromhex(g["bytes"])) == 16
        for pa in patch_addrs:
            assert not (ram < pa + 4 and pa < ram + 16), f"guard {g['id']} overlaps patch"

    assert any(
        int(g["ram_address"], 16) == CAMSHADOW_WORD and g["bytes"] == "00000000"
        for g in nvram_guards
    ), "missing 0x0143c9b8 == 00000000 NVRAM guard"

    combined_addrs = [int(s["ram_address"], 16) for s in combined["sites"]]
    assert CAMSHADOW_WORD not in combined_addrs, "0x0143c9b8 MUST NOT be in combined sites"
    assert set(combined_addrs) == {
        0x00430DA2, 0x00430DA6, 0x00430DAA, 0x00430DAE,
        0x01FAEB0C, 0x01FAEB08, 0x0143C7C0, 0x0143C7BC,
    }
    assert any(
        int(g["ram_address"], 16) == CAMSHADOW_WORD and g["bytes"] == "00000000"
        for g in combined["guards"]
    )

    hdr = (HERE / "expected_sites_vol_hstype_a7iv.h").read_text(encoding="utf-8")
    for addr in ("0x00430da2U", "0x00430da6U", "0x00430daaU", "0x00430daeU", "0x0143c9b8U", "0x01faeb0cU", "0x0143c7bcU"):
        assert addr in hdr, f"missing {addr} in header"


def verify_firmware_and_designs(cp_bytes: bytes, standalone: dict, combined: dict) -> None:
    sha = hashlib.sha256(cp_bytes).hexdigest()
    assert sha == EXPECTED_CP_SHA256, f"cpapp-b.bin SHA mismatch: {sha}"

    for p in standalone["patches"]:
        foff = int(p["file_off"], 16)
        assert cp_bytes[foff : foff + 4] == bytes.fromhex(p["old"]), f"stock mismatch at {p['ram_address']}"

    for g in standalone["guards"]:
        if g.get("kind") == "code_anchor":
            foff = int(g["file_off"], 16)
            assert cp_bytes[foff : foff + 16] == bytes.fromhex(g["bytes"])

    # Verify BKID 0x00030072 -> 0x0143c9a8 mapping in cpapp-b.bin
    bkids = struct.unpack_from("<4I", cp_bytes, 0x00FC2EB4 - CP_BASE)
    cam_ptrs = struct.unpack_from("<4I", cp_bytes, 0x00FC2E6C - CP_BASE)
    assert bkids[0] == 0x00030072 and cam_ptrs[0] == 0x0143C9A8

    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    patched = bytearray(cp_bytes)
    for p in standalone["patches"]:
        foff = int(p["file_off"], 16)
        patched[foff : foff + 4] = bytes.fromhex(p["new"])

    stock_insns = list(md.disasm(cp_bytes[HSTYPE_START - CP_BASE : 0x00430E08 - CP_BASE], HSTYPE_START))
    patch_pre = list(md.disasm(bytes(patched[HSTYPE_START - CP_BASE : 0x00430DB2 - CP_BASE]), HSTYPE_START))
    patch_post = list(md.disasm(bytes(patched[0x00430DBC - CP_BASE : 0x00430E08 - CP_BASE]), 0x00430DBC))
    assert len(stock_insns) == 71, f"unexpected insn count: {len(stock_insns)}"
    lit_table = struct.unpack_from("<3I", cp_bytes, 0x00430E08 - CP_BASE)
    assert lit_table == (1, 2, 4)

    new_slot = [(i.address, f"{i.mnemonic} {i.op_str}") for i in patch_pre if 0x00430DA2 <= i.address < 0x00430DB2]
    assert new_slot == [
        (0x00430DA2, "cmp r0, #1"),
        (0x00430DA4, "bne #0x430dbc"),
        (0x00430DA6, "subs r2, r5, #2"),
        (0x00430DA8, "cmp r2, #1"),
        (0x00430DAA, "it ls"),
        (0x00430DAC, "movls r1, #4"),
        (0x00430DAE, "b.w #0x430dbc"),
    ], f"unexpected patched insns: {new_slot}"
    assert patch_post[0].address == 0x00430DBC

    print(
        f"[PASS] Firmware & design checks: SHA-256 OK, 4 .text sites (16B at 0x00430da2..0x00430db2), "
        f"4x16B code anchors OK, 0x0143c9b8==0 guard OK, BKID 0x00030072->0x0143c9a8 verified, "
        f"HsTypeToIndex 0x00430d5c..0x00430e08 ({len(stock_insns)} stock insns + table {lit_table}) verified"
    )


def run_hstype_thumb(
    cp_bytes: bytes,
    patches: list[tuple[int, bytes]],
    mode_id: int,
    hs_type: int,
    arg2: int,
    arg3: int,
    camshadow_val: int = 0,
) -> tuple[str, int]:
    buf = bytearray(cp_bytes)
    for addr, data in patches:
        buf[addr - CP_BASE : addr - CP_BASE + len(data)] = data

    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(0x100000, 0x2000000)
    uc.mem_write(CP_BASE, bytes(buf))
    uc.mem_write(CAMSHADOW_WORD, struct.pack("<I", camshadow_val))

    sp = 0x2000000
    ret_addr = 0x108000
    uc.mem_write(sp, struct.pack("<I", 0))
    uc.reg_write(A32.UC_ARM_REG_SP, sp)
    uc.reg_write(A32.UC_ARM_REG_LR, ret_addr | 1)
    uc.reg_write(A32.UC_ARM_REG_R0, mode_id)
    uc.reg_write(A32.UC_ARM_REG_R1, hs_type)
    uc.reg_write(A32.UC_ARM_REG_R2, arg2)
    uc.reg_write(A32.UC_ARM_REG_R3, arg3)

    fatal_hits: list[tuple[int, int]] = []
    pcs: list[int] = []

    def hook(emu, addr, size, _):
        if addr == FATAL_INSN_ADDR:
            pcs.append(addr)
        elif addr == FATAL_LOG_FN:
            fatal_hits.append((pcs[-1] if pcs else 0, emu.reg_read(A32.UC_ARM_REG_R2)))
            emu.emu_stop()

    uc.hook_add(UC_HOOK_CODE, hook)
    uc.emu_start(HSTYPE_START | 1, ret_addr, count=5000)
    if fatal_hits:
        return ("FATAL", fatal_hits[0][1])
    return ("OK", uc.reg_read(A32.UC_ARM_REG_R0))


def verify_arm32_unicorn(cp_bytes: bytes, design: dict) -> None:
    patches = [(int(p["ram_address"], 16), bytes.fromhex(p["new"])) for p in design["patches"]]

    movie_cases = 0
    for mode in (0x821, 0x880, 0x8C0, 0x8C1, 0xB21, 0xBC1):
        for hs in (2, 3):
            st = run_hstype_thumb(cp_bytes, [], mode, hs, 3, 0, camshadow_val=0)
            vol0 = run_hstype_thumb(cp_bytes, patches, mode, hs, 3, 0, camshadow_val=0)
            vol3 = run_hstype_thumb(cp_bytes, patches, mode, hs, 3, 0, camshadow_val=3)
            assert st == ("OK", 3)
            assert vol0 == ("OK", 4) and vol3 == ("OK", 4)
            movie_cases += 1

        assert run_hstype_thumb(cp_bytes, [], mode, 7, 3, 0, 0) == ("OK", 3)
        assert run_hstype_thumb(cp_bytes, patches, mode, 7, 3, 0, 0) == ("OK", 3)
        assert run_hstype_thumb(cp_bytes, patches, mode, 7, 3, 0, 3) == ("OK", 3)

    still_sq_cases = 0
    fatal_prevented = 0
    for mode in (0xAE0, 0xAE1, 0xB20, 0xBC0, 0x5000, 0x5002, 0x5020, 0x5200, 0x5400, 0x8000, 0xC000, 0xC100):
        for hs in (2, 3):
            st = run_hstype_thumb(cp_bytes, [], mode, hs, 3, 0, camshadow_val=0)
            leg = run_hstype_thumb(cp_bytes, [], mode, hs, 3, 0, camshadow_val=3)
            vol0 = run_hstype_thumb(cp_bytes, patches, mode, hs, 3, 0, camshadow_val=0)
            vol3 = run_hstype_thumb(cp_bytes, patches, mode, hs, 3, 0, camshadow_val=3)
            assert st == ("OK", 1)
            assert leg == ("FATAL", 0x47F), f"expected FATAL 0x47f on {mode:#x}, got {leg}"
            assert vol0 == ("OK", 1) and vol3 == ("OK", 1)
            fatal_prevented += 1
            still_sq_cases += 1
        for hs in (4, 5, 6, 7, 8, 12):
            st = run_hstype_thumb(cp_bytes, [], mode, hs, 3, 0, camshadow_val=0)
            vol = run_hstype_thumb(cp_bytes, patches, mode, hs, 3, 0, camshadow_val=0)
            assert vol == st and vol[0] == "OK"
            still_sq_cases += 1

    print(
        f"[PASS] ARM32 Thumb-2 Unicorn: {movie_cases} Movie 4K cases -> idx=4 (4 scaler units), "
        f"6 Movie HD -> stock idx=3, {still_sq_cases} Still + S&Q cases -> 100% stock "
        f"(0 FATALs vs {fatal_prevented} FATALs at 0x00430dde under 0x0143c9b8=3)"
    )


def parse_a64_elf(so_bytes: bytes) -> dict:
    assert so_bytes[:4] == b"\x7fELF" and so_bytes[4] == 2 and so_bytes[5] == 1
    e_machine, = struct.unpack_from("<H", so_bytes, 18)
    assert e_machine == 183
    e_phoff = struct.unpack_from("<Q", so_bytes, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", so_bytes, 54)

    loads = []
    dyn_off = dyn_size = 0
    for i in range(e_phnum):
        p_type, p_flags, p_off, p_vaddr, _, p_filesz, p_memsz, _ = struct.unpack_from(
            "<IIQQQQQQ", so_bytes, e_phoff + i * e_phentsize
        )
        if p_type == 1:
            loads.append((p_vaddr, p_off, p_filesz, p_memsz, p_flags))
        elif p_type == 2:
            dyn_off, dyn_size = p_off, p_filesz

    dyn = {}
    for off in range(dyn_off, dyn_off + dyn_size, 16):
        tag, val = struct.unpack_from("<qQ", so_bytes, off)
        if tag == 0:
            break
        dyn[tag] = val

    def va_to_off(va: int) -> int:
        for lv, lo, lfsz, _, _ in loads:
            if lv <= va < lv + lfsz:
                return lo + (va - lv)
        raise ValueError(f"VA {va:#x} not in PT_LOAD")

    strtab_off = va_to_off(dyn[DT_STRTAB])
    symtab_off = va_to_off(dyn[DT_SYMTAB])

    def sym_name(idx: int) -> str:
        st_name, = struct.unpack_from("<I", so_bytes, symtab_off + idx * 24)
        end = so_bytes.find(b"\x00", strtab_off + st_name)
        return so_bytes[strtab_off + st_name : end].decode("ascii")

    relas = []
    for tag_ptr, tag_sz in ((DT_RELA, DT_RELASZ), (DT_JMPREL, DT_PLTRELSZ)):
        if tag_ptr in dyn and tag_sz in dyn:
            off = va_to_off(dyn[tag_ptr])
            for pos in range(off, off + dyn[tag_sz], dyn.get(DT_RELAENT, 24)):
                r_off, r_info, r_add = struct.unpack_from("<QqQ", so_bytes, pos)
                relas.append((r_off, r_info & 0xFFFFFFFF, r_info >> 32, r_add))

    return {"loads": loads, "relas": relas, "sym_name": sym_name, "dyn": dyn}


def check_readcheck_contract(data: bytes, level: int) -> dict:
    text = data.decode("utf-8", "replace")
    lines = text.split("\n")
    head_re = re.match(rb"readcheck 1 level %d\neuid (\d+)\n" % level, data)
    done_re = re.search(rb"== done, bytes written before this line: (\d+)\n\Z", data)
    assert head_re, f"bad header for level {level}: {lines[:2]!r}"
    assert done_re, f"missing/malformed footer: {lines[-3:]!r}"
    assert int(done_re.group(1)) == done_re.start(1), "footer offset mismatch"
    pick = lambda s: next((ln for ln in lines if ln.startswith(s)), None)
    outcome = (
        "UNDO INCOMPLETE"
        if pick("!! UNDO INCOMPLETE") or pick("UNDO INCOMPLETE")
        else "DONE"
        if pick("DONE: ")
        else "NOTHING TO DO"
        if pick("NOTHING TO DO")
        else "NOT DONE"
        if pick("NOT DONE: ")
        else "UNKNOWN"
    )
    return {"bytes": len(data), "outcome": outcome, "text": text}


def run_a64_helper(
    so_bytes: bytes,
    cp_pages: dict[int, bytearray],
    *,
    existing_result: bytes | None = None,
    alloc_fail: bool = False,
    dma_fail_fn=None,
    read_corrupt_fn=None,
) -> tuple[bytes | None, dict[int, bytearray], list[tuple]]:
    info = parse_a64_elf(so_bytes)
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.reg_write(A64.UC_ARM64_REG_CPACR_EL1, 3 << 20)

    max_va = max(v + msz for v, _, _, msz, _ in info["loads"])
    uc.mem_map(ELF_BASE, ((max_va + 0xFFF) & ~0xFFF) + 0x2000)
    for vaddr, foff, filesz, _, _ in info["loads"]:
        if filesz:
            uc.mem_write(ELF_BASE + vaddr, so_bytes[foff : foff + filesz])

    uc.mem_map(STUB_BASE, 0x2000)
    ret_sentinel = STUB_BASE + 0x1000
    stubs = {
        "_Z9dmm_allocjPj": STUB_BASE + 0x100,
        "_Z8dmm_freej": STUB_BASE + 0x110,
        "sen_dma_transfer": STUB_BASE + 0x120,
    }
    for addr in list(stubs.values()) + [ret_sentinel]:
        uc.mem_write(addr, struct.pack("<I", 0xD4200000))

    for r_off, r_type, r_sym, r_add in info["relas"]:
        target_va = ELF_BASE + r_off
        if r_type == R_AARCH64_RELATIVE:
            uc.mem_write(target_va, struct.pack("<Q", ELF_BASE + r_add))
        elif r_type in (R_AARCH64_GLOB_DAT, R_AARCH64_JUMP_SLOT):
            sname = info["sym_name"](r_sym)
            assert sname in stubs, f"unresolved symbol: {sname}"
            uc.mem_write(target_va, struct.pack("<Q", stubs[sname]))
        else:
            raise AssertionError(f"unsupported reloc {r_type}")

    init_va, init_sz = info["dyn"][DT_INIT_ARRAY], info["dyn"][DT_INIT_ARRAYSZ]
    ctor_addrs = [
        struct.unpack("<Q", uc.mem_read(ELF_BASE + init_va + i, 8))[0]
        for i in range(0, init_sz, 8)
    ]
    assert len(ctor_addrs) == 1

    uc.mem_map(STACK_BASE, STACK_SIZE)
    uc.reg_write(A64.UC_ARM64_REG_SP, STACK_BASE + STACK_SIZE - 0x100)

    dmm_mapped_va = 0x50000000
    dmm_is_mapped = False
    files = {}
    if existing_result is not None:
        files[RESULT_PATH] = bytearray(existing_result)
    next_fd = 3
    open_fds: dict[int, str] = {}
    dma_log: list[tuple] = []

    def read_cstr(va: int) -> str:
        out = bytearray()
        while True:
            b = uc.mem_read(va + len(out), 1)[0]
            if b == 0:
                return out.decode("utf-8", "replace")
            out.append(b)

    def hook_intr(emu, intno, _):
        nonlocal next_fd, dmm_is_mapped
        pc = emu.reg_read(A64.UC_ARM64_REG_PC)
        if pc == ret_sentinel:
            emu.emu_stop()
            return
        if pc == stubs["_Z9dmm_allocjPj"]:
            sz = emu.reg_read(A64.UC_ARM64_REG_X0) & 0xFFFFFFFF
            h_ptr = emu.reg_read(A64.UC_ARM64_REG_X1)
            if alloc_fail or sz > DMM_BUF_PAGES * 4096:
                emu.reg_write(A64.UC_ARM64_REG_X0, 0)
            else:
                emu.mem_write(h_ptr, struct.pack("<I", 0x1234))
                emu.reg_write(A64.UC_ARM64_REG_X0, DMM_PHYS_BASE)
            emu.reg_write(A64.UC_ARM64_REG_PC, emu.reg_read(A64.UC_ARM64_REG_X30))
            return
        if pc == stubs["_Z8dmm_freej"]:
            emu.reg_write(A64.UC_ARM64_REG_X0, 0)
            emu.reg_write(A64.UC_ARM64_REG_PC, emu.reg_read(A64.UC_ARM64_REG_X30))
            return
        if pc == stubs["sen_dma_transfer"]:
            direction = emu.reg_read(A64.UC_ARM64_REG_X0) & 0xFFFFFFFF
            src = emu.reg_read(A64.UC_ARM64_REG_X1)
            dst = emu.reg_read(A64.UC_ARM64_REG_X2)
            sz = emu.reg_read(A64.UC_ARM64_REG_X3) & 0xFFFFFFFF
            assert 64 <= sz <= 4096 and (sz & 63) == 0
            dma_log.append((direction, src, dst, sz))
            seq = len(dma_log) - 1
            if dma_fail_fn and dma_fail_fn(seq, direction, src, dst, sz):
                emu.reg_write(A64.UC_ARM64_REG_X0, 1)
                emu.reg_write(A64.UC_ARM64_REG_PC, emu.reg_read(A64.UC_ARM64_REG_X30))
                return
            if direction == 0:
                assert dst == DMM_PHYS_BASE and (src & 63) == 0
                pg, off = src & ~0xFFF, src & 0xFFF
                chunk = bytearray(cp_pages[pg][off : off + sz])
                if read_corrupt_fn:
                    read_corrupt_fn(seq, src, chunk)
                emu.mem_write(dmm_mapped_va, bytes(chunk))
            elif direction == 1:
                assert src == DMM_PHYS_BASE and (dst & 63) == 0
                pg, off = dst & ~0xFFF, dst & 0xFFF
                cp_pages[pg][off : off + sz] = bytes(emu.mem_read(dmm_mapped_va, sz))
            else:
                raise AssertionError(f"bad DMA dir {direction}")
            emu.reg_write(A64.UC_ARM64_REG_X0, 0)
            emu.reg_write(A64.UC_ARM64_REG_PC, emu.reg_read(A64.UC_ARM64_REG_X30))
            return

        sc_num = emu.reg_read(A64.UC_ARM64_REG_X8)
        x0 = emu.reg_read(A64.UC_ARM64_REG_X0)
        x1 = emu.reg_read(A64.UC_ARM64_REG_X1)
        x2 = emu.reg_read(A64.UC_ARM64_REG_X2)
        x5 = emu.reg_read(A64.UC_ARM64_REG_X5)

        if sc_num == SC_OPENAT:
            path = read_cstr(x1)
            flags = x2
            if path == RESULT_PATH and (flags & 0x40) and (flags & 0x80) and path in files:
                emu.reg_write(A64.UC_ARM64_REG_X0, (-17) & 0xFFFFFFFFFFFFFFFF)
            else:
                fd = next_fd
                next_fd += 1
                open_fds[fd] = path
                if path == RESULT_PATH:
                    files[path] = bytearray()
                emu.reg_write(A64.UC_ARM64_REG_X0, fd)
        elif sc_num == SC_WRITE:
            data = bytes(emu.mem_read(x1, x2))
            files[open_fds[x0]].extend(data)
            emu.reg_write(A64.UC_ARM64_REG_X0, len(data))
        elif sc_num == SC_CLOSE:
            open_fds.pop(x0, None)
            emu.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif sc_num == SC_GETEUID:
            emu.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif sc_num == SC_MMAP:
            assert x5 == DMM_PHYS_BASE
            if not dmm_is_mapped:
                emu.mem_map(dmm_mapped_va, ((x1 + 0xFFF) & ~0xFFF))
                dmm_is_mapped = True
            emu.reg_write(A64.UC_ARM64_REG_X0, dmm_mapped_va)
        elif sc_num == SC_MUNMAP:
            emu.reg_write(A64.UC_ARM64_REG_X0, 0)
        else:
            raise AssertionError(f"unexpected syscall {sc_num}")

    uc.hook_add(UC_HOOK_INTR, hook_intr)
    uc.reg_write(A64.UC_ARM64_REG_X30, ret_sentinel)
    uc.emu_start(ctor_addrs[0], ret_sentinel, count=5000000)
    assert uc.reg_read(A64.UC_ARM64_REG_PC) == ret_sentinel

    res = bytes(files[RESULT_PATH]) if RESULT_PATH in files else None
    return res, cp_pages, dma_log


def make_pages(standalone: dict, cp_bytes: bytes | None = None, combined_design: dict | None = None) -> dict[int, bytearray]:
    if cp_bytes is not None:
        code_pg = bytearray(cp_bytes[0x00430000 - CP_BASE : 0x00430000 - CP_BASE + 4096])
    else:
        code_pg = sparse_code_page_from_designs(standalone)[0x00430000]
    pages = {
        0x00430000: code_pg,
        0x0143C000: bytearray(4096),
        0x01FAE000: bytearray(4096),
        0x01FB0000: bytearray(4096),
    }
    if combined_design is not None:
        for s in combined_design["sites"]:
            if s["kind"] == "ram_table":
                a = int(s["ram_address"], 16)
                pages[a & ~0xFFF][a & 0xFFF : (a & 0xFFF) + 4] = bytes.fromhex(s["old"])
        for g in combined_design["guards"]:
            if g.get("kind") == "ram_guard":
                a = int(g["ram_address"], 16)
                b = bytes.fromhex(g["bytes"])
                pages[a & ~0xFFF][a & 0xFFF : (a & 0xFFF) + len(b)] = b
    return pages


def verify_arm64_helpers(standalone: dict, combined_design: dict, cp_bytes: bytes | None = None) -> None:
    so_apply = (HERE / "libJit_level16_volatile_hstype_a7iv_602.so").read_bytes()
    so_putback = (HERE / "libJit_level17_volatile_hstype_a7iv_602.so").read_bytes()
    so_og_apply = (HERE / "libJit_level16_og57cp_volatile_a7iv_v1.so").read_bytes()
    so_og_putback = (HERE / "libJit_level17_og57cp_volatile_a7iv_v1.so").read_bytes()
    for so in (so_apply, so_putback, so_og_apply, so_og_putback):
        assert len(so) <= 65520

    # Part A: standalone .text helpers (levels 16/17)
    pages = make_pages(standalone, cp_bytes)
    stock_code = bytes(pages[0x00430000])
    res, pages, dmas = run_a64_helper(so_apply, pages)
    assert check_readcheck_contract(res, 16)["outcome"] == "DONE"
    assert pages[0x0143C000][0x9B8:0x9BC] == b"\x00\x00\x00\x00"
    assert pages[0x00430000][0xDA2:0xDB2] == bytes.fromhex("01280ad1aa1e012a98bf042100f005b8")
    assert not any(d[0] == 1 and (d[2] & ~0xFFF) == 0x0143C000 for d in dmas)

    res2, pages, dmas2 = run_a64_helper(so_apply, pages)
    assert check_readcheck_contract(res2, 16)["outcome"] == "NOTHING TO DO"
    assert not any(d[0] == 1 for d in dmas2)

    res3, pages, _ = run_a64_helper(so_putback, pages)
    assert check_readcheck_contract(res3, 17)["outcome"] == "DONE"
    assert bytes(pages[0x00430000]) == stock_code

    res4, pages, dmas4 = run_a64_helper(so_putback, pages)
    assert check_readcheck_contract(res4, 17)["outcome"] == "NOTHING TO DO"
    assert not any(d[0] == 1 for d in dmas4)

    # Dirty 0x0143c9b8 refused
    bad_nv = make_pages(standalone, cp_bytes)
    bad_nv[0x0143C000][0x9B8:0x9BC] = bytes.fromhex("03000000")
    res_nv, _, dmas_nv = run_a64_helper(so_apply, bad_nv)
    assert check_readcheck_contract(res_nv, 16)["outcome"] == "NOT DONE"
    assert not any(d[0] == 1 for d in dmas_nv)

    # Bad code anchor refused
    bad_ca = make_pages(standalone, cp_bytes)
    bad_ca[0x00430000][0xD5C] ^= 0xFF
    res_ca, _, dmas_ca = run_a64_helper(so_apply, bad_ca)
    assert check_readcheck_contract(res_ca, 16)["outcome"] == "NOT DONE"
    assert not any(d[0] == 1 for d in dmas_ca)

    # O_EXCL
    excl = make_pages(standalone, cp_bytes)
    res_ex, _, dmas_ex = run_a64_helper(so_apply, excl, existing_result=b"already")
    assert res_ex == b"already" and len(dmas_ex) == 0

    # DMA write failure & readback mismatch -> rollback restores bit-for-bit stock
    rb = make_pages(standalone, cp_bytes)
    res_wf, rb, _ = run_a64_helper(so_apply, rb, dma_fail_fn=lambda seq, d, src, dst, sz: d == 1 and seq == 5)
    assert check_readcheck_contract(res_wf, 16)["outcome"] == "NOT DONE"
    assert bytes(rb[0x00430000]) == stock_code

    rb2 = make_pages(standalone, cp_bytes)
    res_rc, rb2, _ = run_a64_helper(
        so_apply, rb2, read_corrupt_fn=lambda seq, src, chunk: chunk.__setitem__(0xDA2, 0xFF) if seq == 6 else None
    )
    assert check_readcheck_contract(res_rc, 16)["outcome"] == "NOT DONE"
    assert bytes(rb2[0x00430000]) == stock_code

    # Part B: drop-in volatile og57cp helpers
    og_pages = make_pages(standalone, cp_bytes, combined_design)
    og_snap = {k: bytes(v) for k, v in og_pages.items()}
    res_og1, og_pages, dmas_og1 = run_a64_helper(so_og_apply, og_pages)
    assert check_readcheck_contract(res_og1, 16)["outcome"] == "DONE"
    # Confirm ZERO writes to 0x0143c9b8 (offset 0x9b8 in 0x0143c000, line 0x0143c980)
    assert og_pages[0x0143C000][0x9B8:0x9BC] == b"\x00\x00\x00\x00"
    assert not any(d[0] == 1 and d[2] == 0x0143C980 for d in dmas_og1)
    assert og_pages[0x00430000][0xDA2:0xDB2] == bytes.fromhex("01280ad1aa1e012a98bf042100f005b8")
    assert og_pages[0x0143C000][0x7BC:0x7C4] == bytes.fromhex("8016000f3f040000")
    assert og_pages[0x01FAE000][0xB08:0xB10] == bytes.fromhex("3f040000e00bfb01")

    res_og2, og_pages, dmas_og2 = run_a64_helper(so_og_apply, og_pages)
    assert check_readcheck_contract(res_og2, 16)["outcome"] == "NOTHING TO DO"
    assert not any(d[0] == 1 for d in dmas_og2)

    res_og3, og_pages, _ = run_a64_helper(so_og_putback, og_pages)
    assert check_readcheck_contract(res_og3, 17)["outcome"] == "DONE"
    for pg, snap in og_snap.items():
        assert bytes(og_pages[pg]) == snap, f"og57cp putback mismatch on page {pg:#x}"

    bad_rg = make_pages(standalone, cp_bytes, combined_design)
    bad_rg[0x01FB0000][0xBE0] = 0xAA
    res_rg, _, dmas_rg = run_a64_helper(so_og_apply, bad_rg)
    assert check_readcheck_contract(res_rg, 16)["outcome"] == "NOT DONE"
    assert not any(d[0] == 1 for d in dmas_rg)

    og_rb = make_pages(standalone, cp_bytes, combined_design)
    failed_once = []

    def fail_first_143c7c0(seq, d, src, dst, sz):
        if d == 1 and dst == 0x0143C7C0 and not failed_once:
            failed_once.append(seq)
            return True
        return False

    res_og_rb, og_rb, _ = run_a64_helper(
        so_og_apply, og_rb, dma_fail_fn=fail_first_143c7c0
    )
    assert check_readcheck_contract(res_og_rb, 16)["outcome"] == "NOT DONE"
    for pg, snap in og_snap.items():
        assert bytes(og_rb[pg]) == snap, f"og57cp rollback mismatch on page {pg:#x}"

    print(
        "[PASS] ARM64 .so Unicorn: 14/14 cases passed across standalone & "
        "drop-in volatile og57cp — bit-for-bit putback, 0x0143c9b8 untouched, guards & rollback verified"
    )


def verify_reproducibility() -> None:
    names = (
        "libJit_level16_volatile_hstype_a7iv_602.so",
        "libJit_level17_volatile_hstype_a7iv_602.so",
        "libJit_level16_og57cp_volatile_a7iv_v1.so",
        "libJit_level17_og57cp_volatile_a7iv_v1.so",
    )
    env = os.environ.copy()
    if "ZIG_PY" not in env and "ZIG" not in env:
        env["ZIG_PY"] = sys.executable
    with tempfile.TemporaryDirectory(prefix="a7iv_vol_hstype_repro_") as tmp:
        b1 = Path(tmp) / "b1"
        b2 = Path(tmp) / "b2"
        subprocess.run(["sh", str(HERE / "build.sh"), str(b1)], check=True, env=env)
        subprocess.run(["sh", str(HERE / "build.sh"), str(b2)], check=True, env=env)
        for name in names:
            h_comm = hashlib.sha256((HERE / name).read_bytes()).hexdigest()
            h1 = hashlib.sha256((b1 / name).read_bytes()).hexdigest()
            h2 = hashlib.sha256((b2 / name).read_bytes()).hexdigest()
            assert h_comm == h1 == h2, f"reproducibility mismatch for {name}: {h_comm} vs {h1} vs {h2}"
    print("[PASS] 2-build reproducibility: all 4 .so helpers match committed SHA-256 byte-for-byte")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cpapp", help="Path to A7 IV 6.02 cpapp-b.bin")
    ap.add_argument("--allow-missing-cpapp", action="store_true", help="Run metadata, ARM64 .so, and repro checks if cpapp-b.bin is absent")
    args = ap.parse_args()

    standalone = json.loads((HERE / "volatile_hstype_a7iv_602.json").read_text(encoding="utf-8"))
    combined = json.loads((HERE / "og57cp_volatile_a7iv_v1.json").read_text(encoding="utf-8"))
    verify_design_metadata(standalone, combined)

    cp_path = find_cpapp(args.cpapp)
    cp_bytes = cp_path.read_bytes() if cp_path is not None else None
    if cp_bytes is None:
        if not args.allow_missing_cpapp:
            raise FileNotFoundError("cpapp-b.bin not found; pass --cpapp <path> or set A7IV_CPAPP_B/A7IV_FW_DIR/SONY_FW_DIR")
        print("[INFO] cpapp-b.bin not on disk; skipping ARM32 Thumb-2 firmware emulation")
    else:
        verify_firmware_and_designs(cp_bytes, standalone, combined)
        verify_arm32_unicorn(cp_bytes, standalone)

    verify_arm64_helpers(standalone, combined, cp_bytes)
    verify_reproducibility()
    return 0


if __name__ == "__main__":
    sys.exit(main())
