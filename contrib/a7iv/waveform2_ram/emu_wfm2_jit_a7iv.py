#!/usr/bin/env python3
"""Unicorn AArch64 emulation of `libJit_a7iv_wfm2_apply.so` and `libJit_a7iv_wfm2_putback.so`.

Loads the real compiled ELF `.so` (applying R_AARCH64_RELATIVE relocations), executes
`.init_array[0]` just like `dlopen()`, intercepts Linux AArch64 `svc #0` syscalls and
`libsencore.so` (`dmm_alloc` / `dmm_free` / `sen_dma_transfer`), and verifies:
  - Full apply -> idempotent apply -> putback -> idempotent putback round-trip
  - Exact ASLR-resolved `g_wfm2_ap_env`, W^X gap permissions, relay stubs, bit-exact restore
  - All 15/15 CT6 safety refusals & mid-write failure rollbacks

Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

import json
import os
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_INTR, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn import arm64_const as A64

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
OUT = HERE / "out"
HELPER = REPO / "windows" / "tools" / "camera_tests" / "CT6_memory_read_check" / "helper"

SO_APPLY = HELPER / "libJit_a7iv_wfm2_apply.so"
SO_PUTBACK = HELPER / "libJit_a7iv_wfm2_putback.so"

CP_BASE = 0x00108000
APFW_BASE = 0x7000000000
SENCORE_BASE = 0x7010000000
SO_BASE = 0x7020000000
STACK_BASE = 0x7030000000
DMM_PHYS = 0x440000000
DMM_HOST_VA = 0x7040000000
STOP_ADDR = 0x7030000100

R_AARCH64_RELATIVE = 1027

# Syscalls (Linux AArch64)
NR_openat = 56
NR_close = 57
NR_read = 63
NR_write = 64
NR_munmap = 215
NR_mmap = 222
NR_mprotect = 226


def _cstr(mu: Uc, addr: int) -> str:
    out = bytearray()
    while True:
        b = bytes(mu.mem_read(addr, 1))
        if b == b"\x00":
            break
        out += b
        addr += 1
    return out.decode("utf-8", errors="replace")


class SimState:
    def __init__(self, ap_raw: bytes, cp_raw: bytes, sen_raw: bytes, manifest: dict):
        self.manifest = manifest
        self.ap_base = APFW_BASE
        self.sen_base = SENCORE_BASE
        self.cp_mem = bytearray(cp_raw)
        # Keep only hook pages of appFw.so in a dict[page_va -> bytearray(4096)]
        self.ap_pages: dict[int, bytearray] = {}
        self.ap_page_perms: dict[int, int] = {}
        self.gap_mapped = False
        self.gap_perms: dict[int, int] = {}
        self.gap_foreign = False
        self.sen_pages: dict[int, bytearray] = {}
        self.dmm_phys = DMM_PHYS
        self.dmm_alloc_fail = False
        self.dmm_freed = 0
        self.dmm_handle = 0x42
        self.dev_mem_open_fail = False
        self.dev_mem_mmap_fail = False
        self.dma_read_fail = False
        self.dma_write_corrupt_on = -1
        self.dma_write_count = 0
        self.mprotect_fail_on = -1
        self.mprotect_count = 0
        self.result_exists = False
        self.hide_appfw = False
        self.hide_sencore = False
        self.hook_non_rx = False
        self.writes_to_cp = 0
        self.writes_to_ap = 0
        self.result_buf = bytearray()
        self.maps_pos = 0
        self.open_fds: dict[int, str] = {}
        self.next_fd = 10

        # Populate AP hook pages from real appFw.so
        e_phoff = struct.unpack_from("<Q", ap_raw, 32)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", ap_raw, 54)
        ap_loads = [struct.unpack_from("<IIQQQQQQ", ap_raw, e_phoff + k * e_phentsize) for k in range(e_phnum)]

        def ap_v2o(va: int) -> int:
            for pt, fl, off, v, p, fsz, msz, al in ap_loads:
                if pt == 1 and v <= va < v + fsz:
                    return off + (va - v)
            raise RuntimeError(f"AP VA {va:#x} unmapped")

        for h in manifest["ap"]["hooks"]:
            va = int(h["va"], 16)
            pg = va & ~0xFFF
            if pg not in self.ap_pages:
                o = ap_v2o(pg)
                self.ap_pages[pg] = bytearray(ap_raw[o:o + 0x1000])
                self.ap_page_perms[pg] = UC_PROT_READ | UC_PROT_EXEC

        # Populate libsencore.so prologue pages from real libsencore.so
        import io
        ef = ELFFile(io.BytesIO(sen_raw))
        sen_loads = [s for s in ef.iter_segments() if s["p_type"] == "PT_LOAD"]

        def sen_v2o(va: int) -> int:
            for s in sen_loads:
                if s["p_vaddr"] <= va < s["p_vaddr"] + s["p_filesz"]:
                    return s["p_offset"] + (va - s["p_vaddr"])
            raise RuntimeError(f"libsencore VA {va:#x} unmapped")

        for off in (0xEDA0, 0xEFA4, 0x13D90):
            pg = off & ~0xFFF
            if pg not in self.sen_pages:
                o = sen_v2o(pg)
                self.sen_pages[pg] = bytearray(sen_raw[o:o + 0x1000])

    def build_maps(self) -> bytes:
        lines = []
        if not self.hide_appfw:
            lines.append(f"{self.ap_base:x}-{self.ap_base + 0x050bc000:x} r-xp 00000000 00:01 123 /usr/lib/appFw.so")
            if self.hook_non_rx:
                # Override first hook page line as rw-p
                hp = (self.ap_base + int(self.manifest["ap"]["hooks"][0]["va"], 16)) & ~0xFFF
                lines = [
                    f"{self.ap_base:x}-{hp:x} r-xp 00000000 00:01 123 /usr/lib/appFw.so",
                    f"{hp:x}-{hp + 0x1000:x} rw-p {hp - self.ap_base:08x} 00:01 123 /usr/lib/appFw.so",
                    f"{hp + 0x1000:x}-{self.ap_base + 0x050bc000:x} r-xp {hp + 0x1000 - self.ap_base:08x} 00:01 123 /usr/lib/appFw.so",
                ]
        if self.gap_foreign:
            lines.append(f"{self.ap_base + 0x050bc000:x}-{self.ap_base + 0x050bd000:x} r--p 00000000 00:01 999 /usr/lib/foreign.so")
        elif self.gap_mapped:
            lines.append(f"{self.ap_base + 0x050bc000:x}-{self.ap_base + 0x050c0000:x} r-xp 00000000 00:00 0 ")
            lines.append(f"{self.ap_base + 0x050c0000:x}-{self.ap_base + 0x050c1000:x} rw-p 00000000 00:00 0 ")
        else:
            # Realistic glibc ld.so PROT_NONE reservation between PH[0] and PH[1]
            lines.append(f"{self.ap_base + 0x050bc000:x}-{self.ap_base + 0x050cc000:x} ---p 00000000 00:00 0 ")
        if not self.hide_appfw:
            lines.append(f"{self.ap_base + 0x050cc000:x}-{self.ap_base + 0x08f60000:x} rw-p 050bc000 00:01 123 /usr/lib/appFw.so")
        if not self.hide_sencore:
            lines.append(f"{self.sen_base:x}-{self.sen_base + 0x00030000:x} r-xp 00000000 00:01 124 /usr/lib/libsencore.so")
        return ("\n".join(lines) + "\n").encode("ascii")


def run_so(so_path: Path, st: SimState) -> str:
    st.result_buf = bytearray()
    st.maps_pos = 0
    st.open_fds = {}
    st.next_fd = 10
    st.dmm_freed = 0
    st.dma_write_count = 0
    st.mprotect_count = 0
    maps_bytes = st.build_maps()

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(A64.UC_ARM64_REG_CPACR_EL1, 3 << 20)

    # Map stack & stop sentinel
    mu.mem_map(STACK_BASE, 0x00040000)
    mu.mem_write(STOP_ADDR, struct.pack("<I", 0xD503201F))
    mu.reg_write(A64.UC_ARM64_REG_SP, STACK_BASE + 0x00038000)

    # Map AP hook pages
    for pg, data in st.ap_pages.items():
        mu.mem_map(st.ap_base + pg, 0x1000, st.ap_page_perms[pg])
        mu.mem_write(st.ap_base + pg, bytes(data))

    # Map existing AP gap if already mapped (for idempotency / putback)
    if st.gap_mapped:
        mu.mem_map(st.ap_base + 0x050BC000, 0x5000, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
        for pg, data in st.gap_saved.items():
            mu.mem_write(st.ap_base + pg, bytes(data))

    # Map libsencore.so pages and overwrite entry points with RET for hooking
    for pg, data in st.sen_pages.items():
        mu.mem_map(st.sen_base + pg, 0x1000, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
        mu.mem_write(st.sen_base + pg, bytes(data))

    # Map & relocate the real libJit_*.so
    raw_so = so_path.read_bytes()
    import io
    ef = ELFFile(io.BytesIO(raw_so))
    loads = [s for s in ef.iter_segments() if s["p_type"] == "PT_LOAD"]
    max_end = max((s["p_vaddr"] + s["p_memsz"] + 0xFFF) & ~0xFFF for s in loads)
    mu.mem_map(SO_BASE, max_end, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
    for s in loads:
        if s["p_filesz"]:
            mu.mem_write(SO_BASE + s["p_vaddr"], raw_so[s["p_offset"]:s["p_offset"] + s["p_filesz"]])

    # Apply R_AARCH64_RELATIVE relocations
    for sec in ef.iter_sections():
        if sec.name in (".rela.dyn", ".rela.plt"):
            for rel in sec.iter_relocations():
                if rel["r_info_type"] == R_AARCH64_RELATIVE:
                    mu.mem_write(SO_BASE + rel["r_offset"], struct.pack("<Q", SO_BASE + rel["r_addend"]))

    init_sec = ef.get_section_by_name(".init_array")
    init_fn = struct.unpack("<Q", mu.mem_read(SO_BASE + init_sec["sh_addr"], 8))[0]

    # Hook libsencore functions (only fire when actually called, after prologue guard passes!)
    def on_dmm_alloc(uc, addr, size, ud):
        out_p = uc.reg_read(A64.UC_ARM64_REG_X1)
        if st.dmm_alloc_fail:
            uc.reg_write(A64.UC_ARM64_REG_X0, 0)
        else:
            uc.mem_write(out_p, struct.pack("<I", st.dmm_handle))
            uc.reg_write(A64.UC_ARM64_REG_X0, st.dmm_phys)
        uc.reg_write(A64.UC_ARM64_REG_PC, uc.reg_read(A64.UC_ARM64_REG_X30))

    def on_dmm_free(uc, addr, size, ud):
        st.dmm_freed += 1
        uc.reg_write(A64.UC_ARM64_REG_PC, uc.reg_read(A64.UC_ARM64_REG_X30))

    def on_sen_xfer(uc, addr, size, ud):
        d = uc.reg_read(A64.UC_ARM64_REG_X0) & 0xFFFFFFFF
        src = uc.reg_read(A64.UC_ARM64_REG_X1)
        dst = uc.reg_read(A64.UC_ARM64_REG_X2)
        sz = uc.reg_read(A64.UC_ARM64_REG_X3) & 0xFFFFFFFF
        if d == 0:  # CP -> bounce
            if st.dma_read_fail:
                uc.reg_write(A64.UC_ARM64_REG_X0, 1)
            else:
                off = src - CP_BASE
                buf_off = dst - st.dmm_phys
                uc.mem_write(DMM_HOST_VA + buf_off, bytes(st.cp_mem[off:off + sz]))
                uc.reg_write(A64.UC_ARM64_REG_X0, 0)
        else:  # bounce -> CP
            idx = st.dma_write_count
            st.dma_write_count += 1
            st.writes_to_cp += 1
            off = dst - CP_BASE
            buf_off = src - st.dmm_phys
            data = bytearray(uc.mem_read(DMM_HOST_VA + buf_off, sz))
            if st.dma_write_corrupt_on == idx:
                data[0] ^= 0xFF
            st.cp_mem[off:off + sz] = data
            uc.reg_write(A64.UC_ARM64_REG_X0, 0)
        uc.reg_write(A64.UC_ARM64_REG_PC, uc.reg_read(A64.UC_ARM64_REG_X30))

    mu.hook_add(UC_HOOK_CODE, on_dmm_alloc, begin=st.sen_base + 0xEDA0, end=st.sen_base + 0xEDA4)
    mu.hook_add(UC_HOOK_CODE, on_dmm_free, begin=st.sen_base + 0xEFA4, end=st.sen_base + 0xEFA8)
    mu.hook_add(UC_HOOK_CODE, on_sen_xfer, begin=st.sen_base + 0x13D90, end=st.sen_base + 0x13D94)

    gap_now_mapped = [st.gap_mapped]
    dmm_now_mapped = [False]
    gap_perms_seen: dict[int, int] = {}

    def on_intr(uc, intno, ud):
        if intno != 2:  # SVC on AArch64 Unicorn
            raise RuntimeError(f"Unexpected interrupt {intno} @ {uc.reg_read(A64.UC_ARM64_REG_PC):#x}")
        nr = uc.reg_read(A64.UC_ARM64_REG_X8)
        a0 = uc.reg_read(A64.UC_ARM64_REG_X0)
        a1 = uc.reg_read(A64.UC_ARM64_REG_X1)
        a2 = uc.reg_read(A64.UC_ARM64_REG_X2)
        a3 = uc.reg_read(A64.UC_ARM64_REG_X3)
        a4 = uc.reg_read(A64.UC_ARM64_REG_X4) & 0xFFFFFFFF
        a5 = uc.reg_read(A64.UC_ARM64_REG_X5)
        ret = -38  # ENOSYS

        if nr == NR_openat:
            path = _cstr(uc, a1)
            if path == "/tmp_wbshd/readcheck_result.txt":
                if st.result_exists:
                    ret = -17  # EEXIST
                else:
                    fd = st.next_fd; st.next_fd += 1
                    st.open_fds[fd] = path
                    ret = fd
            elif path == "/proc/self/maps":
                fd = st.next_fd; st.next_fd += 1
                st.open_fds[fd] = path
                st.maps_pos = 0
                ret = fd
            elif path == "/dev/mem":
                if st.dev_mem_open_fail:
                    ret = -2  # ENOENT
                else:
                    fd = st.next_fd; st.next_fd += 1
                    st.open_fds[fd] = path
                    ret = fd
            else:
                raise RuntimeError(f"FORBIDDEN openat({path!r})!")
        elif nr == NR_close:
            st.open_fds.pop(a0 & 0xFFFFFFFF, None)
            ret = 0
        elif nr == NR_read:
            fd = a0 & 0xFFFFFFFF
            if st.open_fds.get(fd) == "/proc/self/maps":
                rem = maps_bytes[st.maps_pos:st.maps_pos + a2]
                if rem:
                    uc.mem_write(a1, rem)
                    st.maps_pos += len(rem)
                ret = len(rem)
            else:
                ret = -9
        elif nr == NR_write:
            fd = a0 & 0xFFFFFFFF
            if st.open_fds.get(fd) == "/tmp_wbshd/readcheck_result.txt":
                st.result_buf += bytes(uc.mem_read(a1, a2))
                ret = a2
            else:
                raise RuntimeError(f"FORBIDDEN write fd={fd}!")
        elif nr == NR_mmap:
            fd = a4 if a4 != 0xFFFFFFFF else -1
            if fd >= 0 and st.open_fds.get(fd) == "/dev/mem":
                if st.dev_mem_mmap_fail or a5 != (st.dmm_phys & ~0xFFF):
                    ret = -12  # ENOMEM
                else:
                    if not dmm_now_mapped[0]:
                        mu.mem_map(DMM_HOST_VA, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
                        dmm_now_mapped[0] = True
                    ret = DMM_HOST_VA
            elif fd == -1 and a0 == st.ap_base + 0x050BC000 and a1 == 0x5000:
                if not gap_now_mapped[0]:
                    mu.mem_map(a0, a1, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
                    gap_now_mapped[0] = True
                st.gap_mapped = True
                gap_perms_seen[0x050BC000] = a2
                ret = a0
            else:
                raise RuntimeError(f"Unexpected mmap addr={a0:#x} len={a1:#x} fd={fd}")
        elif nr == NR_munmap:
            if a0 == DMM_HOST_VA and dmm_now_mapped[0]:
                mu.mem_unmap(DMM_HOST_VA, 0x1000)
                dmm_now_mapped[0] = False
                ret = 0
            elif a0 == st.ap_base + 0x050BC000 and a1 == 0x5000 and gap_now_mapped[0]:
                mu.mem_unmap(a0, a1)
                gap_now_mapped[0] = False
                st.gap_mapped = False
                st.gap_saved = {}
                ret = 0
            else:
                ret = -22
        elif nr == NR_mprotect:
            idx = st.mprotect_count
            st.mprotect_count += 1
            if st.mprotect_fail_on == idx:
                ret = -13  # EACCES
            else:
                prot = a2 & 7
                if st.ap_base + 0x050BC000 <= a0 < st.ap_base + 0x050C1000:
                    gap_perms_seen[a0 - st.ap_base] = prot
                    if a0 == st.ap_base + 0x050BC000 and a1 == 0x4000:
                        st.gap_rx_prot = prot
                        st.gap_rw_prot = UC_PROT_READ | UC_PROT_WRITE
                    mu.mem_protect(a0, a1, prot if prot else UC_PROT_READ)
                else:
                    # Track AP hook page writes when mprotect gives RWX
                    if prot & UC_PROT_WRITE:
                        st.writes_to_ap += 1
                    mu.mem_protect(a0, a1, prot if prot else UC_PROT_READ)
                ret = 0
        else:
            raise RuntimeError(f"Unexpected syscall {nr}!")

        uc.reg_write(A64.UC_ARM64_REG_X0, ret & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_INTR, on_intr)
    mu.reg_write(A64.UC_ARM64_REG_X30, STOP_ADDR)
    mu.emu_start(init_fn, STOP_ADDR, count=5_000_000)

    # Persist AP hook pages and gap contents back into SimState
    for pg in st.ap_pages:
        st.ap_pages[pg] = bytearray(mu.mem_read(st.ap_base + pg, 0x1000))
    if gap_now_mapped[0]:
        st.gap_saved = {
            off: bytearray(mu.mem_read(st.ap_base + off, 0x1000))
            for off in range(0x050BC000, 0x050C1000, 0x1000)
        }
    return st.result_buf.decode("utf-8", errors="replace")


def _read_ap_word(st: SimState, va: int) -> int:
    pg = va & ~0xFFF
    o = va & 0xFFF
    return struct.unpack_from("<I", st.ap_pages[pg], o)[0]


def run_all(cp_path: Path, ap_path: Path, sen_path: Path) -> list[str]:
    manifest = json.loads((OUT / "waveform2_a7iv_v1.json").read_text())
    ap_raw = ap_path.read_bytes()
    cp_raw = cp_path.read_bytes()
    sen_raw = sen_path.read_bytes()
    cp_bin = (OUT / manifest["cp"]["bin"]).read_bytes()
    stub_bin = (OUT / manifest["cp"]["mmu_stub_bin"]).read_bytes()
    ap_bin = (OUT / manifest["ap"]["bin"]).read_bytes()
    passed: list[str] = []

    # 1. Full round-trip: apply -> idempotent apply -> putback -> idempotent putback
    st = SimState(ap_raw, cp_raw, sen_raw, manifest)
    cp_stock_snap = bytes(st.cp_mem)
    ap_stock_snap = {k: bytes(v) for k, v in st.ap_pages.items()}

    out = run_so(SO_APPLY, st)
    assert "VERDICT READY" in out, out
    assert st.dmm_freed == 1 and st.gap_mapped
    assert st.gap_rx_prot == (UC_PROT_READ | UC_PROT_EXEC)
    # Check AP hooks, relays, body, and ASLR-resolved g_wfm2_ap_env
    for i, h in enumerate(manifest["ap"]["hooks"]):
        va = int(h["va"], 16)
        assert _read_ap_word(st, va) == struct.unpack("<I", bytes.fromhex(h["new_hex"]))[0]
        r_pg = st.gap_saved[0x050BC000]
        i0, i1, tgt = struct.unpack_from("<IIQ", r_pg, i * 16)
        assert (i0, i1) == (0x58000050, 0xD61F0200)
        assert tgt == APFW_BASE + 0x050BD000 + int(h["vec_offset"], 16)
    body_bytes = bytes(st.gap_saved[0x050BD000] + st.gap_saved[0x050BE000] + st.gap_saved[0x050BF000])
    assert body_bytes[:0x3000] == ap_bin[:0x3000]
    env_bytes = bytes(st.gap_saved[0x050C0000][:0x88])
    magic, ver, en_wfm, en_lvl = struct.unpack_from("<IIII", env_bytes, 0)
    assert (magic, ver, en_wfm, en_lvl) == (0x31454657, 1, 0, 0)
    # Check CP payload, stub + zero guards, RW zero, and 5 hooks
    assert bytes(st.cp_mem[0x00BA4000 - CP_BASE:0x00BA4000 - CP_BASE + len(cp_bin)]) == cp_bin
    assert bytes(st.cp_mem[0x00108F40 - CP_BASE:0x00108F40 - CP_BASE + len(stub_bin)]) == stub_bin
    assert not any(st.cp_mem[0x00108F20 - CP_BASE:0x00108F40 - CP_BASE])
    assert not any(st.cp_mem[0x00108FA0 - CP_BASE:0x00109000 - CP_BASE])
    assert not any(st.cp_mem[0x001178C0 - CP_BASE:0x00117F00 - CP_BASE])
    for h in manifest["cp"]["hooks"]:
        off = int(h["va"], 16) - CP_BASE
        assert bytes(st.cp_mem[off:off + 4]).hex() == h["new_hex"]
    passed.append("jit_apply_full_and_wx_verified")

    # Idempotent apply
    st.writes_to_cp = st.writes_to_ap = 0
    out2 = run_so(SO_APPLY, st)
    assert "VERDICT NOTHING TO DO" in out2 and st.writes_to_cp == 0 and st.writes_to_ap == 0, out2
    passed.append("jit_apply_idempotent_zero_writes")

    # Putback -> bit-exact restore
    out3 = run_so(SO_PUTBACK, st)
    assert "VERDICT READY" in out3 and not st.gap_mapped, out3
    assert bytes(st.cp_mem) == cp_stock_snap, "CP not restored bit-exact!"
    assert {k: bytes(v) for k, v in st.ap_pages.items()} == ap_stock_snap, "AP not restored bit-exact!"
    passed.append("jit_putback_bit_exact_restore")

    # Idempotent putback
    st.writes_to_cp = st.writes_to_ap = 0
    out4 = run_so(SO_PUTBACK, st)
    assert "VERDICT NOTHING TO DO" in out4 and st.writes_to_cp == 0 and st.writes_to_ap == 0, out4
    passed.append("jit_putback_idempotent_zero_writes")

    # 2. All 15/15 CT6 safety refusals & mid-write rollbacks
    def fresh() -> SimState:
        return SimState(ap_raw, cp_raw, sen_raw, manifest)

    # #1 result_file_exists
    s = fresh(); s.result_exists = True
    assert run_so(SO_APPLY, s) == "" and s.writes_to_cp == 0 and s.writes_to_ap == 0
    passed.append("ct6_refusal_01_result_file_exists")

    # #2 missing_appfw_maps
    s = fresh(); s.hide_appfw = True
    o = run_so(SO_APPLY, s)
    assert "REFUSE missing appFw.so" in o and s.writes_to_cp == 0 and s.writes_to_ap == 0
    passed.append("ct6_refusal_02_missing_appfw_maps")

    # #3 missing_libsencore_maps
    s = fresh(); s.hide_sencore = True
    o = run_so(SO_APPLY, s)
    assert "REFUSE missing libsencore.so" in o and s.writes_to_cp == 0 and s.writes_to_ap == 0
    passed.append("ct6_refusal_03_missing_libsencore_maps")

    # #4 libsencore_prologue_mismatch
    s = fresh(); s.sen_pages[0x13000][0xD90] ^= 0xFF
    o = run_so(SO_APPLY, s)
    assert "REFUSE libsencore.so prologue" in o and s.writes_to_cp == 0 and s.writes_to_ap == 0
    passed.append("ct6_refusal_04_libsencore_prologue_mismatch")

    # #5 ap_hook_unmapped_or_non_rx
    s = fresh(); s.hook_non_rx = True
    o = run_so(SO_APPLY, s)
    assert "REFUSE AP hook unmapped or non-RX" in o and s.writes_to_cp == 0 and s.writes_to_ap == 0
    passed.append("ct6_refusal_05_ap_hook_non_rx")

    # #6 ap_gap_occupied
    s = fresh(); s.gap_foreign = True
    o = run_so(SO_APPLY, s)
    assert "REFUSE AP gap occupied" in o and s.writes_to_cp == 0 and s.writes_to_ap == 0
    passed.append("ct6_refusal_06_ap_gap_occupied")

    # #7 ap_hook_guard_mismatch
    s = fresh()
    h0 = int(manifest["ap"]["hooks"][0]["va"], 16)
    s.ap_pages[h0 & ~0xFFF][h0 & 0xFFF] ^= 0x01
    o = run_so(SO_APPLY, s)
    assert "REFUSE AP hook guard mismatch" in o and s.writes_to_cp == 0 and s.writes_to_ap == 0
    passed.append("ct6_refusal_07_ap_hook_guard_mismatch")

    # #8 cp_dmm_alloc_fail
    s = fresh(); s.dmm_alloc_fail = True
    o = run_so(SO_APPLY, s)
    assert "REFUSE dmm_alloc failed" in o and s.writes_to_cp == 0 and s.writes_to_ap == 0
    passed.append("ct6_refusal_08_cp_dmm_alloc_fail")

    # #9 dev_mem_open_fail
    s = fresh(); s.dev_mem_open_fail = True
    o = run_so(SO_APPLY, s)
    assert "REFUSE /dev/mem open failed" in o and s.dmm_freed == 1 and s.writes_to_cp == 0
    passed.append("ct6_refusal_09_dev_mem_open_fail")

    # #10 dev_mem_mmap_fail
    s = fresh(); s.dev_mem_mmap_fail = True
    o = run_so(SO_APPLY, s)
    assert "REFUSE /dev/mem mmap failed" in o and s.dmm_freed == 1 and s.writes_to_cp == 0
    passed.append("ct6_refusal_10_dev_mem_mmap_fail")

    # #11 cp_dma_read_fail
    s = fresh(); s.dma_read_fail = True
    o = run_so(SO_APPLY, s)
    assert "REFUSE CP DMA read failed" in o and s.writes_to_cp == 0 and s.writes_to_ap == 0
    passed.append("ct6_refusal_11_cp_dma_read_fail")

    # #12 cp_hook_guard_mismatch
    s = fresh()
    s.cp_mem[int(manifest["cp"]["hooks"][0]["va"], 16) - CP_BASE] ^= 0xFF
    o = run_so(SO_APPLY, s)
    assert "REFUSE CP hook/cave guard mismatch" in o and s.writes_to_cp == 0 and s.writes_to_ap == 0
    passed.append("ct6_refusal_12_cp_hook_guard_mismatch")

    # #13 cp_cave_not_zero (test relocated MMU stub slot @ 0x00108F60!)
    s = fresh()
    s.cp_mem[0x00108F60 - CP_BASE] = 0xEE
    o = run_so(SO_APPLY, s)
    assert "REFUSE CP cave not pure zero" in o and s.writes_to_cp == 0 and s.writes_to_ap == 0
    passed.append("ct6_refusal_13_cp_cave_not_zero")

    # #14 cp_write_readback_mismatch -> full rollback to stock!
    s = fresh(); s.dma_write_corrupt_on = 5  # mid-way through CP hook writes (rw=0, pay=1, stub=2, h0=3, h1=4, h2=5)
    o = run_so(SO_APPLY, s)
    assert "VERDICT NOT READY" in o and "rolling back" in o, o
    assert not s.gap_mapped
    assert bytes(s.cp_mem) == cp_stock_snap, "CP rollback failed!"
    assert {k: bytes(v) for k, v in s.ap_pages.items()} == ap_stock_snap
    passed.append("ct6_refusal_14_cp_write_readback_rollback")

    # #15 ap_mprotect_or_write_fail -> full rollback of AP + gap + CP to stock!
    s = fresh(); s.mprotect_fail_on = 4  # gap RX=0, h0 RWX=1, h0 RX=2, h1 RWX=3, h1 RX=4
    o = run_so(SO_APPLY, s)
    assert "VERDICT NOT READY" in o and "rolling back" in o, o
    assert not s.gap_mapped
    assert bytes(s.cp_mem) == cp_stock_snap, "CP rollback after AP fail failed!"
    assert {k: bytes(v) for k, v in s.ap_pages.items()} == ap_stock_snap, "AP rollback failed!"
    passed.append("ct6_refusal_15_ap_mprotect_rollback")

    return passed


def main() -> int:
    res = run_all(
        Path(os.environ["A7IV_CPAPP_B"]),
        Path(os.environ["A7IV_APPFW_SO"]),
        Path(os.environ["A7IV_LIBSENCORE"]),
    )
    for r in res:
        print(f"PASS: {r}")
    print(f"TOTAL: {len(res)}/{len(res)} PASS (OFFLINE-EMULATED ONLY — not yet tested on physical hardware)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
