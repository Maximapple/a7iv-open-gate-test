# SPDX-License-Identifier: GPL-3.0-only
"""Tests for nrmenu_a7iv_v1 (v2 async in-camera NR Custom Key menu + 2560p PB classifiers on Sony A7 IV 6.02).

Covers:
  - Design JSON sync, header consistency, ELF size <= 65520 B, DT_NEEDED=[], zero forbidden refs, leak scan.
  - Disjointness from dsqmenu_v7, big6_v1, and all appFw.so designs + Custom Key Tab 7 group/slot verification.
  - CLI/runner/launcher/desktop UI wiring + --selftest / --dry-run.
  - AArch64 Unicorn PB_BLOCK execution with real appFw.so + libObj.so:
    * nr_avail / nr_get perform ZERO DMA, DMM, or /dev/mem calls (cached d->active).
    * Null-guarded sysmode(), libObj.so G_INST/G_MKTEXT runtime label installation.
    * 5-state DMA commit (Stock, NR Off, NR+LIM Off, 3DNR Off, Spatial Off), shooting() guard, adjacent-word guard refusal.
  - AArch64 Unicorn 2560p playback classifier verification before and after s0_patches.
  - AArch64 Unicorn libJit_level{36,37,38}_nrmenu_a7iv_v1.so lifecycle, idempotence, refusal, and rollback.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import struct
import subprocess
import sys
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parent.parent
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
DES = ROOT / "windows/tools/modding/designs"
sys.path.insert(0, str(CT6))
sys.path.insert(0, str(CT6.parent / "CT1_usb_first_contact"))
import ct6_level1_run as R  # noqa: E402

DESIGN = DES / "nrmenu_a7iv_v1.json"
CONTRIB_DESIGN = ROOT / "contrib/a7iv/nrmenu/nrmenu_a7iv_v1.json"
HEADER = ROOT / "contrib/a7iv/nrmenu/expected_pb_nrmenu_a7iv_v1.h"
HAS_UNICORN = importlib.util.find_spec("unicorn") is not None

RW_DELTA = 0x10000
APPFW_DLSYM = 0x17166A0
APPFW_SYSTEM_MODE = 0x28ECDF8
LIBOBJ_INST = 0x170A5C
LIBOBJ_MKTEXT = 0x11FFEC
LIBOBJ_IMPL = 0x2D1160
LINE_NRV = 0x0143CA40
LINE_NRS = 0x01A39180

G_INST = (0xB0000B00, 0xF940AC00, 0xF100001F, 0xB0000B00, 0x91058000, 0x9A9F1000, 0xD65F03C0)
G_MKTEXT = (0xA9BB7BFD, 0x910003FD, 0xA90153F3, 0xAA0003F4, 0xAA0103E0, 0xA9025BF5, 0xAA0103F5, 0xAA0203F6)


def _foff_for_va(va: int) -> int:
    return va - RW_DELTA if va >= 0x50CC000 else va


def _align_up(n: int, a: int = 0x1000) -> int:
    return (n + a - 1) & ~(a - 1)


def _load_appfw_pages(design: dict, node_addrs: dict[int, int]) -> tuple[dict[int, bytearray], bytes]:
    app_env = os.environ.get("A7IV_APPFW")
    app_bytes = Path(app_env).read_bytes() if app_env and Path(app_env).is_file() else None
    pages: dict[int, bytearray] = {}

    def ensure_pg(va: int) -> None:
        pg = va & ~0xFFF
        if pg in pages:
            return
        foff = _foff_for_va(pg)
        if app_bytes is not None and foff + 0x1000 <= len(app_bytes):
            pages[pg] = bytearray(app_bytes[foff:foff + 0x1000])
        else:
            pages[pg] = bytearray(0x1000)

    def put_bytes(va: int, b: bytes) -> None:
        for i, byte in enumerate(b):
            ensure_pg(va + i)
            pages[(va + i) & ~0xFFF][(va + i) & 0xFFF] = byte

    # Ensure ELF magic header + all guards/patches/label slots/ptrs/trees are backed
    ensure_pg(0)
    for k in ("s0_guards", "ds_guards", "s0_patches", "ds_patches", "label_slots"):
        pass
    if app_bytes is None:
        put_bytes(0, bytes.fromhex("7f454c46020101030000000000000000"))
        for g in design["s0_guards"] + design["ds_guards"]:
            put_bytes(int(g["va"], 16), bytes.fromhex(g["bytes"]))
        for p in design["s0_patches"] + design["ds_patches"]:
            put_bytes(int(p["va"], 16), bytes.fromhex(p["old"]))
        for lb in design["label_slots"]:
            put_bytes(int(lb["va"], 16), bytes.fromhex(lb["old"]))
    else:
        for item in design["s0_guards"] + design["ds_guards"] + design["s0_patches"] + design["ds_patches"] + design["label_slots"]:
            va = int(item["va"], 16)
            ensure_pg(va)
            ensure_pg(va + 16)
        for p in design["ptrs"]:
            ensure_pg(int(p["va"], 16))

    # Build a synthetic 2-node RB-tree at container_va (0x76142c8) so pb_tree finds 0x2160082 & 0x2160083
    cont_va = int(design["trees"][0]["container_va"], 16)
    ensure_pg(cont_va + 0x10)
    root_off = (cont_va + 0x10) & 0xFFF
    orig_root = bytes(pages[(cont_va + 0x10) & ~0xFFF][root_off:root_off + 8])
    for n_va in node_addrs.values():
        ensure_pg(n_va)
    put_bytes(node_addrs[0x2160082] + 0x10, struct.pack("<QQ", 0, node_addrs[0x2160083]))
    put_bytes(node_addrs[0x2160082] + 0x20, struct.pack("<II", 0x2160082, 1093))
    put_bytes(node_addrs[0x2160083] + 0x10, struct.pack("<QQ", 0, 0))
    put_bytes(node_addrs[0x2160083] + 0x20, struct.pack("<II", 0x2160083, 1093))
    return pages, orig_root


def _emulate_pb_elf(
    so_path: Path,
    design: dict,
    pages: dict[int, bytearray],
    node_addrs: dict[int, int],
    orig_root: bytes = b"\x00" * 8,
    fail_on_pwrite_idx: int | None = None,
    extra_maps: dict[int, bytes] | None = None,
    pre_maps: dict[int, bytes] | None = None,
) -> str:
    from unicorn import UC_ARCH_ARM64, UC_HOOK_INTR, UC_MODE_ARM, Uc
    from unicorn.arm64_const import (
        UC_ARM64_REG_CPACR_EL1, UC_ARM64_REG_LR, UC_ARM64_REG_SP,
        UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_X8,
    )

    elf = so_path.read_bytes()
    ef = ELFFile(so_path.open("rb"))
    app_base = 0x10000000
    lib_base = 0x20000000
    stack_base = 0x30000000
    halt_addr = 0x31000000
    mmap_next = [0x40000000]

    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.reg_write(UC_ARM64_REG_CPACR_EL1, uc.reg_read(UC_ARM64_REG_CPACR_EL1) | (3 << 20))

    # Populate ptrs with runtime app_base + old_target before emulation and restore relative on exit
    ptr_vas = [int(p["va"], 16) for p in design["ptrs"]]
    for p in design["ptrs"]:
        va = int(p["va"], 16)
        v = struct.unpack_from("<Q", pages[va & ~0xFFF], va & 0xFFF)[0]
        if v < 0x10000000:
            struct.pack_into("<Q", pages[va & ~0xFFF], va & 0xFFF, app_base + int(p["old_target"], 16))
    cont_va = int(design["trees"][0]["container_va"], 16)
    struct.pack_into("<Q", pages[(cont_va + 0x10) & ~0xFFF], (cont_va + 0x10) & 0xFFF, node_addrs[0x2160082])

    mapped_regions: list[tuple[int, int]] = []
    for pg in sorted(pages):
        addr = app_base + pg
        uc.mem_map(addr, 0x1000)
        uc.mem_write(addr, bytes(pages[pg]))
        mapped_regions.append((addr, addr + 0x1000))
    for k, n_va in node_addrs.items():
        # Update node pointers to live virtual addresses
        if k == 0x2160082:
            uc.mem_write(app_base + n_va + 0x18, struct.pack("<Q", app_base + node_addrs[0x2160083]))
    # Keep tree root pointing to app_base + node_addrs[0x2160082]
    uc.mem_write(app_base + cont_va + 0x10, struct.pack("<Q", app_base + node_addrs[0x2160082]))

    loads = [s for s in ef.iter_segments() if s["p_type"] == "PT_LOAD"]
    lib_lo = min(s["p_vaddr"] & ~0xFFF for s in loads)
    lib_hi = max(_align_up(s["p_vaddr"] + s["p_memsz"]) for s in loads)
    uc.mem_map(lib_base + lib_lo, lib_hi - lib_lo)
    for s in loads:
        uc.mem_write(lib_base + s["p_vaddr"], elf[s["p_offset"]:s["p_offset"] + s["p_filesz"]])
    mapped_regions.append((lib_base + lib_lo, lib_base + lib_hi))

    for t in (".rela.dyn", ".rela.plt"):
        sec = ef.get_section_by_name(t)
        if sec:
            for r in sec.iter_relocations():
                if r["r_info_type"] == 1027:
                    uc.mem_write(lib_base + r["r_offset"], struct.pack("<Q", lib_base + r["r_addend"]))

    uc.mem_map(stack_base, 0x20000)
    uc.mem_map(halt_addr, 0x1000)
    uc.reg_write(UC_ARM64_REG_SP, stack_base + 0x18000)
    if pre_maps:
        for addr, data_bytes in pre_maps.items():
            uc.mem_map(addr, len(data_bytes))
            uc.mem_write(addr, data_bytes)
            mapped_regions.append((addr, addr + len(data_bytes)))
        mmap_next[0] = max(mmap_next[0], max(a + len(b) + 0x1000 for a, b in pre_maps.items()))

    maps_text = (
        f"{app_base:08x}-{app_base + 0x50cc000:08x} r-xp 00000000 00:00 0 /vendor/lib/appFw.so\n"
        f"{app_base + 0x50cc000:08x}-{app_base + 0x8f60000:08x} rw-p 050bc000 00:00 0 /vendor/lib/appFw.so\n"
        f"{lib_base + lib_lo:08x}-{lib_base + lib_hi:08x} r-xp 00000000 00:00 0 /jit/libJit.so\n"
    ).encode("ascii")

    fds: dict[int, dict] = {}
    nfd = [20]
    out_chunks: list[bytes] = []
    new_mmaps: list[tuple[int, int]] = []
    pw_cnt = [0]

    def _is_mapped(addr: int, n: int) -> bool:
        return any(lo <= addr and addr + n <= hi for lo, hi in mapped_regions)

    def _hook_intr(uc_, intno, _):
        if intno != 2:
            return
        nr = uc_.reg_read(UC_ARM64_REG_X8)
        x0, x1, x2, x3 = (uc_.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3))
        if nr == 56:
            raw_p = bytearray()
            while len(raw_p) < 256:
                b = bytes(uc_.mem_read(x1 + len(raw_p), 1))
                if b == b"\x00":
                    break
                raw_p.extend(b)
            path = raw_p.decode("latin1")
            if path in ("/proc/self/maps", "/proc/self/mem") or path.endswith("readcheck_result.txt"):
                fd = nfd[0]
                nfd[0] += 1
                fds[fd] = {"path": path, "pos": 0, "flags": x2}
                uc_.reg_write(UC_ARM64_REG_X0, fd)
            else:
                uc_.reg_write(UC_ARM64_REG_X0, (-2) & 0xFFFFFFFFFFFFFFFF)
        elif nr == 57:
            fds.pop(x0, None)
            uc_.reg_write(UC_ARM64_REG_X0, 0)
        elif nr == 63:
            info = fds.get(x0)
            if info and info["path"] == "/proc/self/maps":
                pos = info["pos"]
                chunk = maps_text[pos:pos + x2]
                uc_.mem_write(x1, chunk)
                info["pos"] += len(chunk)
                uc_.reg_write(UC_ARM64_REG_X0, len(chunk))
            else:
                uc_.reg_write(UC_ARM64_REG_X0, 0)
        elif nr == 64:
            data = bytes(uc_.mem_read(x1, x2))
            if x0 in (1, 2) or (x0 in fds and fds[x0]["path"].endswith("readcheck_result.txt")):
                out_chunks.append(data)
            uc_.reg_write(UC_ARM64_REG_X0, x2)
        elif nr == 67:
            if x0 in fds and fds[x0]["path"] == "/proc/self/mem" and _is_mapped(x3, x2):
                uc_.mem_write(x1, bytes(uc_.mem_read(x3, x2)))
                uc_.reg_write(UC_ARM64_REG_X0, x2)
            else:
                uc_.reg_write(UC_ARM64_REG_X0, (-14) & 0xFFFFFFFFFFFFFFFF)
        elif nr == 68:
            if x0 in fds and fds[x0]["path"] == "/proc/self/mem" and (fds[x0]["flags"] & 3) != 0 and _is_mapped(x3, x2):
                pw_cnt[0] += 1
                if fail_on_pwrite_idx is not None and pw_cnt[0] == fail_on_pwrite_idx:
                    uc_.reg_write(UC_ARM64_REG_X0, (-14) & 0xFFFFFFFFFFFFFFFF)
                else:
                    uc_.mem_write(x3, bytes(uc_.mem_read(x1, x2)))
                    uc_.reg_write(UC_ARM64_REG_X0, x2)
            else:
                uc_.reg_write(UC_ARM64_REG_X0, (-1) & 0xFFFFFFFFFFFFFFFF)
        elif nr == 222:
            sz = _align_up(x1 or 0x1000)
            addr = mmap_next[0]
            mmap_next[0] += sz + 0x1000
            uc_.mem_map(addr, sz)
            mapped_regions.append((addr, addr + sz))
            new_mmaps.append((addr, sz))
            uc_.reg_write(UC_ARM64_REG_X0, addr)
        elif nr == 215:
            uc_.reg_write(UC_ARM64_REG_X0, 0)
        elif nr in (48, 83, 175, 178):
            uc_.reg_write(UC_ARM64_REG_X0, 0 if nr == 175 else 1000 if nr == 178 else (-2 & 0xFFFFFFFFFFFFFFFF))
        elif nr in (93, 94):
            uc_.emu_stop()
        else:
            uc_.reg_write(UC_ARM64_REG_X0, (-38) & 0xFFFFFFFFFFFFFFFF)

    uc.hook_add(UC_HOOK_INTR, _hook_intr)
    init_arr = ef.get_section_by_name(".init_array")
    assert init_arr is not None
    (init_fn,) = struct.unpack("<Q", uc.mem_read(lib_base + init_arr["sh_addr"], 8))
    uc.reg_write(UC_ARM64_REG_LR, halt_addr)
    uc.emu_start(init_fn, halt_addr, count=20_000_000)

    for pg in pages:
        pages[pg][:] = bytes(uc.mem_read(app_base + pg, 0x1000))
    root_off = (cont_va + 0x10) & 0xFFF
    pages[(cont_va + 0x10) & ~0xFFF][root_off:root_off + 8] = orig_root
    for va in ptr_vas:
        pg = va & ~0xFFF
        (v,) = struct.unpack_from("<Q", pages[pg], va & 0xFFF)
        if app_base <= v < app_base + 0x10000000:
            struct.pack_into("<Q", pages[pg], va & 0xFFF, v - app_base)
    n0_va = node_addrs[0x2160082] + 0x18
    (nv,) = struct.unpack_from("<Q", pages[n0_va & ~0xFFF], n0_va & 0xFFF)
    if app_base <= nv < app_base + 0x10000000:
        struct.pack_into("<Q", pages[n0_va & ~0xFFF], n0_va & 0xFFF, nv - app_base)
    if extra_maps is not None:
        for addr, sz in new_mmaps:
            extra_maps[addr] = bytes(uc.mem_read(addr, sz))
    return b"".join(out_chunks).decode("utf8", "replace")


class NrMenuA7ivTests(unittest.TestCase):
    def test_design_header_elf_pins_and_no_forbidden_refs(self):
        design = json.loads(DESIGN.read_text(encoding="utf8"))
        self.assertEqual(design, json.loads(CONTRIB_DESIGN.read_text(encoding="utf8")))
        self.assertEqual(design["design"], "nrmenu_a7iv_v1")
        self.assertFalse(design["persistent_writes"])
        block = bytes.fromhex(design["block"]["image"])
        self.assertEqual(hashlib.sha256(block).hexdigest(), design["block"]["sha256"])

        hdr = HEADER.read_text(encoding="utf8")
        self.assertIn('#define PB_DESIGN "nrmenu_a7iv_v1"', hdr)
        self.assertEqual(R.DESIGN_BUILD["nrmenu_a7iv_v1"], design["build_id"])
        body = re.search(r"pb_block\[PB_BLOCK_BYTES\] = \{(.*?)\n\};", hdr, re.S).group(1)
        self.assertEqual(bytes(int(x, 16) for x in re.findall(r"0x([0-9a-f]{2})", body)), block)

        # Zero stock setter/commit/avail calls & zero forbidden flash/DMA paths
        for stock_fn in (0x1C4E61C, 0x1CC14E0, 0x1CD5F98, 0x1C4E45C):
            self.assertNotIn(stock_fn.to_bytes(4, "little"), block, hex(stock_fn))
        for bad_s in (b"/dev/pcidma", b"/setting/mode", b"ld.so.preload"):
            self.assertNotIn(bad_s, block)

        for lvl in (36, 37, 38):
            name, sha = R.DESIGN_LIBS["nrmenu_a7iv_v1"][lvl]
            p = CT6 / "helper" / name
            blob = p.read_bytes()
            self.assertLessEqual(len(blob), 65520, name)
            self.assertEqual(hashlib.sha256(blob).hexdigest(), sha, name)
            ef = ELFFile(p.open("rb"))
            dyn = ef.get_section_by_name(".dynamic")
            needed = [t.needed for t in dyn.iter_tags() if t.entry.d_tag == "DT_NEEDED"] if dyn else []
            self.assertEqual(needed, [])
            for marker in (b"/" b"Users" b"/", b"." b"paradev", b"camera_" b"private", b"D08D601F" b"53D9", b"/" b"tmp" b"/"):
                self.assertNotIn(marker, blob)

    def test_custom_key_slot_and_design_disjointness(self):
        nr = json.loads(DESIGN.read_text(encoding="utf8"))
        # Custom Key Tab 7 group[7] slot 3 (0x3fa03bc), cnt 3->4 (0x3fa0064)
        self.assertEqual(nr["custom_key"]["tab"], 7)
        self.assertEqual(nr["custom_key"]["group_index"], 7)
        self.assertEqual(nr["custom_key"]["slot"], 3)
        self.assertEqual(nr["custom_key"]["data_index"], "0x43f")
        dsq = json.loads((DES / "dsqmenu_v7.json").read_text(encoding="utf8"))
        dsq_vas = {p["file_off"] for p in dsq["patches"]}
        self.assertNotIn("0x3fa03bc", dsq_vas)
        self.assertNotIn("0x3fa0064", dsq_vas)

        ours: list[tuple[int, int, str]] = []
        for k in ("s0_patches", "ds_patches"):
            for it in nr[k]:
                off = int(it["file_off"], 16)
                ours.append((off, off + len(bytes.fromhex(it["old"])), it["va"]))
        for it in nr["label_slots"]:
            off = int(it["file_off"], 16)
            ours.append((off, off + 4, it["va"]))
        for ptr in nr["ptrs"]:
            off = int(ptr["file_off"], 16)
            ours.append((off, off + 8, ptr["va"]))

        for jp in sorted(DES.glob("*.json")):
            if jp.name == DESIGN.name:
                continue
            doc = json.loads(jp.read_text(encoding="utf8"))
            if doc.get("target_library") != "appFw.so" and doc.get("design") not in ("dsqmenu_v7", "big6_v1"):
                continue
            other = []
            for key in ("patches", "s0_patches", "ds_patches"):
                for item in doc.get(key, []):
                    if item.get("binary", "appFw.so") != "appFw.so" or "file_off" not in item:
                        continue
                    off = int(item["file_off"], 16)
                    ln = len(bytes.fromhex(item["old"])) if isinstance(item.get("old"), str) else int(item.get("length", 4))
                    other.append((off, off + ln, item.get("va", item.get("file_off"))))
            for ptr in doc.get("ptrs", doc.get("pointers", [])):
                off = int(ptr["file_off"], 16)
                other.append((off, off + 8, ptr.get("va")))
            for os_, oe, ova in ours:
                for xs, xe, xva in other:
                    self.assertFalse(os_ < xe and xs < oe, f"{ova} overlaps {jp.name} {xva}")

    def test_cli_launchers_kit_options_and_selftest(self):
        ui = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf8"))
        self.assertIn("--nr-menu", ui["extra"])
        act_args = [tuple(a["args"]) for a in ui["actions"]]
        for act in (("--nr-menu-check",), ("--nr-menu-only",), ("--nr-menu-putback",)):
            self.assertIn(act, act_args)
        for rel in ("macos/nrmenu_check.command", "macos/nrmenu_apply.command", "macos/nrmenu_putback.command",
                    "windows/nrmenu_check.cmd", "windows/nrmenu_apply.cmd", "windows/nrmenu_putback.cmd"):
            self.assertTrue((ROOT / rel).is_file(), rel)
        for cmd in (["--nr-menu-check", "--selftest"], ["--nr-menu-only", "--selftest"],
                    ["--nr-menu-putback", "--selftest"], ["--nr-menu-only", "--dry-run"],
                    ["--nr-on", "--no-ddx-fix", "--nr-menu", "--selftest"]):
            r = subprocess.run([sys.executable, "-I", "-B", str(CT6 / "open_gate_apply.py"), *cmd],
                               capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, f"{cmd}: {r.stderr}")

    @unittest.skipUnless(HAS_UNICORN, "unicorn missing")
    def test_pb_block_v2_async_zero_dma_in_getters_and_5state_commit(self):
        from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM, Uc
        from unicorn.arm64_const import (
            UC_ARM64_REG_CPACR_EL1, UC_ARM64_REG_LR, UC_ARM64_REG_PC, UC_ARM64_REG_SP,
            UC_ARM64_REG_W0, UC_ARM64_REG_W3, UC_ARM64_REG_X0, UC_ARM64_REG_X1,
            UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_X8,
        )

        design = json.loads(DESIGN.read_text(encoding="utf8"))
        block = bytearray(bytes.fromhex(design["block"]["image"]))
        entries = {k: int(v, 16) for k, v in design["block"]["entries"].items()}

        app_base = 0x10000000
        libobj_base = 0x20000000
        code_base = 0x30000000
        data_base = 0x30100000
        stack_base = 0x30200000
        halt_addr = 0x30300000
        stub_base = 0x30400000
        dmm_phys = 0x410000000

        uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        uc.reg_write(UC_ARM64_REG_CPACR_EL1, uc.reg_read(UC_ARM64_REG_CPACR_EL1) | (3 << 20))
        for addr, sz in ((app_base, 0x4100000), (libobj_base, 0x300000), (code_base, 0x10000),
                         (data_base, 0x2000), (stack_base, 0x20000), (halt_addr, 0x1000),
                         (stub_base, 0x1000), (dmm_phys, 0x2000)):
            uc.mem_map(addr, sz)

        # Back label slots in app_base and G_INST/G_MKTEXT/impl in libobj_base (real binaries if env vars set)
        app_env = os.environ.get("A7IV_APPFW")
        libobj_env = os.environ.get("A7IV_LIBOBJ")
        if app_env and Path(app_env).is_file():
            app_f = Path(app_env).read_bytes()
            for lb in design["label_slots"]:
                va = int(lb["va"], 16)
                uc.mem_write(app_base + va, app_f[va:va + 4])
        else:
            for lb in design["label_slots"]:
                uc.mem_write(app_base + int(lb["va"], 16), bytes.fromhex(lb["old"]))

        if libobj_env and Path(libobj_env).is_file():
            lo_f = Path(libobj_env).read_bytes()
            uc.mem_write(libobj_base + LIBOBJ_INST, lo_f[LIBOBJ_INST:LIBOBJ_INST + 28])
            uc.mem_write(libobj_base + LIBOBJ_MKTEXT, lo_f[LIBOBJ_MKTEXT:LIBOBJ_MKTEXT + 32])
        else:
            uc.mem_write(libobj_base + LIBOBJ_INST, struct.pack("<7I", *G_INST))
            uc.mem_write(libobj_base + LIBOBJ_MKTEXT, struct.pack("<8I", *G_MKTEXT))

        impl_addr = data_base + 0x1000
        table_addr = data_base + 0x1100
        uc.mem_write(libobj_base + LIBOBJ_IMPL, struct.pack("<Q", impl_addr))
        uc.mem_write(impl_addr + 0x20, struct.pack("<Q", table_addr))

        struct.pack_into("<QQ", block, 8, app_base, data_base)
        uc.mem_write(code_base, bytes(block))

        ret_insn = struct.pack("<I", 0xD65F03C0)
        uc.mem_write(app_base + APPFW_DLSYM, ret_insn)
        uc.mem_write(app_base + APPFW_SYSTEM_MODE, ret_insn)
        # Keep libobj_base + LIBOBJ_MKTEXT prologue intact (G_MKTEXT guard); _hook_code intercepts entry
        stub_alloc, stub_free, stub_xfer = stub_base, stub_base + 16, stub_base + 32
        for a in (stub_alloc, stub_free, stub_xfer):
            uc.mem_write(a, ret_insn)

        cp_lines = {LINE_NRV: bytearray(64), LINE_NRS: bytearray(64)}
        sysmode_slot = data_base + 0x1800
        sysmode_val = [2]
        sysmode_null = [False]
        allow_devmem = [False]
        calls = {"alloc": 0, "free": 0, "xfer": 0, "writes": 0, "mktext": 0}
        mktext_ids = iter(range(0x01000900, 0x01000920))

        sym_map = {
            "_Z9dmm_allocjPj": stub_alloc,
            "_Z8dmm_freej": stub_free,
            "sen_dma_transfer": stub_xfer,
            "_ZN2ux6resmgr15ResourceManager15sys_getInstanceEv": libobj_base + LIBOBJ_INST,
        }

        def _hook_code(uc_, addr, _sz, _):
            if addr == app_base + APPFW_DLSYM:
                p = uc_.reg_read(UC_ARM64_REG_X1)
                raw = bytearray()
                while len(raw) < 96:
                    ch = bytes(uc_.mem_read(p + len(raw), 1))
                    if ch == b"\x00":
                        break
                    raw.extend(ch)
                uc_.reg_write(UC_ARM64_REG_X0, sym_map.get(raw.decode("ascii"), 0))
            elif addr == app_base + APPFW_SYSTEM_MODE:
                if sysmode_null[0]:
                    uc_.reg_write(UC_ARM64_REG_X0, 0)
                else:
                    uc_.mem_write(sysmode_slot, struct.pack("<I", sysmode_val[0]))
                    uc_.reg_write(UC_ARM64_REG_X0, sysmode_slot)
            elif addr == libobj_base + LIBOBJ_MKTEXT:
                calls["mktext"] += 1
                uc_.reg_write(UC_ARM64_REG_X0, next(mktext_ids))
                uc_.reg_write(UC_ARM64_REG_PC, uc_.reg_read(UC_ARM64_REG_LR))
            elif addr == stub_alloc:
                calls["alloc"] += 1
                uc_.mem_write(uc_.reg_read(UC_ARM64_REG_X1), struct.pack("<I", 0xCAFE))
                uc_.reg_write(UC_ARM64_REG_X0, dmm_phys)
            elif addr == stub_free:
                calls["free"] += 1
                uc_.reg_write(UC_ARM64_REG_X0, 0)
            elif addr == stub_xfer:
                calls["xfer"] += 1
                d = uc_.reg_read(UC_ARM64_REG_W0)
                src, dst, ln = uc_.reg_read(UC_ARM64_REG_X1), uc_.reg_read(UC_ARM64_REG_X2), uc_.reg_read(UC_ARM64_REG_W3)
                if d == 0 and src in cp_lines:
                    uc_.mem_write(dst, bytes(cp_lines[src][:ln]))
                    uc_.reg_write(UC_ARM64_REG_X0, 0)
                elif d == 1 and dst in cp_lines:
                    calls["writes"] += 1
                    cp_lines[dst][:ln] = bytes(uc_.mem_read(src, ln))
                    uc_.reg_write(UC_ARM64_REG_X0, 0)
                else:
                    uc_.reg_write(UC_ARM64_REG_X0, 1)

        fds: dict[int, int] = {}
        nfd = [40]

        def _hook_intr(uc_, intno, _):
            if intno != 2:
                return
            nr = uc_.reg_read(UC_ARM64_REG_X8)
            x0, x1, x2, x3 = (uc_.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3))
            if nr == 56:
                raw_p = bytes(uc_.mem_read(x1, 32)).split(b"\x00", 1)[0].decode("ascii")
                if raw_p == "/dev/mem":
                    assert allow_devmem[0], "nr_avail/nr_get must never open /dev/mem"
                fd = nfd[0]
                nfd[0] += 1
                fds[fd] = 1
                uc_.reg_write(UC_ARM64_REG_X0, fd)
            elif nr == 57:
                fds.pop(x0, None)
                uc_.reg_write(UC_ARM64_REG_X0, 0)
            elif nr == 68:
                uc_.mem_write(x3, bytes(uc_.mem_read(x1, x2)))
                uc_.reg_write(UC_ARM64_REG_X0, x2)
            elif nr == 222:
                uc_.reg_write(UC_ARM64_REG_X0, dmm_phys)  # x5 == phys
            elif nr == 215:
                uc_.reg_write(UC_ARM64_REG_X0, 0)

        uc.hook_add(UC_HOOK_CODE, _hook_code)
        uc.hook_add(UC_HOOK_INTR, _hook_intr)

        def call(fn_name: str, arg0: int = 0) -> int:
            uc.reg_write(UC_ARM64_REG_SP, stack_base + 0x10000)
            uc.reg_write(UC_ARM64_REG_X0, arg0)
            uc.reg_write(UC_ARM64_REG_LR, halt_addr)
            uc.emu_start(code_base + entries[fn_name], halt_addr, count=200_000)
            return uc.reg_read(UC_ARM64_REG_W0)

        # 1. Null-guarded sysmode & zero DMA/DMM in nr_avail / nr_get
        sysmode_null[0] = True
        self.assertEqual(call("nr_avail"), 1)
        self.assertEqual(calls["mktext"], 5)
        self.assertEqual((calls["alloc"], calls["xfer"]), (0, 0))
        sysmode_null[0] = False

        sysmode_val[0] = 2
        self.assertEqual(call("nr_avail"), 0)
        self.assertEqual(call("nr_cond"), 1)
        self.assertEqual(call("nr_get"), 0)
        self.assertEqual((calls["alloc"], calls["xfer"]), (0, 0))

        sysmode_val[0] = 5  # playback -> inhibited (1) and commit refuses
        self.assertEqual(call("nr_avail"), 1)
        self.assertEqual(call("nr_commit", 0xCCF), 0)
        self.assertEqual((calls["alloc"], calls["xfer"]), (0, 0))

        # Check all 5 runtime labels were written into app_base label_slots
        for lb in design["label_slots"]:
            (val,) = struct.unpack("<I", uc.mem_read(app_base + int(lb["va"], 16), 4))
            self.assertEqual(val >> 24, 1, lb["note"])

        # 2. Cycle all 5 states when shooting() (sysmode=2) + verify zero-DMA cached nr_get()
        sysmode_val[0] = 2
        expected = [
            (0xCCE, 0, 0x00000000, 0x00000000),
            (0xCCF, 1, 0x00000100, 0x00000100),
            (0xCD0, 2, 0x00000100, 0x01000100),
            (0xCD1, 3, 0x00000100, 0x00000000),
            (0xCD2, 4, 0x00000000, 0x00000100),
        ]
        # Start from non-stock so state 0 writes cleanly
        call("nr_set", 1)
        self.assertEqual(call("nr_get"), 1)
        allow_devmem[0] = True
        self.assertEqual(call("nr_commit", 0xCCF), 1)
        allow_devmem[0] = False
        for alias, slot, want_nrv, want_nrs in expected:
            call("nr_set", slot)
            self.assertEqual(call("nr_get"), slot)
            allow_devmem[0] = True
            self.assertEqual(call("nr_commit", alias), 1)
            allow_devmem[0] = False
            self.assertEqual(struct.unpack_from("<I", cp_lines[LINE_NRV], 5 * 4)[0], want_nrv)
            self.assertEqual(struct.unpack_from("<I", cp_lines[LINE_NRS], 2 * 4)[0], want_nrs)
            pre_x = calls["xfer"]
            self.assertEqual(call("nr_get"), slot)
            self.assertEqual(calls["xfer"], pre_x)
        self.assertEqual(calls["alloc"], calls["free"])

        # 3. Adjacent-word guard refusal: poison NRV[4] -> nr_commit aborts with zero DMA writes
        cp_lines[LINE_NRV][4 * 4:4 * 4 + 4] = struct.pack("<I", 0x12345678)
        pre_w = calls["writes"]
        allow_devmem[0] = True
        self.assertEqual(call("nr_commit", 0xCCF), 0)
        allow_devmem[0] = False
        self.assertEqual(calls["writes"], pre_w)
        self.assertEqual(calls["alloc"], calls["free"])

    @unittest.skipUnless(HAS_UNICORN, "unicorn missing")
    def test_2560p_playback_classifiers_before_and_after(self):
        from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, Uc
        from unicorn.arm64_const import UC_ARM64_REG_LR, UC_ARM64_REG_W0, UC_ARM64_REG_W1, UC_ARM64_REG_W2

        design = json.loads(DESIGN.read_text(encoding="utf8"))
        c1_patches = {int(p["va"], 16): bytes.fromhex(p["new"]) for p in design["s0_patches"]
                      if 0x24D30F4 <= int(p["va"], 16) <= 0x24D3100}
        c2_patches = {int(p["va"], 16): bytes.fromhex(p["new"]) for p in design["s0_patches"]
                      if 0x2E297F4 <= int(p["va"], 16) <= 0x2E297FC}
        self.assertEqual(len(c1_patches), 4)
        self.assertEqual(len(c2_patches), 2)

        app_env = os.environ.get("A7IV_APPFW")
        if not (app_env and Path(app_env).is_file()):
            return
        app_bytes = Path(app_env).read_bytes()

        def run_c1(code: bytearray, w0: int) -> int:
            mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            base, stop = 0x24D3000, 0x24D4000
            mu.mem_map(base, 0x2000)
            mu.mem_write(base, bytes(code))
            mu.reg_write(UC_ARM64_REG_W0, w0)
            mu.reg_write(UC_ARM64_REG_LR, stop)
            mu.emu_start(0x24D30F4, stop, count=64)
            return mu.reg_read(UC_ARM64_REG_W0)

        def run_c2(code: bytearray, w1: int, w2: int) -> int:
            mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            base, stop = 0x2E29000, 0x2E2B000
            mu.mem_map(base, 0x3000)
            mu.mem_write(base, bytes(code))
            mu.reg_write(UC_ARM64_REG_W1, w1)
            mu.reg_write(UC_ARM64_REG_W2, w2)
            mu.reg_write(UC_ARM64_REG_LR, stop)
            mu.emu_start(0x2E297E0, stop, count=64)
            return mu.reg_read(UC_ARM64_REG_W0)

        c1_stock = bytearray(app_bytes[0x24D3000:0x24D4000])
        c2_stock = bytearray(app_bytes[0x2E29000:0x2E2B000])
        self.assertEqual(run_c1(c1_stock, 2160), 1)
        self.assertEqual(run_c1(c1_stock, 2560), 0)
        self.assertEqual(run_c2(c2_stock, 3840, 2160), 2)
        self.assertEqual(run_c2(c2_stock, 3840, 2560), 3)

        c1_patched = bytearray(c1_stock)
        for va, nb in c1_patches.items():
            c1_patched[va - 0x24D3000:va - 0x24D3000 + len(nb)] = nb
        c2_patched = bytearray(c2_stock)
        for va, nb in c2_patches.items():
            c2_patched[va - 0x2E29000:va - 0x2E29000 + len(nb)] = nb

        self.assertEqual(run_c1(c1_patched, 2160), 1)
        self.assertEqual(run_c1(c1_patched, 2560), 1)
        self.assertEqual(run_c1(c1_patched, 1080), 0)
        self.assertEqual(run_c2(c2_patched, 3840, 2560), 2)
        self.assertEqual(run_c2(c2_patched, 3840, 2160), 2)
        self.assertEqual(run_c2(c2_patched, 3840, 3840), 3)

    @unittest.skipUnless(HAS_UNICORN, "unicorn missing")
    def test_unicorn_pb_levels_36_37_38_lifecycle_and_rollback(self):
        design = json.loads(DESIGN.read_text(encoding="utf8"))
        node_addrs = {0x2160082: 0x7615000, 0x2160083: 0x7615100}
        pages, orig_root = _load_appfw_pages(design, node_addrs)
        stock_pages = {k: bytes(v) for k, v in pages.items()}

        libs = {lvl: CT6 / "helper" / R.DESIGN_LIBS["nrmenu_a7iv_v1"][lvl][0] for lvl in (36, 37, 38)}

        # 1. Level 36 read-only on stock
        out36 = _emulate_pb_elf(libs[36], design, pages, node_addrs, orig_root=orig_root)
        self.assertIn("== level 36 verdict: READY:", out36)
        self.assertIn("no block in place", out36)
        for k, v in pages.items():
            self.assertEqual(bytes(v), stock_pages[k])

        # 2. Level 37 apply -> creates block, writes s0/tree/ptr/ds
        maps37: dict[int, bytes] = {}
        out37 = _emulate_pb_elf(libs[37], design, pages, node_addrs, orig_root=orig_root, extra_maps=maps37)
        self.assertIn("DONE: every site holds the target bytes (apply)", out37)
        self.assertTrue(any(b.startswith(b"RN7A") for b in maps37.values()))
        # Custom Key slot + count updated
        ck_off, cnt_off = 0x3FA03BC, 0x3FA0064
        self.assertEqual(struct.unpack_from("<I", pages[ck_off & ~0xFFF], ck_off & 0xFFF)[0], 0x43F)
        self.assertEqual(struct.unpack_from("<I", pages[cnt_off & ~0xFFF], cnt_off & 0xFFF)[0], 4)
        # Tree nodes updated 1093 -> 1087
        for k, n_va in node_addrs.items():
            self.assertEqual(struct.unpack_from("<I", pages[n_va & ~0xFFF], (n_va & 0xFFF) + 0x24)[0], 1087)

        # 3. Level 36 on applied -> APPLIED; level 37 idempotent -> NOTHING TO DO; level 38 putback -> DONE
        out36_app = _emulate_pb_elf(libs[36], design, pages, node_addrs, orig_root=orig_root, pre_maps=maps37)
        self.assertIn("== level 36 verdict: APPLIED:", out36_app)
        out37_id = _emulate_pb_elf(libs[37], design, pages, node_addrs, orig_root=orig_root, pre_maps=maps37)
        self.assertIn("NOTHING TO DO:", out37_id)

        out38 = _emulate_pb_elf(libs[38], design, pages, node_addrs, orig_root=orig_root, pre_maps=maps37)
        self.assertIn("DONE: every site holds the target bytes (put back)", out38)
        for k, v in pages.items():
            self.assertEqual(bytes(v), stock_pages[k], f"page 0x{k:x} did not restore to stock")

        # 4. Level 38 idempotent on stock
        out38b = _emulate_pb_elf(libs[38], design, pages, node_addrs, orig_root=orig_root)
        self.assertIn("NOTHING TO DO:", out38b)

        # 5. Tampered guard refusal
        bad_pages = {k: bytearray(v) for k, v in stock_pages.items()}
        g_va = int(design["s0_guards"][0]["va"], 16)
        bad_pages[g_va & ~0xFFF][g_va & 0xFFF] ^= 0xFF
        out_ref = _emulate_pb_elf(libs[37], design, bad_pages, node_addrs, orig_root=orig_root)
        self.assertIn("!! refused:", out_ref)

        # 6. Mid-apply pwrite64 failure triggers full rollback to stock
        rb_pages = {k: bytearray(v) for k, v in stock_pages.items()}
        out_rb = _emulate_pb_elf(libs[37], design, rb_pages, node_addrs, orig_root=orig_root, fail_on_pwrite_idx=4)
        self.assertIn("NOT DONE:", out_rb)
        for k, v in rb_pages.items():
            self.assertEqual(bytes(v), stock_pages[k], f"rollback left dirty page 0x{k:x}")
