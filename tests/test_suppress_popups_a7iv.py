# SPDX-License-Identifier: GPL-3.0-only
"""Offline Unicorn and lifecycle tests for suppress_popups on Sony A7 IV (firmware 6.02).

Covers Erlla Method 13 as two independent 100% volatile RAM-only appFw.so step sets:
  - hs10bit_a7iv_v1 (31 sites, 0x45c -> 0x4cf): immediate in RAM
  - ntscpal_a7iv_v1 (2 sites, 0x379 / 0x381): warm standby/resume cycles only

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

import hashlib
import json
import re
import struct
import subprocess
import sys
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM, Uc
from unicorn import arm64_const as A

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
sys.path.insert(0, str(CT6))
sys.path.insert(0, str(CT6.parent / "CT1_usb_first_contact"))
import ct1_common as c  # noqa: E402
import ct6_level1_run as R  # noqa: E402
import open_gate_apply as app  # noqa: E402

CONTRIB = ROOT / "contrib/a7iv/suppress_popups"
DESIGNS = ROOT / "windows/tools/modding/designs"
LIB_MAX = 65520

NTSC1_SNIP = (0x02108AD0, bytes.fromhex(
    "15020034a0cf40b9400100341f04007140010054620e01902124805242201c91600e0190004c1991f90b5594e6feff17226f80524fffff17227080524dffff17fa010034"
))
NTSC2_SNIP = (0x02108FDC, bytes.fromhex(
    "f5010034a0cf40b9e00000341f04007120010054620e01902146805242201c91bdfeff17226f80529f070071c1c1ff543cffff1722708052fcffff179f070071"
))
HS_REC_SNIP = (0x01B491C4, bytes.fromhex(
    "a11480d20108a0f22124d79ae10321aae1020037808b8052e30314aaa2130191a1030191a04300b9e0998052a0830829e00315aa69ffff970d0000147fce0071a0fcff547fb2137160fcff54d2ffff17e00314aa41e52894e103162ae00314aae7002a94e00314aa40e52894a10643b9"
))
HS_FMT_SNIP = (0x01B4C15C, bytes.fromhex(
    "dfa2037141040054808b805275e20591b7030191a04300b9e0998052e20317aaa083082960c240f9010040f9230040f9e10315aa60003fd6a04740b91f3c13716002005460c240f9b6130191e30317aae20316aa010040f9240440f9e10315aa80003fd6a04b40b91f3c13710001005460c240f9e30316aae20314aa010040f9240440f9e10315aa80003fd6610643b9"
))
HS_GET1_SNIP = (0x01CDD8CC, bytes.fromhex("9f060071818b8052c05a80520080811af35341a9fd7bc3a8c0035fd6"))
HS_GET6_SNIP = (0x01CDDBE8, bytes.fromhex("e099805241000054808b8052f35341a9fd7bc3a8c0035fd6"))


def _build_appfw_pages(design: dict, patched: bool = False) -> dict[int, bytearray]:
    pages: dict[int, bytearray] = {}

    def put_bytes(off: int, data: bytes) -> None:
        for i, b in enumerate(data):
            p = (off + i) & ~0xFFF
            if p not in pages:
                pages[p] = bytearray(b"\x00" * 0x1000)
            pages[p][(off + i) & 0xFFF] = b

    for g in design["guards"]:
        put_bytes(int(g["file_off"], 16), bytes.fromhex(g["expected"]))
    for p in design["patches"]:
        put_bytes(int(p["file_off"], 16), bytes.fromhex(p["new" if patched else "old"]))
    return pages


def _read_appfw(pages: dict[int, bytearray], off: int, n: int) -> bytes:
    return bytes(pages[(off + i) & ~0xFFF][(off + i) & 0xFFF] for i in range(n))


def _emulate_pb_elf(so_path: Path, pages: dict[int, bytearray], fail_on_pwrite_idx: int | None = None) -> tuple[str, int]:
    AP_BASE, AP_END = 0x10000000, 0x150BC000
    ELF_BASE = 0x20000000
    STACK_TOP = 0x210F0000
    STOP_ADDR = 0x22000000

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(A.UC_ARM64_REG_CPACR_EL1, mu.reg_read(A.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    mu.mem_map(ELF_BASE, 0x40000)
    mu.mem_map(0x21000000, 0x100000)
    mu.mem_map(STOP_ADDR, 0x1000)
    mu.mem_write(STOP_ADDR, b"\xc0\x03\x5f\xd6")

    raw = so_path.read_bytes()
    with so_path.open("rb") as f:
        ef = ELFFile(f)
        for seg in ef.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                mu.mem_write(ELF_BASE + seg["p_vaddr"], raw[seg["p_offset"]:seg["p_offset"] + seg["p_filesz"]])
        rela = ef.get_section_by_name(".rela.dyn")
        if rela:
            for r in rela.iter_relocations():
                if r["r_info_type"] == 1027:
                    mu.mem_write(ELF_BASE + r["r_offset"], struct.pack("<Q", ELF_BASE + r["r_addend"]))
        ia_sec = ef.get_section_by_name(".init_array")
        ia = mu.mem_read(ELF_BASE + ia_sec["sh_addr"], ia_sec["sh_size"])
        inits = [struct.unpack_from("<Q", ia, i)[0] for i in range(0, len(ia), 8) if struct.unpack_from("<Q", ia, i)[0]]

    maps_bytes = f"{AP_BASE:x}-{AP_END:x} r-xp 00000000 00:00 1 /usr/lib/appFw.so\n".encode("ascii")
    fds: dict[int, tuple[str, int]] = {}
    nxt = [10]
    out = bytearray()
    pwrite_calls = [0]

    def cstr(ptr: int) -> str:
        b = bytearray()
        while len(b) < 256:
            ch = mu.mem_read(ptr + len(b), 1)[0]
            if ch == 0:
                break
            b.append(ch)
        return b.decode("utf8", errors="replace")

    def on_intr(uc, intno, _ud):
        if intno != 2:
            uc.emu_stop()
            return
        nr = uc.reg_read(A.UC_ARM64_REG_X8)
        x0, x1, x2, x3 = (uc.reg_read(r) for r in (A.UC_ARM64_REG_X0, A.UC_ARM64_REG_X1, A.UC_ARM64_REG_X2, A.UC_ARM64_REG_X3))
        if nr == 56:  # openat
            path = cstr(x1)
            fd = nxt[0]
            nxt[0] += 1
            fds[fd] = (path, 0)
            uc.reg_write(A.UC_ARM64_REG_X0, fd)
        elif nr == 57:  # close
            fds.pop(x0, None)
            uc.reg_write(A.UC_ARM64_REG_X0, 0)
        elif nr == 63:  # read
            path, pos = fds.get(x0, ("", 0))
            if path == "/proc/self/maps":
                chunk = maps_bytes[pos:pos + x2]
                mu.mem_write(x1, chunk)
                fds[x0] = (path, pos + len(chunk))
                uc.reg_write(A.UC_ARM64_REG_X0, len(chunk))
            else:
                uc.reg_write(A.UC_ARM64_REG_X0, 0)
        elif nr == 64:  # write
            out.extend(mu.mem_read(x1, x2))
            uc.reg_write(A.UC_ARM64_REG_X0, x2)
        elif nr == 67:  # pread64
            off = x3 - AP_BASE
            data = _read_appfw(pages, off, x2)
            mu.mem_write(x1, data)
            uc.reg_write(A.UC_ARM64_REG_X0, x2)
        elif nr == 68:  # pwrite64
            pwrite_calls[0] += 1
            if fail_on_pwrite_idx is not None and pwrite_calls[0] == fail_on_pwrite_idx:
                uc.reg_write(A.UC_ARM64_REG_X0, (-5) & 0xFFFFFFFFFFFFFFFF)
                return
            off = x3 - AP_BASE
            buf = bytes(mu.mem_read(x1, x2))
            for i, b in enumerate(buf):
                p = (off + i) & ~0xFFF
                if p not in pages:
                    pages[p] = bytearray(b"\x00" * 0x1000)
                pages[p][(off + i) & 0xFFF] = b
            uc.reg_write(A.UC_ARM64_REG_X0, x2)
        elif nr == 175:  # geteuid
            uc.reg_write(A.UC_ARM64_REG_X0, 0)
        else:
            uc.reg_write(A.UC_ARM64_REG_X0, (-38) & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_INTR, on_intr)
    for fn in inits:
        mu.reg_write(A.UC_ARM64_REG_SP, STACK_TOP)
        mu.reg_write(A.UC_ARM64_REG_X30, STOP_ADDR)
        mu.emu_start(fn, STOP_ADDR, count=500000)
    return out.decode("utf8", errors="replace"), pwrite_calls[0]


def _patch_snippet(base: int, snip: bytes, patches: list[dict]) -> bytes:
    buf = bytearray(snip)
    for p in patches:
        va = int(p["file_off"], 16)
        if base <= va < base + len(buf):
            buf[va - base:va - base + 4] = bytes.fromhex(p["new"])
    return bytes(buf)


def _emu_ntsc_site(snip_tuple: tuple[int, bytes], patch_list: list[dict], patched: bool, w21: int, sys_val: int) -> tuple[str, int | None]:
    base, snip = snip_tuple
    code = _patch_snippet(base, snip, patch_list) if patched else snip
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for mbase in (0x2108000, 0x42D4000, 0x7000000):
        mu.mem_map(mbase, 0x2000)
    mu.mem_write(base, code)
    # Stub targets for site1 (0x2108840, 0x2108b10) and site2 (0x2108840, 0x2108cfc, 0x2109018)
    stop_caution = 0x2108840
    stop_skip = 0x2108B10 if base == 0x02108AD0 else 0x2109018
    for a in (stop_caution, stop_skip, 0x2108CFC, 0x2108694):
        mu.mem_write(a, b"\xc0\x03\x5f\xd6")
    # Put w21 (skip flag) and sys_val at [x29, #0xcc]
    mu.reg_write(A.UC_ARM64_REG_SP, 0x7001800)
    mu.reg_write(A.UC_ARM64_REG_X29, 0x7001000)
    mu.mem_write(0x70010CC, struct.pack("<I", sys_val))
    mu.reg_write(A.UC_ARM64_REG_W21, w21)
    mu.reg_write(A.UC_ARM64_REG_W28, 0)
    mu.reg_write(A.UC_ARM64_REG_X30, stop_skip)

    outcome: list[tuple[str, int | None]] = []

    def on_code(uc, addr, _sz, _ud):
        if addr == stop_caution:
            outcome.append(("caution", uc.reg_read(A.UC_ARM64_REG_W2)))
            uc.emu_stop()
        elif addr == stop_skip:
            outcome.append(("skipped", None))
            uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, on_code)
    mu.emu_start(base, stop_skip + 4, count=64)
    return outcome[0] if outcome else ("timeout", None)


class SuppressPopupsA7IVTests(unittest.TestCase):
    def _load(self, name: str) -> tuple[dict, dict]:
        d = json.loads((DESIGNS / f"{name}.json").read_text(encoding="utf8"))
        c_d = json.loads((CONTRIB / f"{name}.json").read_text(encoding="utf8"))
        return d, c_d

    def test_designs_headers_elfs_and_leak_scan(self):
        leak_needles = (
            b"/" + b"Users/",
            b"." + b"paradev",
            b"camera_" + b"private",
            b"D08D601F" + b"53D9",
        )
        for name, n_patches, n_guards in (("hs10bit_a7iv_v1", 31, 18), ("ntscpal_a7iv_v1", 2, 5)):
            d, c_d = self._load(name)
            self.assertEqual(d, c_d)
            self.assertEqual(len(d["patches"]), n_patches)
            self.assertEqual(len(d["guards"]), n_guards)
            self.assertIn("OFFLINE-EMULATED ONLY", d["status"])
            self.assertFalse(d["persistent_writes"])

            hdr = (CONTRIB / f"expected_pb_{name}.h").read_text(encoding="utf8")
            self.assertIn(f'#define PB_DESIGN "{name}"', hdr)
            self.assertIn(f"#define PB_N_S0 {n_patches + n_guards}", hdr)

            for lvl in (36, 37, 38):
                so_name, pin_sha = R.DESIGN_LIBS[name][lvl]
                so_path = CT6 / "helper" / so_name
                self.assertTrue(so_path.is_file(), so_name)
                raw = so_path.read_bytes()
                self.assertLessEqual(len(raw), LIB_MAX, so_name)
                self.assertEqual(hashlib.sha256(raw).hexdigest(), pin_sha, so_name)
                with so_path.open("rb") as f:
                    ef = ELFFile(f)
                    dyn = ef.get_section_by_name(".dynamic")
                    needed = [t.needed for t in dyn.iter_tags() if t.entry.d_tag == "DT_NEEDED"] if dyn else []
                    self.assertEqual(needed, [], so_name)
                for needle in leak_needles:
                    self.assertNotIn(needle, raw, f"leak {needle!r} in {so_name}")

    def test_zero_overlap_with_all_existing_designs(self):
        ours: list[tuple[int, int, str]] = []
        for name in ("hs10bit_a7iv_v1", "ntscpal_a7iv_v1"):
            d, _ = self._load(name)
            for p in d["patches"]:
                off = int(p["file_off"], 16)
                ours.append((off, off + 4, f"{name}:{p['id']}"))
        # Verify disjoint among ourselves
        for i, (s1, e1, n1) in enumerate(ours):
            for s2, e2, n2 in ours[i + 1:]:
                self.assertFalse(s1 < e2 and s2 < e1, f"{n1} overlaps {n2}")
        # Verify disjoint against all other appFw.so design JSONs
        for jp in DESIGNS.glob("*.json"):
            if jp.stem in ("hs10bit_a7iv_v1", "ntscpal_a7iv_v1"):
                continue
            doc = json.loads(jp.read_text(encoding="utf8"))
            for key in ("patches", "s0_patches", "ds_patches"):
                for item in doc.get(key, []):
                    if not isinstance(item, dict) or item.get("binary", "appFw.so") != "appFw.so" or "file_off" not in item:
                        continue
                    off = int(str(item["file_off"]), 16)
                    ln = len(bytes.fromhex(item["old"].replace("0x", ""))) if isinstance(item.get("old"), str) else int(item.get("length", 4))
                    for s1, e1, n1 in ours:
                        self.assertFalse(s1 < off + ln and off < e1, f"{n1} overlaps {jp.name} @ {off:#x}")

    def test_unicorn_elf_check_apply_putback_refusal_rollback(self):
        saved_lvl, saved_des = R.LEVEL, R.DESIGN
        try:
            for name in ("hs10bit_a7iv_v1", "ntscpal_a7iv_v1"):
                d, _ = self._load(name)
                stock_pages = _build_appfw_pages(d, patched=False)
                pages = {k: bytearray(v) for k, v in stock_pages.items()}
                R.DESIGN = name

                # 1. Level 36 read-only check on stock -> READY
                R.LEVEL = 36
                so36 = CT6 / "helper" / R.DESIGN_LIBS[name][36][0]
                txt36, wr36 = _emulate_pb_elf(so36, pages)
                self.assertEqual(wr36, 0)
                f36 = R.check_result(txt36.encode("utf8"))
                self.assertTrue(f36["complete"])
                self.assertEqual(f36["level3638"]["verdict"], "READY")

                # 2. Level 37 apply -> DONE, exact site changes, zero unintended bytes
                R.LEVEL = 37
                so37 = CT6 / "helper" / R.DESIGN_LIBS[name][37][0]
                txt37, _ = _emulate_pb_elf(so37, pages)
                f37 = R.check_result(txt37.encode("utf8"))
                self.assertTrue(f37["complete"])
                self.assertTrue(f37["level3638"]["done"])
                for p in d["patches"]:
                    self.assertEqual(_read_appfw(pages, int(p["file_off"], 16), 4), bytes.fromhex(p["new"]))
                for g in d["guards"]:
                    self.assertEqual(_read_appfw(pages, int(g["file_off"], 16), g["len"]), bytes.fromhex(g["expected"]))

                # 3. Level 36 on applied -> APPLIED; Level 37 again -> NOTHING TO DO
                R.LEVEL = 36
                txt36_app, _ = _emulate_pb_elf(so36, pages)
                self.assertEqual(R.check_result(txt36_app.encode("utf8"))["level3638"]["verdict"], "APPLIED")
                R.LEVEL = 37
                txt37_idem, wr37_idem = _emulate_pb_elf(so37, pages)
                self.assertEqual(wr37_idem, 0)
                self.assertTrue(R.check_result(txt37_idem.encode("utf8"))["level3638"]["nothing_to_do"])

                # 4. Level 38 putback -> DONE, exact byte-for-byte stock restoration
                R.LEVEL = 38
                so38 = CT6 / "helper" / R.DESIGN_LIBS[name][38][0]
                txt38, _ = _emulate_pb_elf(so38, pages)
                f38 = R.check_result(txt38.encode("utf8"))
                self.assertTrue(f38["complete"])
                self.assertTrue(f38["level3638"]["done"])
                self.assertEqual(pages, stock_pages)

                # 5. Level 38 idempotence on stock -> NOTHING TO DO
                txt38_idem, wr38_idem = _emulate_pb_elf(so38, pages)
                self.assertEqual(wr38_idem, 0)
                self.assertTrue(R.check_result(txt38_idem.encode("utf8"))["level3638"]["nothing_to_do"])

                # 6. Guard refusal -> refused with zero writes
                bad_pages = {k: bytearray(v) for k, v in stock_pages.items()}
                g_off = int(d["guards"][1]["file_off"], 16)
                bad_pages[g_off & ~0xFFF][g_off & 0xFFF] ^= 0xFF
                R.LEVEL = 37
                txt_ref, wr_ref = _emulate_pb_elf(so37, bad_pages)
                self.assertEqual(wr_ref, 0)
                self.assertIn("!! refused:", txt_ref)

                # 7. Partial write failure rollback -> all sites restored to stock
                rb_pages = {k: bytearray(v) for k, v in stock_pages.items()}
                txt_rb, _ = _emulate_pb_elf(so37, rb_pages, fail_on_pwrite_idx=2)
                self.assertIn("NOT DONE: a step failed; every site this run touched was put back", txt_rb)
                self.assertEqual(rb_pages, stock_pages)
        finally:
            R.LEVEL, R.DESIGN = saved_lvl, saved_des

    def test_unicorn_execution_proof_ntscpal_and_hs10bit(self):
        d_ntsc, _ = self._load("ntscpal_a7iv_v1")
        d_hs, _ = self._load("hs10bit_a7iv_v1")

        # ntsc-pal Site 1 & Site 2: stock triggers 0x379 (NTSC) / 0x381 (PAL); patched skips; putback restores
        for snip in (NTSC1_SNIP, NTSC2_SNIP):
            self.assertEqual(_emu_ntsc_site(snip, d_ntsc["patches"], False, w21=1, sys_val=0), ("caution", 0x379))
            self.assertEqual(_emu_ntsc_site(snip, d_ntsc["patches"], False, w21=1, sys_val=1), ("caution", 0x381))
            self.assertEqual(_emu_ntsc_site(snip, d_ntsc["patches"], True, w21=1, sys_val=0), ("skipped", None))
            self.assertEqual(_emu_ntsc_site(snip, d_ntsc["patches"], True, w21=1, sys_val=1), ("skipped", None))

        # hs10bit Rec Setting caller (0x1b491d4): stock loads 0x45c when bit0==0; patched skips past push
        for patched, expected in ((False, "caution_0x45c"), (True, "skipped")):
            base, snip = HS_REC_SNIP
            code = _patch_snippet(base, snip, d_hs["patches"]) if patched else snip
            mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            mu.mem_map(0x1B49000, 0x1000)
            mu.mem_map(0x7000000, 0x2000)
            mu.mem_write(base, code)
            mu.mem_write(0x01B49230, b"\xc0\x03\x5f\xd6")
            mu.reg_write(A.UC_ARM64_REG_SP, 0x7001800)
            mu.reg_write(A.UC_ARM64_REG_X29, 0x7001000)
            mu.reg_write(A.UC_ARM64_REG_X23, 0)  # bit 0 clear -> stock enters 0x45c push
            seen = []

            def on_rec(uc, addr, _sz, _ud):
                if addr == 0x01B491DC:
                    seen.append(f"caution_{uc.reg_read(A.UC_ARM64_REG_W0):#x}")
                    uc.emu_stop()
                elif addr == 0x01B49230:
                    seen.append("skipped")
                    uc.emu_stop()

            mu.hook_add(UC_HOOK_CODE, on_rec)
            mu.emu_start(base, 0x01B49234, count=32)
            self.assertEqual(seen, [expected])

        # hs10bit File Format 0xe8 caller (0x1b4c160): stock loads 0x45c when w22==0xe8; patched skips
        for patched, expected in ((False, "caution_0x45c"), (True, "skipped")):
            base, snip = HS_FMT_SNIP
            code = _patch_snippet(base, snip, d_hs["patches"]) if patched else snip
            mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            mu.mem_map(0x1B4C000, 0x1000)
            mu.mem_map(0x7000000, 0x2000)
            mu.mem_write(base, code)
            mu.mem_write(0x01B4C1E8, b"\xc0\x03\x5f\xd6")
            mu.reg_write(A.UC_ARM64_REG_SP, 0x7001800)
            mu.reg_write(A.UC_ARM64_REG_X29, 0x7001000)
            mu.reg_write(A.UC_ARM64_REG_W22, 0xE8)
            seen = []

            def on_fmt(uc, addr, _sz, _ud):
                if addr == 0x01B4C168:
                    seen.append(f"caution_{uc.reg_read(A.UC_ARM64_REG_W0):#x}")
                    uc.emu_stop()
                elif addr == 0x01B4C1E8:
                    seen.append("skipped")
                    uc.emu_stop()

            mu.hook_add(UC_HOOK_CODE, on_fmt)
            mu.emu_start(base, 0x01B4C1EC, count=32)
            self.assertEqual(seen, [expected])

        # hs10bit getters: Getter 1 (csel: preserves 0x2d6 when w20>1, changes 0x45c -> 0x4cf when w20<=1)
        for patched, w20, want in ((False, 1, 0x45C), (True, 1, 0x4CF), (False, 2, 0x2D6), (True, 2, 0x2D6)):
            base, snip = HS_GET1_SNIP
            code = _patch_snippet(base, snip, d_hs["patches"]) if patched else snip
            mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            mu.mem_map(0x1CDD000, 0x1000)
            mu.mem_map(0x7000000, 0x2000)
            mu.mem_write(base, code)
            stop = 0x7001900
            mu.mem_write(stop, b"\xc0\x03\x5f\xd6")
            mu.reg_write(A.UC_ARM64_REG_SP, 0x7001000)
            mu.mem_write(0x7001008, struct.pack("<Q", stop))
            mu.reg_write(A.UC_ARM64_REG_X30, stop)
            mu.reg_write(A.UC_ARM64_REG_W20, w20)
            mu.emu_start(base, stop, count=16)
            self.assertEqual(mu.reg_read(A.UC_ARM64_REG_W0), want)

        # Getter 6 (b.ne +8: Z=1 returns 0x45c -> 0x4cf; Z=0 still returns 0x4cf)
        for patched, nzcv, want in ((False, 0x40000000, 0x45C), (True, 0x40000000, 0x4CF), (False, 0, 0x4CF)):
            base, snip = HS_GET6_SNIP
            code = _patch_snippet(base, snip, d_hs["patches"]) if patched else snip
            mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            mu.mem_map(0x1CDD000, 0x1000)
            mu.mem_map(0x7000000, 0x2000)
            mu.mem_write(base, code)
            stop = 0x7001900
            mu.mem_write(stop, b"\xc0\x03\x5f\xd6")
            mu.reg_write(A.UC_ARM64_REG_SP, 0x7001000)
            mu.mem_write(0x7001008, struct.pack("<Q", stop))
            mu.reg_write(A.UC_ARM64_REG_X30, stop)
            mu.reg_write(A.UC_ARM64_REG_NZCV, nzcv)
            mu.emu_start(base, stop, count=16)
            self.assertEqual(mu.reg_read(A.UC_ARM64_REG_W0), want)

    def test_cli_selftest_dry_run_desktop_launchers_and_docs(self):
        ui = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf8"))
        act_args = [tuple(a["args"]) for a in ui["actions"]]
        for flag in ("--suppress-popups-check", "--suppress-hs10bit-only", "--suppress-hs10bit-putback",
                     "--suppress-ntsc-pal-only", "--suppress-ntsc-pal-putback", "--suppress-popups-only", "--suppress-popups-putback"):
            self.assertIn((flag,), act_args)
        box_args = [tuple(b["args"]) for b in ui["boxes"]]
        self.assertIn(("--suppress-hs10bit",), box_args)
        self.assertIn(("--suppress-ntsc-pal",), box_args)
        for flag in ("--suppress-hs10bit", "--suppress-ntsc-pal", "--suppress-popups"):
            self.assertIn(flag, ui["extra"])

        for rel in ("macos/suppress_popups_check.command", "macos/suppress_popups_apply.command", "macos/suppress_popups_putback.command",
                    "windows/suppress_popups_check.cmd", "windows/suppress_popups_apply.cmd", "windows/suppress_popups_putback.cmd"):
            self.assertTrue((ROOT / rel).is_file(), rel)

        readme = (ROOT / "README.md").read_text(encoding="utf8")
        c_readme = (CONTRIB / "README.md").read_text(encoding="utf8")
        for doc in (readme, c_readme):
            self.assertIn("OFFLINE-EMULATED ONLY", doc)
            self.assertIn("warm standby/resume", doc)
            self.assertIn("immediately in RAM", doc)

        for cmd in (
            ["--suppress-popups-check", "--selftest"],
            ["--suppress-popups-only", "--selftest"],
            ["--suppress-popups-putback", "--selftest"],
            ["--suppress-hs10bit-check", "--selftest"],
            ["--suppress-hs10bit-only", "--selftest"],
            ["--suppress-hs10bit-putback", "--selftest"],
            ["--suppress-ntsc-pal-check", "--selftest"],
            ["--suppress-ntsc-pal-only", "--selftest"],
            ["--suppress-ntsc-pal-putback", "--selftest"],
            ["--suppress-popups-only", "--popup-mode", "hs10bit", "--dry-run"],
            ["--suppress-popups-only", "--popup-mode", "ntsc-pal", "--dry-run"],
            ["--ntsc", "--nr-on", "--no-ddx-fix", "--suppress-popups", "--selftest"],
            ["--ntsc", "--nr-on", "--no-ddx-fix", "--suppress-hs10bit", "--suppress-ntsc-pal", "--dry-run"],
        ):
            r = subprocess.run([sys.executable, "-I", "-B", str(CT6 / "open_gate_apply.py"), *cmd],
                               capture_output=True, text=True, encoding="utf8", errors="replace", timeout=60)
            self.assertEqual(r.returncode, 0, f"{cmd}: {r.stderr[-400:]}")
