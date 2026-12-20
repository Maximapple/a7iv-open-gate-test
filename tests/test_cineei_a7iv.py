# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
"""Offline pinned-build, CLI, and Unicorn ELF tests for A7 IV 6.02 Cine EI.

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
Runs completely offline with zero external firmware required and zero skipped tests.
"""
from __future__ import annotations

import json
import os
import re
import struct
import subprocess
import sys
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, Uc
from unicorn.arm64_const import *

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
HELPER = CT6 / "helper"
DESIGNS = ROOT / "windows/tools/modding/designs"
CONTRIB = ROOT / "contrib/a7iv/cineei"

sys.path.insert(0, str(CT6))
sys.path.insert(0, str(CT6.parent / "CT1_usb_first_contact"))
sys.path.insert(0, str(CONTRIB / "ceiiso"))
import ct1_common as c  # noqa: E402
import ct6_level1_run as R  # noqa: E402
import emu_ceiiso_a7iv as E  # noqa: E402
import open_gate_apply as app  # noqa: E402

BASE = E.BASE
PAGESIZE = 4096
RX_END = 0x050BBA57
RW_START = 0x050CC648
BSS_END = 0x08F5FFD0


class SyntheticProcess:
    """Minimal sparse in-memory A7 IV 6.02 appFw.so model populated from checked-in headers & JSON."""

    def __init__(self, regions: list[tuple[int, bytes]] | None = None):
        self.maps_text = E.MAPS_TEXT
        self.segs = [
            (0x0, 0x0, RX_END, RX_END, 5),
            (0x50BC648, RW_START, 0xCECCE0, BSS_END - RW_START, 6),
        ]
        self.pages: dict[int, bytearray] = {}
        if regions:
            for va, data in regions:
                assert self.write(BASE + va, data), f"unmapped synthetic va {va:#x}"

    def raw_page(self, pa: int) -> bytes:
        return bytes(PAGESIZE)

    def _get_page(self, pa: int) -> bytearray | None:
        if pa in self.pages:
            return self.pages[pa]
        va = pa - BASE
        for _off, sva, _fsz, msz, _fl in self.segs:
            if sva <= va + PAGESIZE - 1 and va < sva + msz:
                buf = bytearray(PAGESIZE)
                self.pages[pa] = buf
                return buf
        return None

    def read(self, addr: int, n: int) -> bytes | None:
        out = bytearray()
        cur = 0
        while cur < n:
            a = addr + cur
            pa = a & ~(PAGESIZE - 1)
            po = a & (PAGESIZE - 1)
            take = min(n - cur, PAGESIZE - po)
            pg = self._get_page(pa)
            if pg is None:
                return None
            out.extend(pg[po:po + take])
            cur += take
        return bytes(out)

    def write(self, addr: int, data: bytes) -> bool:
        cur = 0
        while cur < len(data):
            a = addr + cur
            pa = a & ~(PAGESIZE - 1)
            po = a & (PAGESIZE - 1)
            take = min(len(data) - cur, PAGESIZE - po)
            pg = self._get_page(pa)
            if pg is None:
                return False
            pg[po:po + take] = data[cur:cur + take]
            cur += take
        return True

    def clone(self) -> "SyntheticProcess":
        s = SyntheticProcess()
        s.pages = {pa: bytearray(buf) for pa, buf in self.pages.items()}
        return s

    def snap(self) -> dict[int, bytes]:
        return {pa: bytes(buf) for pa, buf in self.pages.items()}


def _parse_c_bytes(txt: str, name: str) -> bytes:
    m = re.search(rf"{re.escape(name)}\[[^\]]+\]\s*=\s*\{{([^}}]+)\}}", txt)
    assert m, f"missing array {name}"
    return bytes(int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]+)", m.group(1)))


def _seed_ceiiso() -> SyntheticProcess:
    h = (CONTRIB / "ceiiso/expected_ce_ceiiso_a7iv_v1.h").read_text(encoding="utf8")
    guards = [(int(a, 16), int(k), int(v, 16))
              for a, k, v in re.findall(r"\{ 0x([0-9a-f]+)u, (\d)u, 0x([0-9a-f]+)ull \}", h, re.IGNORECASE)]
    regions = []
    for va, kind, val in guards:
        regions.append((va, struct.pack("<Q", (BASE + val) if kind else val)))
    return SyntheticProcess(regions)


def _seed_bkclamp3() -> SyntheticProcess:
    h = (CONTRIB / "bkclamp3/expected_pb_bkclamp3_a7iv_v1.h").read_text(encoding="utf8")
    pat = re.compile(
        r"\{ 0x([0-9a-f]+)u, (\d+)u, (\d)u, \{ ([^}]+) \}, \{ ([^}]+) \} \}"
    )
    regions = []
    for va_s, ln_s, _k, st_s, _ch_s in pat.findall(h):
        va, ln = int(va_s, 16), int(ln_s)
        bs = bytes(int(x, 16) for x in re.findall(r"0x([0-9a-f]+)", st_s))[:ln]
        regions.append((va, bs))
    return SyntheticProcess(regions)


def _seed_cineei2() -> tuple[SyntheticProcess, list[int]]:
    h = (CONTRIB / "cineei2/expected_ci_cineei2_a7iv_v1.h").read_text(encoding="utf8")
    des = json.loads((DESIGNS / "cineei2_a7iv_v1.json").read_text(encoding="utf8"))
    regions: list[tuple[int, bytes]] = [
        (0x016EB3C0, _parse_c_bytes(h, "ci_cave_stock")),
    ]
    for gva_s, gln_s, gbs_s in re.findall(r"\{ 0x([0-9a-f]+)u, (\d+)u, \{ ([^}]+) \} \}", h):
        ln = int(gln_s)
        regions.append((int(gva_s, 16), bytes(int(x, 16) for x in re.findall(r"0x([0-9a-f]+)", gbs_s))[:ln]))
    hooks_block = re.search(r"ci_hooks\[CI_NHOOK\][\s\S]*?\};", h).group(0)
    for hva_s, old_s, _new_s in re.findall(r"\{ 0x([0-9a-f]+)u, 0x([0-9a-f]+)u, 0x([0-9a-f]+)u \}", hooks_block):
        regions.append((int(hva_s, 16), struct.pack("<I", int(old_s, 16))))
    preds_block = re.search(r"ci_preds\[CI_NPRED\][\s\S]*?\};", h).group(0)
    for pva_s, old_s, _new_s in re.findall(r"\{ 0x([0-9a-f]+)u, 0x([0-9a-f]+)u, 0x([0-9a-f]+)u \}", preds_block):
        regions.append((int(pva_s, 16), struct.pack("<Q", BASE + int(old_s, 16))))
    ui_block = re.search(r"ci_ui\[CI_NUI\][\s\S]*?\};", h).group(0)
    for uva_s, old_s, _new_s in re.findall(r"\{ 0x([0-9a-f]+)u, (\d+)u, (\d+)u \}", ui_block):
        regions.append((int(uva_s, 16), bytes([int(old_s)])))
    ctrs = [int(x["va"], 16) for x in des["counters"]]
    for i, cva in enumerate(ctrs):
        regions.append((cva, struct.pack("<I", 0 if i in (0, 10) else (2 if i % 7 == 0 else 1))))
    for sp in des["cell_spans"]:
        sv, sl = int(sp["va"], 16), int(sp["len"])
        regions.append((sv, b"\x00\x00\x00\x01" if sv == 0x07FEC78C else b"\x01" * sl))
    regions.append((0x07FEC780, struct.pack("<Q", BASE + 0x07FEC778)))
    return SyntheticProcess(regions), ctrs


class CineEIA7IVTests(unittest.TestCase):
    def test_libraries_pinned_under_size_cap_and_freestanding(self):
        bundles = (
            ("bkclamp3_a7iv_v1", (app.BKCLAMP3_CHECK, app.BKCLAMP3_APPLY, app.BKCLAMP3_PB)),
            ("ceiiso_a7iv_v1", (app.CEIISO_CHECK, app.CEIISO_APPLY, app.CEIISO_PB)),
            ("cineei2_a7iv_v1", (app.CINEEI_CHECK, app.CINEEI_APPLY, app.CINEEI_PB)),
        )
        for design, steps in bundles:
            self.assertIn(design, R.DESIGN_LIBS)
            for lvl, step in zip((36, 37, 38), steps):
                fn, sha = R.DESIGN_LIBS[design][lvl]
                self.assertEqual(step[0], lvl)
                self.assertEqual(step[1], design)
                self.assertEqual(step[2], sha)
                p = HELPER / fn
                self.assertTrue(p.is_file(), fn)
                raw = p.read_bytes()
                self.assertLessEqual(len(raw), 65520, fn)
                self.assertEqual(c.sha256(raw), sha, fn)
                with p.open("rb") as f:
                    ef = ELFFile(f)
                    dyn = ef.get_section_by_name(".dynamic")
                    needed = [t.needed for t in dyn.iter_tags() if t.entry.d_tag == "DT_NEEDED"]
                    self.assertEqual(needed, [], f"{fn} has NEEDED={needed}")

    def test_design_json_and_non_collision(self):
        for name in ("bkclamp3_a7iv_v1", "ceiiso_a7iv_v1", "cineei2_a7iv_v1"):
            d = json.loads((DESIGNS / f"{name}.json").read_text(encoding="utf8"))
            self.assertEqual(d["design"], name)
            self.assertEqual(d["build"], "a7iv_602")
            self.assertIn("OFFLINE-EMULATED ONLY", d["title"])

        bk = json.loads((DESIGNS / "bkclamp3_a7iv_v1.json").read_text(encoding="utf8"))
        ci = json.loads((DESIGNS / "cineei2_a7iv_v1.json").read_text(encoding="utf8"))
        ce = json.loads((DESIGNS / "ceiiso_a7iv_v1.json").read_text(encoding="utf8"))

        self.assertEqual(int(ci["cave"]["va"], 16), 0x016EB3C0)
        self.assertEqual(int(ci["cave"]["size"]), 192)
        self.assertEqual(int(ci["undo"]["va"], 16), 0x08F55000)
        self.assertEqual([int(x, 16) for x in bk["window"]], [0x016EC020, 0x016EC140])
        self.assertEqual(len(ci["counters"]), 76)
        self.assertEqual(len(ci["cell_spans"]), 7)
        self.assertEqual(ci["ui_count"], 62)
        self.assertEqual(ce["src_col"], 18)
        self.assertEqual(ce["dst_col"], 19)

        # RX & RW non-collision with pr-xml3x2, camid, shutterangle3, and between bkclamp3/cineei2/ceiiso
        ranges_rx = [
            (0x0006E1C0, 0x0006E220),  # pr-xml3x2
            (0x016D2820, 0x016D2940),  # camid
            (0x016D3000, 0x016D3C00),  # shutterangle3
            (0x016EB3C0, 0x016EB480),  # cineei2
            (0x016EC020, 0x016EC140),  # bkclamp3
        ]
        ranges_rx.sort()
        for (_, hi), (lo, _) in zip(ranges_rx, ranges_rx[1:]):
            self.assertLessEqual(hi, lo)

        ci_vas = {int(p["va"], 16) for p in ci["patches"]}
        bk_vas = {int(p["va"], 16) for p in bk["patches"]}
        ce_vas = {int(p["va"], 16) for p in ce["patches"]}
        self.assertFalse(ci_vas & bk_vas)
        self.assertFalse(ci_vas & ce_vas)
        self.assertFalse(bk_vas & ce_vas)

    def test_launchers_desktop_and_cli_selftests(self):
        for name in ("cineei_apply", "cineei_putback"):
            self.assertTrue((ROOT / "macos" / f"{name}.command").is_file())
            self.assertTrue((ROOT / "windows" / f"{name}.cmd").is_file())
        d = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf8"))
        action_args = [tuple(a["args"]) for a in d["actions"]]
        self.assertIn(("--cineei-only",), action_args)
        self.assertIn(("--cineei-putback",), action_args)
        self.assertIn(("--cineei",), [tuple(b["args"]) for b in d["boxes"]])
        self.assertIn("--cineei", d["extra"])

        for cli in (
            ["--cineei-only"],
            ["--cineei-only", "--check"],
            ["--cineei-putback"],
            ["--ntsc", "--nr-on", "--no-ddx-fix", "--cineei"],
        ):
            for mode in ("--selftest", "--dry-run"):
                r = subprocess.run(
                    [sys.executable, "-I", "-B", str(CT6 / "open_gate_apply.py"), *cli, mode],
                    capture_output=True, text=True, encoding="utf8", errors="replace",
                )
                self.assertEqual(r.returncode, 0, (cli, mode, r.stdout[-400:], r.stderr[-400:]))

        r_apply = subprocess.run(
            [sys.executable, "-I", "-B", str(CT6 / "open_gate_apply.py"), "--cineei-only", "--selftest"],
            capture_output=True, text=True, check=True,
        )
        self.assertLess(r_apply.stdout.index("bkclamp3_a7iv_v1"), r_apply.stdout.index("ceiiso_a7iv_v1"))
        self.assertLess(r_apply.stdout.index("ceiiso_a7iv_v1"), r_apply.stdout.index("cineei2_a7iv_v1"))

        r_pb = subprocess.run(
            [sys.executable, "-I", "-B", str(CT6 / "open_gate_apply.py"), "--cineei-putback", "--selftest"],
            capture_output=True, text=True, check=True,
        )
        self.assertLess(r_pb.stdout.index("cineei2_a7iv_v1"), r_pb.stdout.index("ceiiso_a7iv_v1"))
        self.assertLess(r_pb.stdout.index("ceiiso_a7iv_v1"), r_pb.stdout.index("bkclamp3_a7iv_v1"))

    def test_synthetic_unicorn_elf_lifecycle_all_three(self):
        # 1. ceiiso_a7iv_v1
        base = _seed_ceiiso()
        start = base.snap()
        p = base.clone()
        for lvl, expect in ((36, "verdict: READY:"), (37, "DONE:"), (36, "verdict: APPLIED:"), (37, "NOTHING TO DO:"), (38, "DONE:"), (38, "NOTHING TO DO:")):
            fn, _ = R.DESIGN_LIBS["ceiiso_a7iv_v1"][lvl]
            r = E.run_elf_ctor(HELPER / fn, p)
            self.assertIn(expect, r["text"])
            R.LEVEL, R.DESIGN = lvl, "ceiiso_a7iv_v1"
            self.assertTrue(R.check_result(r["text"].encode())["complete"])
        self.assertFalse(E.diff_snaps(start, p.snap(), proc=base))

        # 2. bkclamp3_a7iv_v1 + hook clamp execution on synthetic memory
        base_bk = _seed_bkclamp3()
        start_bk = base_bk.snap()
        p_bk = base_bk.clone()
        for lvl, expect in ((36, "verdict: READY:"), (37, "DONE:"), (36, "verdict: APPLIED:"), (37, "NOTHING TO DO:")):
            fn, _ = R.DESIGN_LIBS["bkclamp3_a7iv_v1"][lvl]
            r = E.run_elf_ctor(HELPER / fn, p_bk)
            self.assertIn(expect, r["text"])
            R.LEVEL, R.DESIGN = lvl, "bkclamp3_a7iv_v1"
            self.assertTrue(R.check_result(r["text"].encode())["complete"])

        # Verify bkclamp3 cave redirects LOG BKID > 1 -> 1 and ISO BKID != 0 -> 0 in Unicorn
        uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        uc.mem_map(0x0, 0x08F70000)
        uc.mem_map(0x10000000, 0x40000)
        uc.mem_write(0x016EC020, p_bk.read(BASE + 0x016EC020, 240))
        uc.mem_write(0x01716A40, p_bk.read(BASE + 0x01716A40, 16))
        uc.mem_write(0x10030000, b"\xc0\x03\x5f\xd6")
        uc.mem_write(0x05A57E60, struct.pack("<Q", 0x10030000))
        uc.mem_write(0x10010000, struct.pack("<Q", 0xAABBCC0000000003))
        uc.reg_write(UC_ARM64_REG_X0, 0x02CF)
        uc.reg_write(UC_ARM64_REG_X1, 0x02CF1443)
        uc.reg_write(UC_ARM64_REG_X2, 0x10010000)
        uc.reg_write(UC_ARM64_REG_LR, 0x0308BE94)
        uc.emu_start(0x01716A40, 0x10030000, count=200)
        self.assertEqual(uc.reg_read(UC_ARM64_REG_X2), 0x08F54000)
        self.assertEqual(struct.unpack("<Q", uc.mem_read(0x08F54000, 8))[0], 0xAABBCC0000000001)

        r38 = E.run_elf_ctor(HELPER / R.DESIGN_LIBS["bkclamp3_a7iv_v1"][38][0], p_bk)
        self.assertIn("DONE:", r38["text"])
        self.assertFalse(E.diff_snaps(start_bk, p_bk.snap(), proc=base_bk))

        # 3. cineei2_a7iv_v1 + hook island execution on synthetic memory
        base_ci, ctrs = _seed_cineei2()
        start_ci = base_ci.snap()
        p_ci = base_ci.clone()
        for lvl, expect in ((36, "verdict: READY:"), (37, "DONE:"), (36, "verdict: APPLIED:"), (37, "NOTHING TO DO:")):
            fn, _ = R.DESIGN_LIBS["cineei2_a7iv_v1"][lvl]
            r = E.run_elf_ctor(HELPER / fn, p_ci)
            self.assertIn(expect, r["text"])
            R.LEVEL, R.DESIGN = lvl, "cineei2_a7iv_v1"
            self.assertTrue(R.check_result(r["text"].encode())["complete"])
        self.assertEqual(struct.unpack("<I", p_ci.read(BASE + ctrs[1], 4))[0], 0)
        self.assertEqual(struct.unpack("<I", p_ci.read(BASE + ctrs[7], 4))[0], 1)

        # Verify step8_seq_1 forces 0x0E (800) / 0x13 (2500) in Unicorn
        uc2 = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        uc2.mem_map(0x0, 0x08F70000)
        uc2.mem_map(0x10000000, 0x40000)
        uc2.mem_write(0x016EB3C0, p_ci.read(BASE + 0x016EB3C0, 192))
        uc2.mem_write(0x03222804, p_ci.read(BASE + 0x03222804, 4))
        for base_iso, want in ((0, 0x0E), (1, 0x13)):
            uc2.mem_write(0x07FEC770, struct.pack("<I", 3))
            uc2.mem_write(0x07FEE3C0, struct.pack("<I", base_iso))
            uc2.mem_write(0x10010024, struct.pack("<I", 0x99))
            uc2.reg_write(UC_ARM64_REG_X19, 0x10010000)
            uc2.reg_write(UC_ARM64_REG_W0, 5)
            uc2.emu_start(0x03222804, 0x03222808, count=200)
            self.assertEqual(struct.unpack("<I", uc2.mem_read(0x10010024, 4))[0], want)

        # Put back clamps live RAM_LOG_VA and RAM_BASE_ISO_VA first and restores stock bit-for-bit
        p_ci.write(BASE + 0x07FEC770, struct.pack("<I", 3))
        p_ci.write(BASE + 0x07FEE3C0, struct.pack("<I", 1))
        r38ci = E.run_elf_ctor(HELPER / R.DESIGN_LIBS["cineei2_a7iv_v1"][38][0], p_ci)
        self.assertIn("DONE:", r38ci["text"])
        self.assertEqual(struct.unpack("<I", p_ci.read(BASE + 0x07FEC770, 4))[0], 1)
        self.assertEqual(struct.unpack("<I", p_ci.read(BASE + 0x07FEE3C0, 4))[0], 0)
        p_ci.write(BASE + 0x07FEC770, b"\x00\x00\x00\x00")
        self.assertFalse(E.diff_snaps(start_ci, p_ci.snap(), proc=base_ci))

    def test_so_strings_and_docs_leak_free(self):
        # Verify built .so files do not embed host paths or private camera identifiers
        bad_tokens = (
            "/" + "Users/",
            ".para" + "dev",
            "camera_" + "private",
            "D08D60" + "1F53D9",
        )
        for design in ("bkclamp3_a7iv_v1", "ceiiso_a7iv_v1", "cineei2_a7iv_v1"):
            for lvl in (36, 37, 38):
                raw = (HELPER / R.DESIGN_LIBS[design][lvl][0]).read_bytes()
                txt = raw.decode("latin1")
                for tok in bad_tokens:
                    self.assertNotIn(tok, txt)
                for m in re.finditer("/t" + "mp[A-Za-z0-9_./-]*", txt):
                    self.assertTrue(
                        m.group(0).startswith(("/tmp/jiritsu", "/tmp/jbusy", "/tmp/readcheck_result.txt", "/tmp_wbshd/readcheck_result.txt")),
                        f"unexpected temp-path string {m.group(0)!r} in {design} L{lvl}",
                    )
        readme = (CONTRIB / "README.md").read_text(encoding="utf8")
        self.assertIn("OFFLINE-EMULATED ONLY", readme)
        self.assertIn("800 / 2500", readme)


if __name__ == "__main__":
    unittest.main()
