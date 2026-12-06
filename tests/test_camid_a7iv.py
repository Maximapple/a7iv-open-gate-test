"""Offline tests and AArch64 Unicorn ELF emulation for camid_a7iv_v1 + camid_bkclamp_a7iv_v1 (A7 IV 6.02).

OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.

Always runs (no firmware files required):
  - Pin, SHA-256, DESIGN_LIBS, DT_NEEDED == [], DT_SONAME == libJit.so, case-safe filename checks
  - Disjointness verification against shutterangle3 (RX cave 0x016d3000..0x016d3c00, .bss 0x08f50000)
  - Header/JSON parity for expected_mp_camid_a7iv_v1.h (38 sites) & expected_pb_camid_bkclamp_a7iv_v1.h
  - open_gate_apply.py wiring, ordering (bkclamp before camid; camid putback before bkclamp),
    desktop/kit_options.json, launchers, and --dry-run / --selftest subprocess runs
  - Full AArch64 Unicorn ELF emulation of BOTH libJit_level{18,19,20}_camid_a7iv_v1.so and
    libJit_level{36,37,38}_camid_bkclamp_a7iv_v1.so (lifecycle, ct6_level1_run.check_result parser,
    live hooked Backup_write clamp execution across all 6 callers, refusals, rollbacks)
  - Zero-leak scan across all camid files
"""
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
DES = ROOT / "windows/tools/modding/designs"
HLP = CT6 / "helper"
CONTRIB = ROOT / "contrib/a7iv/camid"
MP_HEADER = HLP / "expected_mp_camid_a7iv_v1.h"
PB_HEADER = HLP / "expected_pb_camid_bkclamp_a7iv_v1.h"

sys.path.insert(0, str(CT6))
sys.path.insert(0, str(CT6.parent / "CT1_usb_first_contact"))
import ct1_common as c  # noqa: E402
import ct6_level1_run  # noqa: E402
import open_gate_apply  # noqa: E402

from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM, Uc  # noqa: E402
from unicorn.arm64_const import (  # noqa: E402
    UC_ARM64_REG_CPACR_EL1,
    UC_ARM64_REG_LR,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_W1,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,
    UC_ARM64_REG_X5,
    UC_ARM64_REG_X8,
    UC_ARM64_REG_X16,
    UC_ARM64_REG_X17,
)

BASE = 0x7F60C49000
PAGE = 0x1000
LIB_BASE = 0x40000000
STACK_TOP = 0x7FF00000
STOP = 0x7FFF0000
MMAP_AT = 0x60000000
AVCAM_PHYS = 0x401000000
AV_FIRST = 0x381000
AV_BYTES = 0x3000
RESULT = "/tmp_wbshd/readcheck_result.txt"

STUB = 0x1716A40
STUB_GOT = 0x5A57E60
WRAPPER_RETS = (0x30B7F4C, 0x308BE94, 0x30A27A4, 0x30A3358, 0x30B7BD8)
THREAD_RET = 0x364BDEC
SLOT_A = 0x08F51000
SLOT_B = 0x08F51008
BKID_REEL = 0x02CF1BE3
BKID_NAMING = 0x02CF0240

A7IV_MAPS = (
    "7f60c49000-7f65d05000 r-xp 00000000 fc:8f 108743                         /usr/lib/appFw.so\n"
    "7f65d05000-7f65d15000 ---p 050bc000 fc:8f 108743                         /usr/lib/appFw.so\n"
    "7f65d15000-7f666a0000 r--p 050bc000 fc:8f 108743                         /usr/lib/appFw.so\n"
    "7f666a0000-7f66a03000 rw-p 05a47000 fc:8f 108743                         /usr/lib/appFw.so\n"
    "7f66a03000-7f69ba9000 rw-p 00000000 00:00 0 \n"
)


def _elf_dyn_info(so_path):
    elf = so_path.read_bytes()
    off, es, num = struct.unpack_from("<Q", elf, 0x20)[0], *struct.unpack_from("<HH", elf, 0x36)
    ph = [struct.unpack_from("<IIQQQQQQ", elf, off + k * es) for k in range(num)]
    va2off = lambda va: next(p[2] + va - p[3] for p in ph if p[0] == 1 and p[3] <= va < p[3] + p[5])
    dyn = next(p for p in ph if p[0] == 2)
    tags, needed = {}, []
    for o in range(dyn[2], dyn[2] + dyn[5], 16):
        t, v = struct.unpack_from("<qQ", elf, o)
        if t == 0:
            break
        if t == 1:
            needed.append(v)
        else:
            tags[t] = v
    if 5 not in tags:
        return [], None
    strtab = va2off(tags[5])

    def rstr(idx):
        end = elf.find(b"\0", strtab + idx)
        return "" if end < 0 else elf[strtab + idx:end].decode("ascii", "replace")

    return [rstr(v) for v in needed], (rstr(tags[14]) if 14 in tags else None)


def _parse_mp_header():
    text = MP_HEADER.read_text(encoding="utf8")

    def tbl(name):
        m = re.search(r"static const struct mp_site %s\[\] = \{[^\n]*\n(.*?)\n\};" % name, text, re.S)
        assert m is not None
        pat = re.compile(r"\{ (0x[0-9a-f]+), (\d+), (\d), \{ ([^}]*) \}, \{([^}]*)\} \}")
        out = []
        for x in pat.finditer(m.group(1)):
            ln = int(x.group(2))
            st = bytes(int(b, 16) for b in x.group(4).split(",") if b.strip())[:ln]
            ch = bytes(int(b, 16) for b in x.group(5).split(",") if b.strip())[:ln]
            out.append((int(x.group(1), 16), ln, int(x.group(3)), st, ch))
        return out

    return tbl("mp_av"), tbl("mp_lm"), tbl("mp_ld")


def _parse_pb_header():
    text = PB_HEADER.read_text(encoding="utf8")
    m = re.search(r"static const struct pb_site pb_s0\[\d+\] = \{\n(.*?)\n\};", text, re.S)
    assert m is not None
    pat = re.compile(r"\{ (0x[0-9a-f]+), (\d+), (\d), \{ ([^}]*) \}, \{([^}]*)\} \}")
    out = []
    for x in pat.finditer(m.group(1)):
        ln = int(x.group(2))
        st = bytes(int(b, 16) for b in x.group(4).split(",") if b.strip())[:ln]
        ch = bytes(int(b, 16) for b in x.group(5).split(",") if b.strip())[:ln]
        out.append((int(x.group(1), 16), ln, int(x.group(3)), st, ch))
    return out


def _synthetic_mp_mem():
    av_t, lm_t, ld_t = _parse_mp_header()
    av = bytearray(AV_BYTES)
    for off, n, _, st, _ in av_t:
        av[off - AV_FIRST:off - AV_FIRST + n] = st
    pages = {va & ~(PAGE - 1): bytearray(PAGE) for va, *_ in lm_t + ld_t}
    for va, n, kind, st, _ in lm_t + ld_t:
        val = struct.pack("<Q", BASE + struct.unpack("<Q", st)[0]) if kind == 2 else st
        pg = va & ~(PAGE - 1)
        pages[pg][va - pg:va - pg + n] = val
    return av, pages, av_t, lm_t, ld_t


def _load_so(mu, data):
    phoff = struct.unpack_from("<Q", data, 0x20)[0]
    es, n = struct.unpack_from("<HH", data, 0x36)
    segs = [struct.unpack_from("<IIQQQQQQ", data, phoff + i * es) for i in range(n) if struct.unpack_from("<I", data, phoff + i * es)[0] == 1]
    hi = max(s[3] + s[6] for s in segs)
    mu.mem_map(LIB_BASE, (hi + 0x10000) & ~(PAGE - 1))
    for s in segs:
        mu.mem_write(LIB_BASE + s[3], data[s[2]:s[2] + s[5]])
    shoff = struct.unpack_from("<Q", data, 0x28)[0]
    ses, sn, ssi = struct.unpack_from("<HHH", data, 0x3A)
    secs = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * ses) for i in range(sn)]
    shstr = data[secs[ssi][4]:secs[ssi][4] + secs[ssi][5]]

    def nm(idx):
        end = shstr.find(b"\0", idx)
        return "" if end < 0 else shstr[idx:end].decode("ascii", "replace")

    by = {nm(s[0]): s for s in secs}
    if ".rela.dyn" in by:
        rsec = by[".rela.dyn"]
        for o in range(rsec[4], rsec[4] + rsec[5], 24):
            off, info, add = struct.unpack_from("<QQq", data, o)
            if (info & 0xFFFFFFFF) == 1027:
                mu.mem_write(LIB_BASE + off, struct.pack("<Q", LIB_BASE + add))
    ia = by[".init_array"]
    return [struct.unpack_from("<Q", bytes(mu.mem_read(LIB_BASE + ia[3], ia[5])), k)[0] for k in range(0, ia[5], 8)]


def _run_mp_elf(so_path, av, pages, maps_text=A7IV_MAPS, readonly=False, fail_write=None, unseen_write=None):
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(UC_ARM64_REG_CPACR_EL1, mu.reg_read(UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    inits = _load_so(mu, so_path.read_bytes())

    mu.mem_map(STACK_TOP - 0x100000, 0x100000)
    mu.mem_map(STOP, PAGE)
    mu.mem_write(STOP, b"\xc0\x03\x5f\xd6")
    for p, buf in pages.items():
        mu.mem_map(BASE + p, PAGE)
        mu.mem_write(BASE + p, bytes(buf))
    mu.mem_map(MMAP_AT, 0x10000)

    state = {"fds": {}, "next_fd": 3, "out": bytearray(), "writes": [], "nwrite": 0, "bad": []}
    maps_b = maps_text.encode()

    def cstr(addr):
        out = bytearray()
        while True:
            b = mu.mem_read(addr + len(out), 1)[0]
            if not b:
                return out.decode("ascii", "replace")
            out.append(b)

    def hook_svc(uc, _intno, _):
        nr, a0, a1, a2, a3, _a4, a5 = [uc.reg_read(k) for k in (
            UC_ARM64_REG_X8, UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2,
            UC_ARM64_REG_X3, UC_ARM64_REG_X4, UC_ARM64_REG_X5,
        )]
        ret = lambda v: uc.reg_write(UC_ARM64_REG_X0, v & 0xFFFFFFFFFFFFFFFF)
        if nr == 175:
            return ret(0)
        if nr == 56:
            path, flags = cstr(a1), a2
            fd = state["next_fd"]
            state["next_fd"] += 1
            if path == RESULT:
                state["fds"][fd] = ("result",)
                return ret(fd)
            if path == "/proc/self/maps":
                state["fds"][fd] = ("maps", 0)
                return ret(fd)
            if path == "/dev/mem":
                if readonly and (flags & 3) != 0:
                    state["bad"].append("/dev/mem not readonly")
                state["fds"][fd] = ("devmem",)
                return ret(fd)
            if path == "/proc/self/mem":
                if readonly:
                    state["bad"].append("opened /proc/self/mem in readonly")
                state["fds"][fd] = ("procmem",)
                return ret(fd)
            state["bad"].append("bad open: " + path)
            return ret(-2)
        if nr == 57:
            state["fds"].pop(a0, None)
            return ret(0)
        if nr == 63:
            f = state["fds"].get(a0)
            pos = f[1]
            chunk = maps_b[pos:pos + a2]
            uc.mem_write(a1, chunk)
            state["fds"][a0] = ("maps", pos + len(chunk))
            return ret(len(chunk))
        if nr == 64:
            state["out"].extend(uc.mem_read(a1, a2))
            return ret(a2)
        if nr == 67:
            off = a3 - AVCAM_PHYS - AV_FIRST
            uc.mem_write(a1, bytes(av[off:off + a2]))
            return ret(a2)
        if nr == 68:
            assert not readonly
            state["nwrite"] += 1
            if fail_write == state["nwrite"]:
                return ret(-5)
            blob = bytes(uc.mem_read(a1, a2))
            state["writes"].append((a3 - BASE, blob))
            if unseen_write != state["nwrite"]:
                uc.mem_write(a3, blob)
            return ret(a2)
        if nr == 222:
            assert a5 == AVCAM_PHYS + AV_FIRST and a1 == AV_BYTES
            if readonly and a2 != 1:
                state["bad"].append("mmap writable in readonly")
            uc.mem_write(MMAP_AT, bytes(av))
            return ret(MMAP_AT)
        if nr == 215:
            return ret(0)
        state["bad"].append("unexpected syscall %d" % nr)
        return ret(-38)

    mu.hook_add(UC_HOOK_INTR, hook_svc)
    for fn in inits:
        mu.reg_write(UC_ARM64_REG_SP, STACK_TOP - 0x1000)
        mu.reg_write(UC_ARM64_REG_LR, STOP)
        mu.emu_start(fn, STOP)

    new_pages = {p: bytearray(mu.mem_read(BASE + p, PAGE)) for p in pages}
    return state["out"], state, new_pages


def _run_pb_elf(so_path, seg0_mem, readonly=False, fail_write=None, unseen_write=None):
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(UC_ARM64_REG_CPACR_EL1, mu.reg_read(UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    inits = _load_so(mu, so_path.read_bytes())

    mu.mem_map(STACK_TOP - 0x100000, 0x100000)
    mu.mem_map(STOP, PAGE)
    mu.mem_write(STOP, b"\xc0\x03\x5f\xd6")
    mu.mem_map(BASE, len(seg0_mem))
    mu.mem_write(BASE, bytes(seg0_mem))

    maps_b = (f"{BASE:x}-{BASE + len(seg0_mem):x} r-xp 00000000 fc:8f 108743                         /usr/lib/appFw.so\n").encode()
    ver_b = b"Linux version 4.19 (a7iv-emu)\n"
    state = {"fds": {}, "next_fd": 3, "out": bytearray(), "writes": [], "nwrite": 0, "bad": []}

    def cstr(addr):
        out = bytearray()
        while True:
            b = mu.mem_read(addr + len(out), 1)[0]
            if not b:
                return out.decode("ascii", "replace")
            out.append(b)

    def hook_svc(uc, _intno, _):
        nr, a0, a1, a2, a3 = [uc.reg_read(k) for k in (
            UC_ARM64_REG_X8, UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
        )]
        ret = lambda v: uc.reg_write(UC_ARM64_REG_X0, v & 0xFFFFFFFFFFFFFFFF)
        if nr == 175:
            return ret(0)
        if nr == 56:
            path, flags = cstr(a1), a2
            fd = state["next_fd"]
            state["next_fd"] += 1
            if path == RESULT:
                state["fds"][fd] = ("result",)
                return ret(fd)
            if path in ("/proc/self/maps", "/proc/version"):
                state["fds"][fd] = (path, 0)
                return ret(fd)
            if path == "/proc/self/mem":
                if readonly and (flags & 3) != 0:
                    state["bad"].append("/proc/self/mem not readonly")
                state["fds"][fd] = ("procmem",)
                return ret(fd)
            state["bad"].append("bad open: " + path)
            return ret(-2)
        if nr == 57:
            state["fds"].pop(a0, None)
            return ret(0)
        if nr == 63:
            tag, pos = state["fds"][a0]
            src = maps_b if tag == "/proc/self/maps" else ver_b
            chunk = src[pos:pos + a2]
            uc.mem_write(a1, chunk)
            state["fds"][a0] = (tag, pos + len(chunk))
            return ret(len(chunk))
        if nr == 64:
            state["out"].extend(uc.mem_read(a1, a2))
            return ret(a2)
        if nr == 67:
            uc.mem_write(a1, bytes(uc.mem_read(a3, a2)))
            return ret(a2)
        if nr == 68:
            assert not readonly
            state["nwrite"] += 1
            if fail_write == state["nwrite"]:
                return ret(-5)
            blob = bytes(uc.mem_read(a1, a2))
            state["writes"].append((a3 - BASE, blob))
            if unseen_write != state["nwrite"]:
                uc.mem_write(a3, blob)
            return ret(a2)
        state["bad"].append("unexpected syscall %d" % nr)
        return ret(-38)

    mu.hook_add(UC_HOOK_INTR, hook_svc)
    for fn in inits:
        mu.reg_write(UC_ARM64_REG_SP, STACK_TOP - 0x1000)
        mu.reg_write(UC_ARM64_REG_LR, STOP)
        mu.emu_start(fn, STOP)

    return state["out"], state, bytearray(mu.mem_read(BASE, len(seg0_mem)))


class CamIdA7IVTest(unittest.TestCase):
    def test_pins_levels_collision_and_elf_cleanliness(self):
        camid_libs = ct6_level1_run.DESIGN_LIBS["camid_a7iv_v1"]
        bk_libs = ct6_level1_run.DESIGN_LIBS["camid_bkclamp_a7iv_v1"]
        self.assertEqual(sorted(camid_libs), [18, 19, 20])
        self.assertEqual(sorted(bk_libs), [36, 37, 38])
        for table in (camid_libs, bk_libs):
            for lv, (name, sha) in table.items():
                p = HLP / name
                self.assertTrue(p.is_file(), name)
                self.assertEqual(c.sha256(p.read_bytes()), sha, (lv, name))
                needed, soname = _elf_dyn_info(p)
                self.assertEqual(needed, [], name)
                self.assertEqual(soname, "libJit.so", name)

        all_helpers = [p.name.lower() for p in HLP.glob("*.so")]
        self.assertEqual(len(all_helpers), len(set(all_helpers)))

        # Disjointness from shutterangle3 (0x016d3000..0x016d3c00, .bss 0x08f50000)
        bk_des = json.loads((DES / "camid_bkclamp_a7iv_v1.json").read_text(encoding="utf8"))
        lo, hi = (int(x, 16) for x in bk_des["window"])
        self.assertLess(hi, 0x016D3000)
        self.assertGreaterEqual(lo, 0x016D27A8)
        for s in bk_des["slots"]:
            self.assertGreaterEqual(int(s, 16), 0x08F51000)

    def test_design_and_header_parity(self):
        mp_txt = MP_HEADER.read_text(encoding="utf8")
        self.assertIn('#define MP_DESIGN "camid_a7iv_v1"', mp_txt)
        self.assertIn('#define MP_LIB "appFw.so"', mp_txt)
        self.assertIn("#define MP_LD 1", mp_txt)
        self.assertIn("38 sites", mp_txt)
        design = json.loads((DES / "camid_a7iv_v1.json").read_text(encoding="utf8"))
        self.assertEqual(len(design["patches"]), 38)
        self.assertIn("OFFLINE-EMULATED ONLY", design["title"])
        av_t, lm_t, ld_t = _parse_mp_header()
        self.assertEqual(sum(1 for e in lm_t if e[2] == 1), 33)
        self.assertEqual(sum(1 for e in ld_t if e[2] in (1, 4)), 5)
        self.assertEqual([e[0] for e in ld_t if e[2] == 4], [0x7FEABA6])
        self.assertGreaterEqual(len(av_t), 2)

        pb_txt = PB_HEADER.read_text(encoding="utf8")
        self.assertIn('#define PB_DESIGN "camid_bkclamp_a7iv_v1"', pb_txt)
        bk_des = json.loads((DES / "camid_bkclamp_a7iv_v1.json").read_text(encoding="utf8"))
        self.assertEqual(bk_des["hooks"], ["0x1716a40"])
        self.assertEqual(bk_des["bkids"], ["0x2cf1be3", "0x2cf0240"])
        self.assertEqual(bk_des["slots"], ["0x8f51000", "0x8f51008"])
        self.assertEqual(len(bk_des["patches"]), 16)

    def test_open_gate_apply_wiring_launchers_and_kit_options(self):
        # Ordering invariants: clamp applied first, put back last
        self.assertEqual(open_gate_apply.CAMID_BKCLAMP_APPLY[0], 37)
        self.assertEqual(open_gate_apply.CAMID_APPLY[0], 19)
        self.assertEqual(open_gate_apply.CAMID_PUTBACK[0], 20)
        self.assertEqual(open_gate_apply.CAMID_BKCLAMP_PB[0], 38)
        self.assertEqual(open_gate_apply.CAMID_BKCLAMP_CHK[0], 36)
        self.assertEqual(open_gate_apply.CAMID_CHK[0], 18)

        ko = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf8"))
        action_args = [tuple(x["args"]) for x in ko["actions"]]
        for args in (("--camid-check",), ("--camid-only",), ("--camid-putback",)):
            self.assertIn(args, action_args)
        self.assertIn("--camid", ko["extra"])
        self.assertTrue(any(x.get("args") == ["--camid"] for x in ko["boxes"]))
        for stem in ("camid_check", "camid_apply", "camid_putback"):
            mac = ROOT / "macos" / (stem + ".command")
            win = ROOT / "windows" / (stem + ".cmd")
            self.assertTrue(mac.is_file() and os.access(mac, os.X_OK), mac)
            self.assertTrue(win.is_file(), win)

    def test_open_gate_apply_dry_run_and_selftest(self):
        for form in (["--camid-check"], ["--camid-only"], ["--camid-putback"], ["--camid", "--ntsc", "--nr-on", "--no-ddx-fix"]):
            for mode in ("--dry-run", "--selftest"):
                r = subprocess.run(
                    [sys.executable, "-I", "-B", str(CT6 / "open_gate_apply.py")] + form + [mode],
                    capture_output=True, text=True, encoding="utf8", check=False,
                )
                self.assertEqual(r.returncode, 0, "%s %s: %s\n%s" % (form, mode, r.stdout, r.stderr))

    def test_unicorn_camid_elf_lifecycle_and_ct6_parser(self):
        av, stock_pages, _av_t, lm_t, ld_t = _synthetic_mp_mem()
        w18 = HLP / "libJit_level18_camid_a7iv_v1.so"
        w19 = HLP / "libJit_level19_camid_a7iv_v1.so"
        w20 = HLP / "libJit_level20_camid_a7iv_v1.so"

        saved = (ct6_level1_run.LEVEL, ct6_level1_run.DESIGN)
        try:
            # 1. L18 check at stock -> READY + parser verified
            raw, st, _ = _run_mp_elf(w18, av, stock_pages, readonly=True)
            self.assertFalse(st["bad"])
            self.assertFalse(st["writes"])
            ct6_level1_run.LEVEL, ct6_level1_run.DESIGN = 18, "camid_a7iv_v1"
            facts = ct6_level1_run.check_result(raw)
            self.assertTrue(facts["header_ok"] and facts["complete"])
            self.assertEqual(facts["level18"]["verdict"], "READY")
            self.assertEqual(facts["level18"]["libmpr"]["stock"], 33)
            self.assertEqual(facts["level18"]["data_segment"]["stock"], 5)

            # 2. L19 apply -> DONE (38 writes incl. both UNSETTLED skips)
            raw, st, app_pages = _run_mp_elf(w19, av, stock_pages, readonly=False)
            self.assertFalse(st["bad"])
            self.assertEqual(len(st["writes"]), 38)
            written_vas = {va for va, _ in st["writes"]}
            self.assertIn(0x3456638, written_vas)
            self.assertIn(0x345C3C0, written_vas)
            ct6_level1_run.LEVEL = 19
            facts = ct6_level1_run.check_result(raw)
            self.assertTrue(facts["header_ok"] and facts["complete"] and facts["level1920"]["done"])
            self.assertEqual(facts["level1920"]["written"]["libmpr"], 33)
            self.assertEqual(facts["level1920"]["data_segment"]["written"], 5)

            # 3. L18 check after apply -> APPLIED; L19 re-apply -> NOTHING TO DO
            raw, st, _ = _run_mp_elf(w18, av, app_pages, readonly=True)
            ct6_level1_run.LEVEL = 18
            self.assertEqual(ct6_level1_run.check_result(raw)["level18"]["verdict"], "APPLIED")
            raw, st, _ = _run_mp_elf(w19, av, app_pages, readonly=False)
            self.assertFalse(st["writes"])
            self.assertIn(b"NOTHING TO DO:", raw)

            # 4. L20 putback -> DONE & bit-exact stock
            raw, st, back_pages = _run_mp_elf(w20, av, app_pages, readonly=False)
            self.assertFalse(st["bad"])
            self.assertEqual(len(st["writes"]), 38)
            ct6_level1_run.LEVEL = 20
            self.assertTrue(ct6_level1_run.check_result(raw)["level1920"]["done"])
            self.assertEqual({p: bytes(b) for p, b in back_pages.items()}, {p: bytes(b) for p, b in stock_pages.items()})

            # 5. Refusals: guard flip, reloc tamper, missing .bss
            bad_guard = {p: bytearray(b) for p, b in stock_pages.items()}
            g_va = lm_t[0][0]
            bad_guard[g_va & ~(PAGE - 1)][g_va & (PAGE - 1)] ^= 1
            raw, st, _ = _run_mp_elf(w19, av, bad_guard, readonly=False)
            self.assertIn(b"nothing is written", raw)
            self.assertFalse(st["writes"])

            bad_rel = {p: bytearray(b) for p, b in stock_pages.items()}
            rel_va = next(e[0] for e in ld_t if e[2] == 2)
            bad_rel[rel_va & ~(PAGE - 1)][rel_va & (PAGE - 1)] ^= 0x10
            raw, st, _ = _run_mp_elf(w19, av, bad_rel, readonly=False)
            self.assertIn(b"does not equal load base plus the file's pointer value", raw)
            self.assertFalse(st["writes"])

            no_bss = "\n".join(l for l in A7IV_MAPS.splitlines() if "00:00 0" not in l) + "\n"
            raw, st, _ = _run_mp_elf(w19, av, stock_pages, maps_text=no_bss, readonly=False)
            self.assertIn(b"nothing is written", raw)
            self.assertFalse(st["writes"])

            # 6. Rollbacks: apply write fail, apply unseen write, putback fail
            for kw, base_pages in (({"fail_write": 10}, stock_pages), ({"unseen_write": 15}, stock_pages)):
                raw, _, rb_pages = _run_mp_elf(w19, av, base_pages, readonly=False, **kw)
                self.assertIn(b"NOT DONE: a step failed", raw)
                self.assertEqual({p: bytes(b) for p, b in rb_pages.items()}, {p: bytes(b) for p, b in base_pages.items()})
            raw, _, rb_pages = _run_mp_elf(w20, av, app_pages, readonly=False, fail_write=12)
            self.assertIn(b"NOT DONE: a step failed", raw)
            self.assertEqual({p: bytes(b) for p, b in rb_pages.items()}, {p: bytes(b) for p, b in app_pages.items()})
        finally:
            ct6_level1_run.LEVEL, ct6_level1_run.DESIGN = saved

    def test_unicorn_bkclamp_elf_and_live_backup_write_clamp(self):
        s0 = _parse_pb_header()
        seg0 = bytearray(0x3700000)
        for va, n, _k, st, _ch in s0:
            seg0[va:va + n] = st

        w36 = HLP / "libJit_level36_camid_bkclamp_a7iv_v1.so"
        w37 = HLP / "libJit_level37_camid_bkclamp_a7iv_v1.so"
        w38 = HLP / "libJit_level38_camid_bkclamp_a7iv_v1.so"

        saved = (ct6_level1_run.LEVEL, ct6_level1_run.DESIGN)
        try:
            # 1. L36 stock -> READY
            raw, st, _ = _run_pb_elf(w36, seg0, readonly=True)
            self.assertFalse(st["bad"])
            self.assertFalse(st["writes"])
            ct6_level1_run.LEVEL, ct6_level1_run.DESIGN = 36, "camid_bkclamp_a7iv_v1"
            f36 = ct6_level1_run.check_result(raw)
            self.assertTrue(f36["header_ok"] and f36["complete"])
            self.assertEqual(f36["level3638"]["verdict"], "READY")

            # 2. L37 apply -> DONE (16 writes, hook STUB last)
            raw, st, app_seg0 = _run_pb_elf(w37, seg0, readonly=False)
            self.assertFalse(st["bad"])
            self.assertEqual(len(st["writes"]), 16)
            self.assertEqual(st["writes"][-1][0], STUB)
            ct6_level1_run.LEVEL = 37
            self.assertTrue(ct6_level1_run.check_result(raw)["level3638"]["done"])

            # 3. L36 applied -> APPLIED; L37 re-apply -> NOTHING TO DO; L37 tampered stub -> refused
            raw, _, _ = _run_pb_elf(w36, app_seg0, readonly=True)
            ct6_level1_run.LEVEL = 36
            self.assertEqual(ct6_level1_run.check_result(raw)["level3638"]["verdict"], "APPLIED")

            raw, st, _ = _run_pb_elf(w37, app_seg0, readonly=False)
            self.assertFalse(st["writes"])
            self.assertIn(b"NOTHING TO DO:", raw)

            bad_stub = bytearray(seg0)
            bad_stub[STUB:STUB + 4] = b"\0\0\0\0"
            raw, st, _ = _run_pb_elf(w37, bad_stub, readonly=False)
            self.assertIn(b"refused:", raw)
            self.assertFalse(st["writes"])

            # 4. L38 putback -> DONE (16 writes, hook first) -> bit-exact stock
            raw, st, back_seg0 = _run_pb_elf(w38, app_seg0, readonly=False)
            self.assertFalse(st["bad"])
            self.assertEqual(len(st["writes"]), 16)
            self.assertEqual(st["writes"][0][0], STUB)
            self.assertEqual(back_seg0, seg0)

            # 5. Rollbacks (apply fail / unseen, putback fail)
            for kw, init_buf in (({"fail_write": 8}, seg0), ({"unseen_write": 12}, seg0), ({"fail_write": 8}, app_seg0)):
                lvl = w38 if init_buf is app_seg0 else w37
                raw, _, rb_seg0 = _run_pb_elf(lvl, init_buf, readonly=False, **kw)
                self.assertIn(b"NOT DONE:", raw)
                self.assertEqual(rb_seg0, init_buf)
        finally:
            ct6_level1_run.LEVEL, ct6_level1_run.DESIGN = saved

        # 6. Execute live Backup_write clamp hook (STUB + island + STUB+4 GOT tail) in Unicorn
        uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        uc.reg_write(UC_ARM64_REG_CPACR_EL1, 3 << 20)
        uc.mem_map(BASE, 0x9000000)
        uc.mem_write(BASE, bytes(app_seg0))
        # Ensure STUB+4..STUB+16 has the exact PLT tail (present in s0 guards)
        backup_fn = BASE + 0x7000000
        payload_addr = BASE + 0x7010000
        uc.mem_write(BASE + STUB_GOT, struct.pack("<Q", backup_fn))
        uc.mem_write(backup_fn, struct.pack("<I", 0xD65F03C0))

        seen = []

        def on_backup_fn(u, _a, _s, _):
            w1 = u.reg_read(UC_ARM64_REG_W1)
            x2 = u.reg_read(UC_ARM64_REG_X2)
            pl = bytes(u.mem_read(x2, 8)) if x2 else None
            seen.append((w1, x2, pl))
            u.reg_write(UC_ARM64_REG_X0, 0)

        uc.hook_add(UC_HOOK_CODE, on_backup_fn, begin=backup_fn, end=backup_fn)

        def invoke(bkid, orig, ret_off):
            seen.clear()
            if orig is not None:
                uc.mem_write(payload_addr, orig)
            uc.reg_write(UC_ARM64_REG_SP, BASE + 0x7020000)
            uc.reg_write(UC_ARM64_REG_X0, bkid >> 16)
            uc.reg_write(UC_ARM64_REG_X1, bkid)
            uc.reg_write(UC_ARM64_REG_X2, payload_addr if orig is not None else 0)
            uc.reg_write(UC_ARM64_REG_LR, BASE + ret_off)
            uc.emu_start(BASE + STUB, BASE + ret_off, count=200)
            self.assertEqual(uc.reg_read(UC_ARM64_REG_PC), BASE + ret_off)
            self.assertEqual(len(seen), 1)
            after_orig = bytes(uc.mem_read(payload_addr, 8)) if orig is not None else None
            return seen[0][1], seen[0][2], after_orig

        hi = bytes.fromhex("11223344556677")
        for caller, slot_va in [(r, SLOT_A) for r in WRAPPER_RETS] + [(THREAD_RET, SLOT_B)]:
            for in_b, expect_clamped in ((0, True), (1, True), (2, False), (3, False)):
                orig = bytes([in_b]) + hi
                x2s, pls, after = invoke(BKID_REEL, orig, caller)
                self.assertEqual(after, orig)
                if expect_clamped:
                    self.assertEqual((x2s, pls), (BASE + slot_va, bytes([2]) + hi))
                else:
                    self.assertEqual((x2s, pls), (payload_addr, orig))
            for in_b, expect_clamped in ((1, True), (2, True), (0, False)):
                orig = bytes([in_b]) + hi
                x2s, pls, after = invoke(BKID_NAMING, orig, caller)
                self.assertEqual(after, orig)
                if expect_clamped:
                    self.assertEqual((x2s, pls), (BASE + slot_va, bytes([0]) + hi))
                else:
                    self.assertEqual((x2s, pls), (payload_addr, orig))

        # Unknown caller, unrelated BKID, NULL payload pass unchanged
        orig = bytes([0]) + hi
        self.assertEqual(invoke(BKID_REEL, orig, 0x1234560)[:2], (payload_addr, orig))
        self.assertEqual(invoke(0x02CF1020, orig, WRAPPER_RETS[0])[:2], (payload_addr, orig))
        self.assertEqual(invoke(BKID_REEL, None, WRAPPER_RETS[0])[:2], (0, None))

    def test_no_leaks_in_camid_files(self):
        files = [p for p in CONTRIB.glob("*") if p.is_file()] + [
            MP_HEADER,
            PB_HEADER,
            DES / "camid_a7iv_v1.json",
            DES / "camid_bkclamp_a7iv_v1.json",
            ROOT / "macos/camid_check.command",
            ROOT / "macos/camid_apply.command",
            ROOT / "macos/camid_putback.command",
            ROOT / "windows/camid_check.cmd",
            ROOT / "windows/camid_apply.cmd",
            ROOT / "windows/camid_putback.cmd",
            Path(__file__),
        ]
        bad_re = re.compile(r"/Users/|/tmp/(?!_?wbshd|jiritsu|jbusy)|paradev|camera_private|D08D601F53D9", re.I)
        for p in files:
            text = p.read_text(encoding="utf8", errors="replace")
            if p == Path(__file__):
                text = "\n".join(ln for ln in text.splitlines() if "bad_re = re.compile" not in ln)
            self.assertIsNone(bad_re.search(text), p.name)


if __name__ == "__main__":
    unittest.main()
