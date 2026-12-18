# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Maximapple (contributor; see NOTICE)
"""Offline verification and Unicorn AArch64 tests for A7 IV 6.02 5.7K playback (play57_v1 / play57end_v1).

Ported from @yanispap's ArcaneLantern/fx2-open-gate-test#37.
OFFLINE-EMULATED ONLY — not yet tested on physical A7 IV hardware (FX2 1.01 result in #37 is FX2-only).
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

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
HELPER = CT6 / "helper"
DESIGNS = ROOT / "windows/tools/modding/designs"
CONTRIB = ROOT / "contrib/a7iv/play57"
APPLY = CT6 / "open_gate_apply.py"
RUNNER = CT6 / "ct6_level1_run.py"

sys.path.insert(0, str(CT6))
sys.path.insert(0, str(CT6.parent / "CT1_usb_first_contact"))
import ct6_level1_run as R  # noqa: E402

HAS_UNICORN = importlib.util.find_spec("unicorn") is not None

BODY_KEY = "a7iv"
PREREQ_DESIGN = "ogfile57r300m1_v4"
MP_DESIGN = "play57_v1"
AD_DESIGN = "play57end_v1"
MP_SITE = 0x10CDA0
MP_FUNC = 0x10CCEC
AV_CHECK_START = 0xF70D4
AV_CHECK_END = 0xF716C
AV_UNDERFLOW_BLS_TARGET = 0xF716C
AV_UNDERFLOW_BL = 0xF7118
AV_PLAYER_X29_OFF = 0xE8B74
AV_PLAYER_X22_OFF = 0xE8B90
AV_PLAYER_HEIGHT_OFF = 0xE8A80
AV_PLAYER_LIMIT_OFF = 0xE8B98
AV_CODE_PAGE = 0xF7000
AV_CLIP_ROW = 0x381B04
AV_PHYS = 0x401000000
KVA = 0xFFFFFFC001000000
ALIGN = 0x200000
PAGE = 0x1000
LM_AT = 0x7F8B500000
RESULT_PATH = b"/tmp_wbshd/readcheck_result.txt"


def _so_path(level: int, design: str) -> Path:
    return HELPER / R.DESIGN_LIBS[design][level][0]


def _parse_c_sites(header_path: Path, var_name: str):
    txt = header_path.read_text(encoding="utf8")
    m = re.search(rf"static const struct (?:mp|ad)_site {var_name}\[\] = \{{(.*?)\}};", txt, re.S)
    assert m, f"missing {var_name} in {header_path}"
    out = []
    for em in re.finditer(r"\{\s*(0x[0-9a-fA-F]+),\s*(\d+),\s*(\d+),\s*\{([^}]+)\},\s*\{([^}]+)\}\s*\}", m.group(1)):
        off, ln, kind = int(em.group(1), 16), int(em.group(2)), int(em.group(3))
        st = bytes(int(x, 16) for x in em.group(4).split(","))[:ln]
        ch = bytes(int(x, 16) for x in em.group(5).split(","))[:ln]
        out.append((off, ln, kind, st, ch))
    return out


def _build_mem():
    """Return (av_k19, lm_k19, av_stock, lm_stock, is_real_fw)."""
    av_env = os.environ.get("A7IV_AVCAM")
    lm_env = os.environ.get("A7IV_LIBMPR")
    if av_env and lm_env and Path(av_env).is_file() and Path(lm_env).is_file():
        av = bytearray(Path(av_env).read_bytes())
        lm = bytearray(Path(lm_env).read_bytes())
        av[:0x1000] = b"\x5a" * 0x1000
        av_stock, lm_stock = bytes(av), bytes(lm)
        prereq = json.loads((DESIGNS / f"{PREREQ_DESIGN}.json").read_text(encoding="utf8"))
        for p in prereq["patches"]:
            o, nb = int(p["file_off"], 16), bytes.fromhex(p["new"])
            (av if p["binary"] == "av-cam.bin" else lm)[o:o + len(nb)] = nb
        ph = struct.unpack_from("<Q", lm, 0x20)[0]
        span = next(q[5] for q in (struct.unpack_from("<IIQQQQQQ", lm, ph + 56 * k) for k in range(struct.unpack_from("<H", lm, 56)[0])) if q[0] == 1)
        up = (span + 0xFFF) & ~0xFFF
        return bytes(av), bytes(lm[:span]).ljust(up, b"\0"), av_stock, bytes(lm_stock[:span]).ljust(up, b"\0"), True

    # Synthetic fallback when firmware files are not supplied
    mp_d = json.loads((DESIGNS / f"{MP_DESIGN}.json").read_text(encoding="utf8"))
    ad_d = json.loads((DESIGNS / f"{AD_DESIGN}.json").read_text(encoding="utf8"))
    av = bytearray(0x400000)
    av_txt = (CONTRIB / f"expected_ad_{AD_DESIGN}.h").read_text(encoding="utf8")
    cm = re.search(r"ad_code_file\[4096\] = \{(.*?)\};", av_txt, re.S)
    code_page = bytes(int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]+", cm.group(1)))
    av[AV_CODE_PAGE:AV_CODE_PAGE + 0x1000] = code_page
    for g in ad_d["data_guards"]:
        o, b = int(g["file_off"], 16), bytes.fromhex(g["bytes"])
        av[o:o + len(b)] = b
    lm = bytearray(0x300000)
    lm[:16] = b"\x7fELF\x02\x01\x01\x03" + b"\0" * 8
    for g in mp_d["libmpr_code_guards"][0]["guards"]:
        o, b = int(g["file_off"], 16), bytes.fromhex(g["bytes"])
        lm[o:o + len(b)] = b
    for p in mp_d["patches"]:
        o, b = int(p["file_off"], 16), bytes.fromhex(p["old"])
        lm[o:o + len(b)] = b
    av_stock = bytearray(av)
    av_stock[AV_CLIP_ROW:AV_CLIP_ROW + 12] = b"\x00\x20\x00\x00\xe0\x10\x00\x00\x01\x00\x00\x00"
    lm_stock = bytearray(lm)
    lm_stock[0x225728:0x22572C] = bytes.fromhex("23544079")
    return bytes(av), bytes(lm), bytes(av_stock), bytes(lm_stock), False


def _emulate_so(so_bytes: bytes, av_mem: bytes, lm_mem: bytes, *, is_code_level=False,
                ctr_kind="PIPT", res_off=0x5000, deny=(), stale=(), maps_present=True):
    """Minimal faithful AArch64 Linux syscall emulator for readcheck.c levels 19/20 and 29/30."""
    from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_HOOK_MEM_WRITE, UC_MODE_ARM, UC_PROT_ALL, UC_PROT_READ, UC_PROT_WRITE, Uc
    from unicorn import arm64_const as A

    CTR = {"PIPT": 0x8444C004, "VIPT": 0x84448004, "AIVIVT": 0x84444004, "VPIPT": 0x84440004}[ctr_kind]
    SOB, STACK, STOP, BRK_BASE, MAPS_AT = 0x10000000, 0x40000000, 0x50000000, 0x60000000, 0x70000000
    RES_AT = MAPS_AT + 0x10000000 + res_off
    NONE = (1 << 64) - 1

    off, es, num = struct.unpack_from("<Q", so_bytes, 0x20)[0], *struct.unpack_from("<HH", so_bytes, 0x36)
    ph = [struct.unpack_from("<IIQQQQQQ", so_bytes, off + k * es) for k in range(num)]
    va2off = lambda va: next(p[2] + va - p[3] for p in ph if p[0] == 1 and p[3] <= va < p[3] + p[5])
    dyn = next(p for p in ph if p[0] == 2)
    tags = {}
    for o in range(dyn[2], dyn[2] + dyn[5], 16):
        t, v = struct.unpack_from("<qQ", so_bytes, o)
        if t == 0:
            break
        if t != 1:
            tags[t] = v

    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.reg_write(A.UC_ARM64_REG_CPACR_EL1, uc.reg_read(A.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    uc.mem_map(SOB, 0x100000, UC_PROT_ALL)
    uc.mem_map(STACK, 0x100000, UC_PROT_READ | UC_PROT_WRITE)
    uc.mem_map(STOP, 0x1000, UC_PROT_ALL)
    uc.mem_map(BRK_BASE, 0x10000, UC_PROT_READ | UC_PROT_WRITE)
    uc.mem_map(LM_AT, (len(lm_mem) + 0xFFF) & ~0xFFF, UC_PROT_READ | UC_PROT_WRITE)
    uc.mem_write(LM_AT, lm_mem)
    for p in ph:
        if p[0] == 1:
            uc.mem_write(SOB + p[3], so_bytes[p[2]:p[2] + p[5]])
    for o in range(va2off(tags[7]), va2off(tags[7]) + tags[8], 24) if 7 in tags else ():
        where, info, add = struct.unpack_from("<QQq", so_bytes, o)
        assert (info & 0xFFFFFFFF) == 1027
        uc.mem_write(SOB + where, struct.pack("<Q", SOB + add))
    inits = [struct.unpack("<Q", uc.mem_read(SOB + tags[25] + o, 8))[0] for o in range(0, tags[27], 8)]

    av_buf = bytearray(av_mem)
    lm_buf = bytearray(lm_mem)
    stale_av = {AV_PHYS + o for o in stale}
    stale_lm = {o for o in stale} if not is_code_level else set()
    events = []
    writes = {}
    fds = {}
    next_fd = [10]
    maps = {}
    map_phys = {}
    map_alloc = [MAPS_AT]
    res = [None]
    code_va = [None]
    devmem_opened = [False]
    lm_writes = []
    av_writes = []
    pwrites = []

    maps_bytes = (f"{LM_AT:x}-{LM_AT + len(lm_mem):x} r-xp 00000000 fc:8f 55354                          /usr/lib/libmpr.so\n".encode()
                  if maps_present else b"")
    vfs = {
        b"/dev/mem": b"",
        b"/proc/cpuinfo": b"CPU part\t: 0xd04\n",
        b"/proc/self/maps": maps_bytes,
        b"/proc/self/mem": b"",
    }

    X = lambda n: getattr(A, f"UC_ARM64_REG_X{n}")
    cstr = lambda addr: bytes(uc.mem_read(addr, 256)).split(b"\0", 1)[0]

    def hook_write(uc_, access, addr, size, value, _):
        if addr in range(LM_AT, LM_AT + len(lm_buf)):
            off_ = addr - LM_AT
            b = value.to_bytes(size, "little")
            lm_writes.append((off_, b))
            if off_ not in stale_lm:
                lm_buf[off_:off_ + size] = b
            return
        for base, sz in maps.items():
            if base <= addr < base + sz:
                pa = map_phys[base] + (addr - base)
                b = value.to_bytes(size, "little")
                av_writes.append((pa - AV_PHYS, b))
                events.append(("w", pa - AV_PHYS, b))
                if pa not in stale_av:
                    av_buf[pa - AV_PHYS:pa - AV_PHYS + size] = b
                return

    def hook_code(uc_, addr, size, _):
        w = struct.unpack("<I", uc_.mem_read(addr, 4))[0]
        if (w & 0xFFFFFFE0) in (0xD50B7B20, 0xD50B7520):  # dc cvau / ic ivau
            reg = X(w & 31)
            events.append(("dc" if (w & 0xFFFFFFE0) == 0xD50B7B20 else "ic", uc_.reg_read(reg)))
            uc_.reg_write(A.UC_ARM64_REG_PC, addr + 4)
        elif w == 0xD5033B9F:
            events.append(("dsb",))
            uc_.reg_write(A.UC_ARM64_REG_PC, addr + 4)
        elif w == 0xD5033FDF:
            events.append(("isb",))
            uc_.reg_write(A.UC_ARM64_REG_PC, addr + 4)
        elif (w & 0xFFFFFFE0) == 0xD53B0020:  # mrs xN, ctr_el0
            uc_.reg_write(X(w & 31), CTR)
            uc_.reg_write(A.UC_ARM64_REG_PC, addr + 4)

    def hook_intr(uc_, intno, _):
        if intno != 2:
            raise AssertionError(f"unexpected intr {intno}")
        nr = uc_.reg_read(X(8))
        a0, a1, a2, a3, a4, a5 = (uc_.reg_read(X(i)) for i in range(6))
        ret = -38
        if nr == 56:  # openat
            p = cstr(a1)
            if p == RESULT_PATH:
                fd = next_fd[0]; next_fd[0] += 1
                fds[fd] = ("result", p, 0)
                writes[p] = bytearray()
                ret = fd
            elif p in vfs:
                if p == b"/dev/mem":
                    devmem_opened[0] = True
                fd = next_fd[0]; next_fd[0] += 1
                kind = {b"/dev/mem": "devmem", b"/proc/self/mem": "procmem"}.get(p, "ro")
                fds[fd] = (kind, p, 0)
                ret = fd
            else:
                ret = -2
        elif nr == 57:  # close
            fds.pop(a0, None)
            ret = 0
        elif nr == 63:  # read
            kind, p, pos = fds[a0]
            data = vfs.get(p, b"")
            chunk = data[pos:pos + a2]
            uc_.mem_write(a1, chunk)
            fds[a0] = (kind, p, pos + len(chunk))
            ret = len(chunk)
        elif nr == 64:  # write
            kind, p, pos = fds[a0]
            chunk = bytes(uc_.mem_read(a1, a2))
            if kind == "result":
                writes[p].extend(chunk)
            ret = len(chunk)
        elif nr == 67:  # pread64
            kind, p, _ = fds[a0]
            if kind == "devmem":
                off_ = a3 - AV_PHYS
                uc_.mem_write(a1, bytes(av_buf[off_:off_ + a2]))
                ret = a2
            elif kind == "procmem":
                off_ = a3 - LM_AT
                uc_.mem_write(a1, bytes(lm_buf[off_:off_ + a2]))
                ret = a2
            else:
                ret = -5
        elif nr == 68:  # pwrite64
            kind, p, _ = fds[a0]
            chunk = bytes(uc_.mem_read(a1, a2))
            if kind == "procmem":
                off_ = a3 - LM_AT
                pwrites.append((off_, chunk))
                if off_ not in stale_lm:
                    lm_buf[off_:off_ + a2] = chunk
                    uc_.mem_write(a3, chunk)
                ret = a2
            elif kind == "devmem":
                off_ = a3 - AV_PHYS
                pwrites.append((off_, chunk))
                if a3 not in stale_av:
                    av_buf[off_:off_ + a2] = chunk
                ret = a2
            else:
                ret = -5
        elif nr == 222:  # mmap
            fd = a4 if a4 != NONE else -1
            is_dev = fd in fds and fds[fd][0] == "devmem"
            if is_code_level and (a0, a1, a2, a3, a4, a5) == (0, ALIGN + PAGE, 0, 0x22, NONE, 0) and res[0] is None:
                if "reservation" in deny:
                    ret = -12
                else:
                    uc_.mem_map(RES_AT, a1, 0)
                    res[0] = (RES_AT, a1)
                    ret = RES_AT
            elif is_code_level and res[0] and is_dev and a1 == PAGE and a2 == 3 and a3 == 0x11 and not (a0 & 0xFFF) and res[0][0] <= a0 < sum(res[0]):
                if "fixed" in deny:
                    ret = -22
                else:
                    uc_.mem_unmap(a0, PAGE)
                    uc_.mem_map(a0, PAGE, UC_PROT_READ | UC_PROT_WRITE)
                    uc_.mem_write(a0, bytes(av_buf[a5 - AV_PHYS:a5 - AV_PHYS + PAGE]))
                    maps[a0] = PAGE
                    map_phys[a0] = a5
                    code_va[0] = a0
                    ret = a0
            elif is_dev:
                if "data" in deny:
                    ret = -1
                else:
                    va = map_alloc[0]
                    map_alloc[0] += (a1 + 0xFFF) & ~0xFFF
                    uc_.mem_map(va, (a1 + 0xFFF) & ~0xFFF, UC_PROT_READ | UC_PROT_WRITE)
                    uc_.mem_write(va, bytes(av_buf[a5 - AV_PHYS:a5 - AV_PHYS + a1]))
                    maps[va] = a1
                    map_phys[va] = a5
                    ret = va
            else:
                ret = -22
        elif nr == 215:  # munmap
            if res[0] == (a0, a1):
                for b in [b for b in maps if a0 <= b < a0 + a1]:
                    del maps[b]
                uc_.mem_unmap(a0, a1)
                res[0] = None
                ret = 0
            elif a0 in maps:
                uc_.mem_unmap(a0, (a1 + 0xFFF) & ~0xFFF)
                del maps[a0]
                ret = 0
            else:
                ret = 0
        elif nr == 226:  # mprotect
            ret = 0
        elif nr == 117:  # ptrace (if used)
            ret = 0
        elif nr == 78:  # readlinkat
            ret = -2
        elif nr == 80 or nr == 79:  # fstat / newfstatat
            ret = 0
        elif nr == 62:  # lseek
            ret = 0
        elif nr in (160, 169, 172, 173, 174, 178, 214):  # uname/gettime/getpid/brk
            ret = BRK_BASE if nr == 214 else 0
        elif nr in (93, 94):  # exit / exit_group
            uc_.emu_stop()
            return
        elif nr == 34:  # mkdirat
            ret = 0
        uc_.reg_write(X(0), ret & 0xFFFFFFFFFFFFFFFF)

    uc.hook_add(UC_HOOK_INTR, hook_intr)
    uc.hook_add(UC_HOOK_CODE, hook_code, begin=SOB, end=SOB + 0x100000)
    uc.hook_add(UC_HOOK_MEM_WRITE, hook_write)
    uc.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
    uc.reg_write(X(30), STOP)
    for fn in inits:
        uc.emu_start(fn, STOP, count=500000)
    txt = bytes(writes.get(RESULT_PATH, b"")).decode("utf8", errors="replace")
    return {
        "text": txt,
        "av": bytes(av_buf),
        "lm": bytes(lm_buf),
        "events": events,
        "av_writes": av_writes,
        "lm_writes": lm_writes,
        "pwrites": pwrites,
        "code_va": code_va[0],
        "devmem_opened": devmem_opened[0],
    }


def _call_libmpr_type(lm_bytes: bytes, w: int, h: int, fps: int, scan: int = 0) -> int:
    from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, UC_PROT_READ, UC_PROT_WRITE, Uc
    from unicorn import arm64_const as A

    BASE, STACK, STOP = 0x10000000, 0x20000000, 0x30000000
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    sz = (len(lm_bytes) + 0xFFF) & ~0xFFF
    uc.mem_map(BASE, sz, UC_PROT_ALL)
    uc.mem_write(BASE, lm_bytes)
    uc.mem_map(STACK, 0x10000, UC_PROT_READ | UC_PROT_WRITE)
    uc.mem_map(STOP, 0x1000, UC_PROT_ALL)
    uc.reg_write(A.UC_ARM64_REG_SP, STACK + 0xE000)
    uc.reg_write(A.UC_ARM64_REG_X0, 0)
    uc.reg_write(A.UC_ARM64_REG_X1, w)
    uc.reg_write(A.UC_ARM64_REG_X2, h)
    uc.reg_write(A.UC_ARM64_REG_X3, fps)
    uc.reg_write(A.UC_ARM64_REG_X4, scan)
    uc.reg_write(A.UC_ARM64_REG_X30, STOP)
    uc.emu_start(BASE + MP_FUNC, STOP, count=10000)
    return uc.reg_read(A.UC_ARM64_REG_W0)


def _call_avcam_underflow(av_bytes: bytes, height: int, limit: int, cnt_in: int = 0):
    """Execute av-cam.bin's underflow check block; return (hit_error, cnt_out)."""
    from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, UC_PROT_ALL, UC_PROT_READ, UC_PROT_WRITE, Uc
    from unicorn import arm64_const as A

    CODE_B, OBJ_B, STACK = 0x10000000, 0x20000000, 0x30000000
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.mem_map(CODE_B, 0x2000, UC_PROT_ALL)
    uc.mem_write(CODE_B, av_bytes[AV_CODE_PAGE:AV_CODE_PAGE + 0x2000])
    uc.mem_map(OBJ_B, 0x100000, UC_PROT_READ | UC_PROT_WRITE)
    uc.mem_map(STACK, 0x10000, UC_PROT_READ | UC_PROT_WRITE)
    # Setup player fields: +0xfcb78/0xe8b78/0xf8b78 = 1 (active), cnt, limit, label height
    uc.mem_write(OBJ_B + AV_PLAYER_X29_OFF + 4, struct.pack("<I", 1))
    uc.mem_write(OBJ_B + AV_PLAYER_X22_OFF, struct.pack("<I", cnt_in))
    uc.mem_write(OBJ_B + AV_PLAYER_LIMIT_OFF, struct.pack("<I", limit))
    uc.mem_write(OBJ_B + AV_PLAYER_HEIGHT_OFF, struct.pack("<H", height))
    uc.mem_write(STACK + 0x1020, struct.pack("<I", 0))  # [sp, #0x20] == 0 (no picture ready)
    uc.reg_write(A.UC_ARM64_REG_SP, STACK + 0x1000)
    uc.reg_write(A.UC_ARM64_REG_X20, OBJ_B)
    uc.reg_write(A.UC_ARM64_REG_X29, OBJ_B + AV_PLAYER_X29_OFF)
    start = CODE_B + (AV_CHECK_START - AV_CODE_PAGE)
    stop_err = CODE_B + (AV_UNDERFLOW_BL - AV_CODE_PAGE)
    stop_ok = CODE_B + (AV_UNDERFLOW_BLS_TARGET - AV_CODE_PAGE)
    hit = [False]

    def _on_err(uc_, addr, _sz, _):
        hit[0] = True
        uc_.emu_stop()

    uc.hook_add(UC_HOOK_CODE, _on_err, begin=stop_err, end=stop_err + 4)
    uc.emu_start(start, stop_ok, count=100)
    cnt_out = struct.unpack("<I", uc.mem_read(OBJ_B + AV_PLAYER_X22_OFF, 4))[0]
    return hit[0], cnt_out


class Play57A7IVTests(unittest.TestCase):
    def test_libraries_present_pinned_size_and_abi(self):
        for lv, des in ((19, MP_DESIGN), (20, MP_DESIGN), (29, AD_DESIGN), (30, AD_DESIGN)):
            p = _so_path(lv, des)
            self.assertTrue(p.is_file(), f"missing {p}")
            data = p.read_bytes()
            self.assertLessEqual(len(data), 65520, f"{p.name} exceeds 65,520 B ({len(data)})")
            self.assertEqual(hashlib.sha256(data).hexdigest(), R.DESIGN_LIBS[des][lv][1])
            self.assertEqual(data[:4], b"\x7fELF")
            self.assertEqual(data[4], 2)
            self.assertEqual(struct.unpack_from("<H", data, 16)[0], 3)
            self.assertEqual(struct.unpack_from("<H", data, 18)[0], 183)
            off, es, num = struct.unpack_from("<Q", data, 0x20)[0], *struct.unpack_from("<HH", data, 0x36)
            ph = [struct.unpack_from("<IIQQQQQQ", data, off + k * es) for k in range(num)]
            va2off = lambda va: next(q[2] + va - q[3] for q in ph if q[0] == 1 and q[3] <= va < q[3] + q[5])
            dyn = next(q for q in ph if q[0] == 2)
            tags, needed = {}, []
            for o in range(dyn[2], dyn[2] + dyn[5], 16):
                t, v = struct.unpack_from("<qQ", data, o)
                if t == 0:
                    break
                needed.append(v) if t == 1 else tags.__setitem__(t, v)
            cstr = lambda o: data[o:data.index(b"\0", o)].decode()
            self.assertEqual(needed, [])
            self.assertEqual(cstr(va2off(tags[5]) + tags[14]), "libJit.so")
            self.assertEqual(tags[27], 8)

    def test_zero_path_or_serial_leaks(self):
        targets = [
            DESIGNS / f"{MP_DESIGN}.json",
            DESIGNS / f"{AD_DESIGN}.json",
            CONTRIB / f"expected_mp_{MP_DESIGN}.h",
            CONTRIB / f"expected_ad_{AD_DESIGN}.h",
            ROOT / "macos/playback_5760x3840.command",
            ROOT / "macos/playback_putback_5760x3840.command",
            ROOT / "windows/playback_5760x3840.cmd",
            ROOT / "windows/playback_putback_5760x3840.cmd",
            Path(__file__),
        ] + [_so_path(lv, des) for lv, des in ((19, MP_DESIGN), (20, MP_DESIGN), (29, AD_DESIGN), (30, AD_DESIGN))]
        forbidden = [b"/" + b"Users/", b".para" + b"dev", b"D08D601" + b"F53D9"]
        for p in targets:
            raw = p.read_bytes()
            for tok in forbidden:
                self.assertNotIn(tok, raw, f"forbidden token {tok!r} in {p}")

    def test_apply_dry_run_and_selftest(self):
        for flag in ("--play57", "--play57-putback"):
            for mode in ("--dry-run", "--selftest"):
                r = subprocess.run([sys.executable, "-I", "-B", str(APPLY), flag, mode], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, f"{flag} {mode} failed:\n{r.stdout}\n{r.stderr}")

    @unittest.skipUnless(HAS_UNICORN, "unicorn not installed")
    def test_pl19_pl20_unicorn_lifecycle_and_guards(self):
        av_k19, lm_k19, av_stock, lm_stock, _ = _build_mem()
        pl19_so = _so_path(19, MP_DESIGN).read_bytes()
        pl20_so = _so_path(20, MP_DESIGN).read_bytes()
        lm_after = bytearray(lm_k19)
        lm_after[MP_SITE:MP_SITE + 4] = bytes.fromhex("00d08252")
        lm_after = bytes(lm_after)

        # Apply PL19 on K19
        r = _emulate_so(pl19_so, av_k19, lm_k19)
        self.assertIn("DONE: every site holds the target bytes (apply)", r["text"], r["text"])
        self.assertEqual(r["lm"], lm_after)
        self.assertEqual(len(r["pwrites"]), 1)

        # Idempotent PL19
        r2 = _emulate_so(pl19_so, av_k19, lm_after)
        self.assertIn("NOTHING TO DO", r2["text"], r2["text"])
        self.assertEqual(r2["pwrites"], [])

        # Put back PL20 -> bit-for-bit K19
        r3 = _emulate_so(pl20_so, av_k19, lm_after)
        self.assertIn("DONE: every site holds the target bytes (put back)", r3["text"], r3["text"])
        self.assertEqual(r3["lm"], lm_k19)
        self.assertEqual(len(r3["pwrites"]), 1)

        # Idempotent PL20
        r4 = _emulate_so(pl20_so, av_k19, lm_k19)
        self.assertIn("NOTHING TO DO", r4["text"], r4["text"])
        self.assertEqual(r4["pwrites"], [])

        # Rollback on failed write (stale)
        rs = _emulate_so(pl19_so, av_k19, lm_k19, stale=(MP_SITE,))
        self.assertIn("NOT DONE", rs["text"], rs["text"])
        self.assertEqual(rs["lm"], lm_k19)

        # Prerequisite refusal without K19 (stock av or stock lm)
        for av_bad, lm_bad, lbl in ((av_stock, lm_k19, "av_stock"), (av_k19, lm_stock, "lm_stock")):
            rr = _emulate_so(pl19_so, av_bad, lm_bad)
            self.assertIn("nothing is written", rr["text"], f"{lbl}: {rr['text']}")
            self.assertEqual(rr["pwrites"], [])

        # Guard byte flip refusal
        guards = _parse_c_sites(CONTRIB / f"expected_mp_{MP_DESIGN}.h", "mp_lm")
        for off, ln, kind, _, _ in guards:
            if kind == 0:
                bad = bytearray(lm_k19)
                bad[off] ^= 1
                rb = _emulate_so(pl19_so, av_k19, bytes(bad))
                self.assertIn("nothing is written", rb["text"], f"lm guard {off:#x}: {rb['text']}")
                self.assertEqual(rb["pwrites"], [])

    @unittest.skipUnless(HAS_UNICORN, "unicorn not installed")
    def test_pl29_pl30_unicorn_lifecycle_cache_and_guards(self):
        av_k19, lm_k19, av_stock, lm_stock, _ = _build_mem()
        lm_pl19 = bytearray(lm_k19)
        lm_pl19[MP_SITE:MP_SITE + 4] = bytes.fromhex("00d08252")
        lm_pl19 = bytes(lm_pl19)
        pl29_so = _so_path(29, AD_DESIGN).read_bytes()
        pl30_so = _so_path(30, AD_DESIGN).read_bytes()
        d = json.loads((DESIGNS / f"{AD_DESIGN}.json").read_text(encoding="utf8"))
        sites = [(int(s["file_off"], 16), bytes.fromhex(s["old"]), bytes.fromhex(s["new"])) for s in d["code_sites"]]
        av_after = bytearray(av_k19)
        for o, _, nb in sites:
            av_after[o:o + 4] = nb
        av_after = bytes(av_after)

        def synced(r):
            va = [r["code_va"] + o - AV_CODE_PAGE for o, _, _ in sites]
            pat = [("dc", v) for v in va] + [("dsb",)] + [("ic", v) for v in va] + [("dsb",), ("isb",)]
            ev = r["events"]
            at = [i for i in range(len(ev)) if ev[i:i + len(pat)] == pat]
            ws = [i for i, e in enumerate(ev) if e[0] == "w"]
            return bool(at) and (not ws or (at[0] < ws[0] and at[-1] > ws[-1])) and ((r["code_va"] - KVA - AV_CODE_PAGE) % ALIGN == 0)

        for lv, so, a, b, verb in ((29, pl29_so, av_k19, av_after, "apply"), (30, pl30_so, av_after, av_k19, "put back")):
            r = _emulate_so(so, a, lm_pl19, is_code_level=True)
            self.assertIn(f"DONE: every site holds the target bytes ({verb})", r["text"], r["text"])
            self.assertEqual(r["av"], b)
            self.assertTrue(synced(r), f"PL{lv} cache sequence/alias mismatch")
            self.assertEqual(len(r["av_writes"]), 3)

            # Idempotent
            ri = _emulate_so(so, b, lm_pl19, is_code_level=True)
            self.assertIn("NOTHING TO DO", ri["text"])
            self.assertEqual(ri["av_writes"], [])

            # Rollback on stale write at each site
            for o, _, _ in sites:
                rs = _emulate_so(so, a, lm_pl19, is_code_level=True, stale=(o,))
                self.assertIn("NOT DONE", rs["text"])
                self.assertEqual(rs["av"], a)
                self.assertTrue(synced(rs))

            # Half-written completion (first word only)
            half = a[:sites[0][0]] + b[sites[0][0]:sites[0][0] + 4] + a[sites[0][0] + 4:]
            rh = _emulate_so(so, half, lm_pl19, is_code_level=True)
            self.assertEqual(rh["av"], b)
            self.assertEqual(len(rh["av_writes"]), 2)
            self.assertTrue(synced(rh))

            # Reservation offset alignment sweep
            for roff in (0, 0x10000, 0x1FB000, 0x1FF000):
                rr = _emulate_so(so, a, lm_pl19, is_code_level=True, res_off=roff)
                self.assertEqual(rr["av"], b)
                self.assertTrue(synced(rr))

            # Cache types
            rv = _emulate_so(so, a, lm_pl19, is_code_level=True, ctr_kind="VIPT")
            self.assertEqual(rv["av"], b)
            self.assertTrue(synced(rv))
            for bad_c in ("AIVIVT", "VPIPT"):
                rc = _emulate_so(so, a, lm_pl19, is_code_level=True, ctr_kind=bad_c)
                self.assertIn("nothing is written", rc["text"])
                self.assertFalse(rc["devmem_opened"])

            # Denied mappings
            for d_ in ("reservation", "fixed", "data"):
                rd = _emulate_so(so, a, lm_pl19, is_code_level=True, deny=(d_,))
                self.assertIn("nothing is written", rd["text"])
                self.assertEqual(rd["av"], a)

            # Missing libmpr.so, stock camera, K19 without PL19
            self.assertIn("nothing is written", _emulate_so(so, a, lm_pl19, is_code_level=True, maps_present=False)["text"])
            self.assertIn("nothing is written", _emulate_so(so, av_stock, lm_pl19, is_code_level=True)["text"])
            self.assertIn("nothing is written", _emulate_so(so, a, lm_k19, is_code_level=True)["text"])
            self.assertIn("nothing is written", _emulate_so(so, a, lm_stock, is_code_level=True)["text"])

            # Code-page guard and data-guard sample flips
            for flip_off in (AV_CODE_PAGE, AV_CODE_PAGE + 0x100, AV_CODE_PAGE + 0xFFC, AV_CLIP_ROW, AV_CLIP_ROW + 11):
                x = bytearray(a)
                x[flip_off] ^= 1
                rx = _emulate_so(so, bytes(x), lm_pl19, is_code_level=True)
                self.assertIn("nothing is written", rx["text"], f"PL{lv} missed flip at {flip_off:#x}")
                self.assertEqual(rx["av_writes"], [])

    @unittest.skipUnless(HAS_UNICORN, "unicorn not installed")
    def test_sony_firmware_functions_behavior(self):
        av_k19, lm_k19, _, _, is_real = _build_mem()
        if not is_real:
            self.skipTest("set A7IV_LIBMPR and A7IV_AVCAM to emulate Sony's full functions")
        lm_pl19 = bytearray(lm_k19)
        lm_pl19[MP_SITE:MP_SITE + 4] = bytes.fromhex("00d08252")
        lm_pl19 = bytes(lm_pl19)

        # libmpr.so ConvertLibSizeAndFrameRateToMprStreamProperty
        F23976, F25, F2997, F24, F50, F5994 = 0x17F9DC, 0x190000, 0x1DF853, 0x180000, 0x320000, 0x3BF0A7
        for fps, exp in ((F23976, 0x3C), (F25, 0x3B), (F2997, 0x3B), (F24, 0), (F50, 0), (F5994, 0)):
            self.assertEqual(_call_libmpr_type(lm_k19, 5760, 3840, fps), 0)
            self.assertEqual(_call_libmpr_type(lm_pl19, 5760, 3840, fps), exp)
        for fps in (F23976, F25, F2997):
            self.assertEqual(_call_libmpr_type(lm_pl19, 3840, 2160, fps), _call_libmpr_type(lm_k19, 3840, 2160, fps))

        # av-cam.bin underflow check
        d = json.loads((DESIGNS / f"{AD_DESIGN}.json").read_text(encoding="utf8"))
        av_pl29 = bytearray(av_k19)
        for s in d["code_sites"]:
            o = int(s["file_off"], 16)
            av_pl29[o:o + 4] = bytes.fromhex(s["new"])
        av_pl29 = bytes(av_pl29)

        self.assertEqual(_call_avcam_underflow(av_k19, 4320, 0, 0), (True, 1))
        self.assertEqual(_call_avcam_underflow(av_pl29, 4320, 0, 0), (False, 1))
        self.assertEqual(_call_avcam_underflow(av_pl29, 4320, 0, 1), (True, 2))
        self.assertEqual(_call_avcam_underflow(av_pl29, 2160, 0, 0), (True, 1))
        self.assertEqual(_call_avcam_underflow(av_pl29, 4320, 3, 3), (False, 4))
        self.assertEqual(_call_avcam_underflow(av_pl29, 4320, 3, 4), (True, 5))


if __name__ == "__main__":
    unittest.main()
