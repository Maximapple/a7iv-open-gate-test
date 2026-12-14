# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>; Copyright (C) 2026 Maximapple (contributor; see NOTICE)
"""Prepare offline Unicorn emulation for A7 IV 6.02 a7ivboot:
  A7IV_DEV=/path/to/0700_part_image/dev python3 -B prepare_emu.py
"""
import hashlib
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_INTR
from unicorn.arm64_const import (
    UC_ARM64_REG_CPACR_EL1,
    UC_ARM64_REG_LR,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X8,
)

HERE = Path(__file__).resolve().parent
SD = HERE.parent
HELPER = SD.parent
CT6 = HELPER.parent
DESIGNS = CT6.parents[1] / "modding/designs"
ROOT = CT6.parents[3]
OUT = HERE / "out"

DEV = Path(os.environ["A7IV_DEV"]) if os.environ.get("A7IV_DEV") else ROOT / "work/extracted/a7iv_602/0700_part_image/dev"
CPAPP_PATH = next(p for p in (DEV / "nflasha8_unpacked/cpapp-b.bin", DEV / "nflasha8/cpapp-b.bin") if p.is_file())
DMMCFG_PATH = next(p for p in (DEV / "nflasha8_unpacked/DmmCfg.bin", DEV / "nflasha8/DmmCfg.bin") if p.is_file())

CP_RAM_BASE = 0x000C0000
CP_RAM_END = 0x02700000
CP_RAM_SIZE = CP_RAM_END - CP_RAM_BASE
IMG_BASE = 0x00108000
IDS_BASE = 0x00C98330
REC_BASE = 0x02200000
REC_SIZE = 0x15C
VTABLE = 0x12345678
NMODES = 30
IMAGER_ADDR = 0x012B9CE0
CTRL_PTR = 0x01500000
CTRL_DRVPARAM = 0x684
OBJ_PTR = 0x01500800
DMM_G_WORKSPACE = 0x01472ABC
DMM_G_UNITS = 0x01472610
WS_PTR = 0x01F7090C
WS_UNITS_AT = 0x107E0
RESULT_PATH = "/tmp_wbshd/readcheck_result.txt"

ROFFS = (6, 7, 94, 98, 99, 102, 136, 184, 185, 186, 230, 232, 233, 234, 236, 237, 242, 243, 254, 255, 318, 319, 332, 336, 342, 343)

STEP_SPEC = {
    "L13": ("dmm",   0, DESIGNS / "dmmwb4688_v1.json"),
    "H5":  ("sites", 0, DESIGNS / "ogsq_v3.json"),
    "P5":  ("sites", 1, DESIGNS / "ogsq880_v1.json"),
    "K5":  ("sites", 0, DESIGNS / "og57n_v1.json"),
    "J5":  ("sites", 1, DESIGNS / "og57n880_v1.json"),
    "M5":  ("sites", 0, DESIGNS / "ogan7008_v1.json"),
    "N5":  ("sites", 1, DESIGNS / "ogan7008_880_v1.json"),
    "B5":  ("sites", 1, DESIGNS / "og6528x4288n880_v1.json"),
    "L16": ("words", 0, DESIGNS / "outsz2560_v1.json"),
    "K16": ("words", 0, DESIGNS / "og57cp_v3.json"),
    "M16": ("words", 0, DESIGNS / "ogan69cp_v1.json"),
    "B16": ("words", 0, DESIGNS / "og6528x4288cp_v1.json"),
    "S16": ("words", 0, DESIGNS / "lcdfill_v2.json"),
    "D16": ("words", 0, DESIGNS / "ddxbase_a7iv_cave_v1.json"),
    "C16": ("words", 0, DESIGNS / "ddxbase_a7iv_commit_v1.json"),
    "I16": ("words", 0, DESIGNS / "ibisroll_a7iv_v1.json"),
}


def _zig_cc():
    if os.environ.get("ZIG_CC"):
        return os.environ["ZIG_CC"].split()
    return [sys.executable, "-m", "ziglang", "cc"]


def compile_helpers():
    zig = _zig_cc()
    cmd_osal = zig + [
        "-target", "aarch64-linux-gnu.2.25", "-O1", "-Wall", "-Wextra", "-Werror",
        "-fPIC", "-shared", "-g0", "-s", "-Wl,-soname,libosal_uipc.so",
        str(HERE / "model_osal.c"), "-o", str(OUT / "libosal_uipc.so"),
    ]
    r = subprocess.run(cmd_osal, capture_output=True, text=True)
    if r.returncode:
        raise SystemExit("STOP: model_osal.c failed:\n" + r.stderr)

    cmd_broken = zig + [
        "-target", "aarch64-linux-gnu", "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror",
        "-fPIC", "-shared", "-nostdlib", "-ffreestanding", "-fno-stack-protector",
        "-fno-builtin", "-fno-asynchronous-unwind-tables", "-Wl,--no-undefined",
        "-Wl,-z,now", "-g0", "-s", "-Wl,-z,max-page-size=4096",
        "-DBROKEN_CLAIM", "-Wl,-soname,a7ivboot_hook.so",
        "-I", str(SD), str(SD / "a7ivboot_hook.c"), "-o", str(OUT / "a7ivboot_hook_broken.so"),
    ]
    r = subprocess.run(cmd_broken, capture_output=True, text=True)
    if r.returncode:
        raise SystemExit("STOP: a7ivboot_hook.c (-DBROKEN_CLAIM) failed:\n" + r.stderr)


def extract_level5_rec(so_path: Path):
    b = so_path.read_bytes()
    ro = next(o for o in range(0, len(b) - 52, 2) if struct.unpack_from("<26H", b, o) == ROFFS)
    rec_stock = list(b[ro - 52 : ro - 26])
    rec_new = list(b[ro - 26 : ro])
    assert b[ro - 52 + 3 : ro - 52 + 5] == b"\x66\x0f", so_path.name
    return ROFFS, rec_stock, rec_new


def build_records_from_sos(img: bytes):
    ids = struct.unpack_from(f"<{NMODES}I", img, IDS_BASE - IMG_BASE)
    recs_by_mode = {}
    for mid, so_name in ((0x8c0, "libJit_a7iv_H5.so"), (0x880, "libJit_a7iv_P5.so")):
        idx = ids.index(mid)
        offs, stock, _ = extract_level5_rec(SD / so_name)
        rec = bytearray([idx & 0xFF] * REC_SIZE)
        for off, ob in zip(offs, stock):
            rec[off] = ob
        recs_by_mode[mid] = (idx, bytes(rec))
    return recs_by_mode


def parse_dmm_seed(cfg: bytes):
    b = (SD / "libJit_a7iv_L13.so").read_bytes()
    start = next(
        o for o in range(0, len(b) - 28, 4)
        if struct.unpack_from("<II", b, o) == (0x1F786FC, 12) and b[o + 8 : o + 28] in cfg
    )
    chunks = []
    for o in range(start, start + 4 * 28, 28):
        addr, _ = struct.unpack_from("<II", b, o)
        bts = b[o + 8 : o + 28]
        assert bts in cfg, hex(addr)
        chunks.append((addr, bts))
    p_start = next(
        o for o in range(start + 4 * 28, len(b) - 28, 4)
        if struct.unpack_from("<II", b, o) == (0x1F76244, 0xFF) and b[o + 8 : o + 28] in cfg
    )
    for o in range(p_start, p_start + 4 * 28, 28):
        addr, _ = struct.unpack_from("<II", b, o)
        bts = b[o + 8 : o + 28]
        assert bts in cfg, hex(addr)
        chunks.append((addr, bts))
    return chunks


def parse_words_guards(so_path: Path, first_guard_addr: int):
    b = so_path.read_bytes()
    o = next(i for i in range(0, len(b) - 24, 4) if struct.unpack_from("<I", b, i)[0] == first_guard_addr and 1 <= struct.unpack_from("<I", b, i + 4)[0] <= 16)
    out = []
    while o + 24 <= len(b):
        addr, ln = struct.unpack_from("<II", b, o)
        if not (0x100000 <= addr <= 0x26FFFFF and 1 <= ln <= 16):
            break
        out.append((addr, b[o + 8 : o + 8 + ln]))
        o += 24
    return out


def parse_allowed(kind: str, jpath: Path, so_path: Path, recs_by_mode: dict) -> dict:
    d = json.loads(jpath.read_text(encoding="utf8"))
    allowed = {}

    def put_bytes(addr: int, ob: bytes, nb: bytes):
        for i, (x, y) in enumerate(zip(ob, nb)):
            if x != y:
                allowed[addr + i] = (x, y)

    if kind in ("dmm", "words"):
        for s in d["sites"]:
            put_bytes(int(s["ram_address"], 16), bytes.fromhex(s["old"]), bytes.fromhex(s["new"]))
        return allowed

    for p in d["patches"]:
        addr = int(p["addr"], 16)
        put_bytes(addr, bytes.fromhex(p["old"]), bytes.fromhex(p["new"]))
    mid = 0x880 if "880" in jpath.name else 0x8C0
    ridx, _ = recs_by_mode[mid]
    offs, stock, new = extract_level5_rec(so_path)
    raddr = REC_BASE + ridx * REC_SIZE
    for off, ob, nb in zip(offs, stock, new):
        if ob != nb:
            allowed[raddr + off] = (ob, nb)
    return allowed


def build_stock_ram(img: bytes, seed_chunks: list, recs_by_mode: dict) -> bytearray:
    ram = bytearray(CP_RAM_SIZE)
    ram[IMG_BASE - CP_RAM_BASE : IMG_BASE - CP_RAM_BASE + len(img)] = img
    struct.pack_into("<I", ram, DMM_G_WORKSPACE - CP_RAM_BASE, WS_PTR)
    struct.pack_into("<I", ram, DMM_G_UNITS - CP_RAM_BASE, WS_PTR + WS_UNITS_AT)
    for addr, b in seed_chunks:
        if IMG_BASE <= addr < IMG_BASE + len(img):
            assert ram[addr - CP_RAM_BASE : addr - CP_RAM_BASE + len(b)] == b, f"image mismatch at {hex(addr)}"
        else:
            ram[addr - CP_RAM_BASE : addr - CP_RAM_BASE + len(b)] = b
    for _, (idx, rec_bytes) in recs_by_mode.items():
        addr = REC_BASE + idx * REC_SIZE
        ram[addr - CP_RAM_BASE : addr - CP_RAM_BASE + REC_SIZE] = rec_bytes
    struct.pack_into("<I", ram, IMAGER_ADDR - CP_RAM_BASE, CTRL_PTR)
    struct.pack_into("<I", ram, (CTRL_PTR + CTRL_DRVPARAM) - CP_RAM_BASE, OBJ_PTR)
    struct.pack_into("<6I", ram, OBJ_PTR - CP_RAM_BASE, VTABLE, NMODES, IDS_BASE, 0, REC_BASE, 0)
    return ram


def load_elf(path: Path):
    elf = path.read_bytes()
    assert len(elf) <= 65520 and elf[:4] == b"\x7fELF", path.name
    e_phoff, = struct.unpack_from("<Q", elf, 0x20)
    e_phentsize, e_phnum = struct.unpack_from("<HH", elf, 0x36)
    loads, dyn_ph = [], None
    for k in range(e_phnum):
        pt, pf, poff, pva, _, pfsz, pmsz, _ = struct.unpack_from("<IIQQQQQQ", elf, e_phoff + k * e_phentsize)
        if pt == 1:
            loads.append((pva, pfsz, pmsz, poff, pf))
        elif pt == 2:
            dyn_ph = (pva, pfsz, poff)
    assert dyn_ph is not None, path.name

    def va_to_off(va: int) -> int:
        for pva, pfsz, _, poff, _ in loads:
            if pva <= va < pva + pfsz:
                return poff + (va - pva)
        raise KeyError(hex(va))

    dyns, rel_list = {}, []
    off = dyn_ph[2]
    while off < dyn_ph[2] + dyn_ph[1]:
        t, v = struct.unpack_from("<qQ", elf, off)
        off += 16
        if t == 0:
            break
        dyns[t] = v

    str_off = va_to_off(dyns[5])
    sym_off = va_to_off(dyns[6])
    _, nchain = struct.unpack_from("<II", elf, va_to_off(dyns[4]))
    syms = {}
    for i in range(nchain):
        st_name, = struct.unpack_from("<I", elf, sym_off + i * 24)
        syms[i] = elf[str_off + st_name : elf.find(b"\x00", str_off + st_name)].decode("ascii") if st_name else ""

    for btag, stag in ((7, 8), (23, 2)):
        if btag in dyns:
            roff = va_to_off(dyns[btag])
            for j in range(0, dyns[stag], 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", elf, roff + j)
                rel_list.append((r_off, r_info & 0xFFFFFFFF, r_info >> 32, r_add))
    return {"bytes": elf, "loads": loads, "init_array_va": dyns[25], "syms": syms, "relas": rel_list}


def run_step_in_unicorn(so_path: Path, ram: bytearray, stock_img: bytes):
    info = load_elf(so_path)
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(UC_ARM64_REG_CPACR_EL1, mu.reg_read(UC_ARM64_REG_CPACR_EL1) | (0x3 << 20))

    LOAD_BASE, STUB_BASE, BUF_VA, BUF_PHYS = 0x10000000, 0x20000000, 0x30000000, 0x410000000
    STACK_BASE, STACK_SIZE, STOP_ADDR = 0x40000000, 0x00100000, 0x50000000
    for a, s in ((LOAD_BASE, 0x100000), (STUB_BASE, 0x1000), (BUF_VA, 0x2000), (STACK_BASE, STACK_SIZE), (STOP_ADDR, 0x1000)):
        mu.mem_map(a, s)
    raw = info["bytes"]
    for pva, pfsz, _, poff, _ in info["loads"]:
        mu.mem_write(LOAD_BASE + pva, raw[poff : poff + pfsz])

    stubs = {"_Z9dmm_allocjPj": STUB_BASE + 0x00, "_Z8dmm_freej": STUB_BASE + 0x10, "sen_dma_transfer": STUB_BASE + 0x20}
    ret_insn = struct.pack("<I", 0xD65F03C0)
    for va in stubs.values():
        mu.mem_write(va, ret_insn)
    for r_off, r_type, r_sym, r_add in info["relas"]:
        if r_type == 1027:
            mu.mem_write(LOAD_BASE + r_off, struct.pack("<Q", (LOAD_BASE + r_add) & 0xFFFFFFFFFFFFFFFF))
        elif r_type in (1025, 1026):
            mu.mem_write(LOAD_BASE + r_off, struct.pack("<Q", stubs[info["syms"][r_sym]]))
        else:
            raise AssertionError(f"unsupported reloc {r_type}")

    ctor = struct.unpack("<Q", mu.mem_read(LOAD_BASE + info["init_array_va"], 8))[0]
    before_snap = bytes(ram)
    touched_pages = set()
    state = {"handles": {}, "next_h": 1, "out_open": False, "mmap": False, "result": bytearray()}

    def page_mark(addr: int, n: int):
        a, end = addr & ~0xFFF, (addr + n + 0xFFF) & ~0xFFF
        while a < end:
            touched_pages.add(a)
            a += 0x1000

    def hook_alloc(uc, _a, _s, _u):
        sz, hp = uc.reg_read(UC_ARM64_REG_X0), uc.reg_read(UC_ARM64_REG_X1)
        assert 0 < sz <= 0x2000, sz
        h = state["next_h"]; state["next_h"] += 1; state["handles"][h] = True
        uc.mem_write(hp, struct.pack("<I", h))
        uc.reg_write(UC_ARM64_REG_X0, BUF_PHYS)
        uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))

    def hook_free(uc, _a, _s, _u):
        h = uc.reg_read(UC_ARM64_REG_X0)
        assert state["handles"].get(h) is True, h
        state["handles"][h] = False
        uc.reg_write(UC_ARM64_REG_X0, 0)
        uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))

    def hook_dma(uc, _a, _s, _u):
        d, src, dst, n = (uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3))
        assert n % 64 == 0 and 0 < n <= 4096 and d in (0, 1)
        if d == 0:
            page_mark(src, n)
            uc.mem_write(BUF_VA + (dst - BUF_PHYS), bytes(ram[src - CP_RAM_BASE : src - CP_RAM_BASE + n]))
        else:
            page_mark(dst, n)
            ram[dst - CP_RAM_BASE : dst - CP_RAM_BASE + n] = bytes(uc.mem_read(BUF_VA + (src - BUF_PHYS), n))
        uc.reg_write(UC_ARM64_REG_X0, 0)
        uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))

    mu.hook_add(UC_HOOK_CODE, hook_alloc, begin=stubs["_Z9dmm_allocjPj"], end=stubs["_Z9dmm_allocjPj"] + 3)
    mu.hook_add(UC_HOOK_CODE, hook_free, begin=stubs["_Z8dmm_freej"], end=stubs["_Z8dmm_freej"] + 3)
    mu.hook_add(UC_HOOK_CODE, hook_dma, begin=stubs["sen_dma_transfer"], end=stubs["sen_dma_transfer"] + 3)

    def read_cstr(va: int) -> str:
        out = bytearray()
        while len(out) < 512:
            b = mu.mem_read(va + len(out), 1)[0]
            if b == 0:
                break
            out.append(b)
        return out.decode("utf8", "replace")

    def hook_svc(uc, _intno, _u):
        nr = uc.reg_read(UC_ARM64_REG_X8)
        a0, a1, a2 = uc.reg_read(UC_ARM64_REG_X0), uc.reg_read(UC_ARM64_REG_X1), uc.reg_read(UC_ARM64_REG_X2)
        if nr == 56:
            p = read_cstr(a1)
            if p == RESULT_PATH:
                state["out_open"] = True; uc.reg_write(UC_ARM64_REG_X0, 10)
            elif p == "/dev/mem":
                uc.reg_write(UC_ARM64_REG_X0, 11)
            elif p.startswith("/proc/") or p.startswith("/sys/"):
                uc.reg_write(UC_ARM64_REG_X0, 12)
            else:
                raise AssertionError(f"unexpected openat {p!r}")
        elif nr == 57:
            if a0 == 10: state["out_open"] = False
            uc.reg_write(UC_ARM64_REG_X0, 0)
        elif nr in (61, 63):
            uc.reg_write(UC_ARM64_REG_X0, 0)
        elif nr == 64:
            assert a0 == 10 and state["out_open"]
            state["result"].extend(uc.mem_read(a1, a2))
            uc.reg_write(UC_ARM64_REG_X0, a2)
        elif nr == 175:
            uc.reg_write(UC_ARM64_REG_X0, 0)
        elif nr == 222:
            state["mmap"] = True; uc.reg_write(UC_ARM64_REG_X0, BUF_VA)
        elif nr == 215:
            state["mmap"] = False; uc.reg_write(UC_ARM64_REG_X0, 0)
        else:
            raise AssertionError(f"unhandled svc {nr}")

    mu.hook_add(UC_HOOK_INTR, hook_svc)
    mu.reg_write(UC_ARM64_REG_SP, STACK_BASE + STACK_SIZE - 0x1000)
    mu.reg_write(UC_ARM64_REG_LR, STOP_ADDR)
    mu.emu_start(ctor, STOP_ADDR, count=80_000_000)
    assert all(not v for v in state["handles"].values()) and not state["mmap"] and not state["out_open"]

    def page_slice(buf: bytes, paddr: int) -> bytes:
        o = paddr - CP_RAM_BASE
        return bytes(buf[o : o + 0x1000])

    def page_from_img(paddr: int) -> bytes:
        out = bytearray(0x1000)
        for i in range(0x1000):
            io = (paddr + i) - IMG_BASE
            if 0 <= io < len(stock_img):
                out[i] = stock_img[io]
        return bytes(out)

    before_pages, after_pages = {}, {}
    for paddr in sorted(touched_pages):
        bp, ap = page_slice(before_snap, paddr), page_slice(ram, paddr)
        if bp != ap or bp != page_from_img(paddr):
            before_pages["%x" % paddr] = bp.hex()
            after_pages["%x" % paddr] = ap.hex()

    changed = {CP_RAM_BASE + i: (ob, nb) for i, (ob, nb) in enumerate(zip(before_snap, ram)) if ob != nb}
    return state["result"].decode("utf8", "replace"), before_pages, after_pages, changed


def main():
    OUT.mkdir(exist_ok=True)
    compile_helpers()
    print("PASS compile stand-in libs: libosal_uipc.so, a7ivboot_hook_broken.so")

    img = CPAPP_PATH.read_bytes()
    cfg = DMMCFG_PATH.read_bytes()
    recs_by_mode = build_records_from_sos(img)

    seed_chunks = parse_dmm_seed(cfg)
    for st, first_g in (("L16", 0x0143C7B4), ("K16", 0x01FAEB00), ("M16", 0x01FAEB00), ("B16", 0x01FAEB00)):
        seed_chunks.extend(parse_words_guards(SD / f"libJit_a7iv_{st}.so", first_g))
    for step, (kind, _hz, jpath) in STEP_SPEC.items():
        if kind in ("dmm", "words"):
            d = json.loads(jpath.read_text(encoding="utf8"))
            for s in d["sites"]:
                seed_chunks.append((int(s["ram_address"], 16), bytes.fromhex(s["old"])))

    for step, (kind, hz, jpath) in STEP_SPEC.items():
        so_path = SD / f"libJit_a7iv_{step}.so"
        h = hashlib.sha256(so_path.read_bytes()).hexdigest()
        allowed = parse_allowed(kind, jpath, so_path, recs_by_mode)
        ram = build_stock_ram(img, seed_chunks, recs_by_mode)
        text, before_p, after_p, changed = run_step_in_unicorn(so_path, ram, img)
        if not any(ln.startswith("DONE: ") for ln in text.splitlines()):
            raise SystemExit(f"STOP: {step} did not reach DONE:\n{text}")
        if changed != allowed:
            extra = set(changed) - set(allowed)
            missing = set(allowed) - set(changed)
            mismatch = [a for a in set(changed) & set(allowed) if changed[a] != allowed[a]]
            raise SystemExit(f"STOP: {step} changed != allowed: extra={len(extra)} missing={len(missing)} mismatch={len(mismatch)}")
        model = {
            "step": step, "hz": hz, "library_sha256": h, "result": text,
            "before": before_p, "after": after_p,
            "allowed": {"%x" % a: [ob, nb] for a, (ob, nb) in sorted(allowed.items())},
        }
        (OUT / f"model_{step}.json").write_bytes((json.dumps(model) + "\n").encode("utf8"))
        done = next(ln for ln in text.splitlines() if ln.startswith("DONE: "))
        print("%-4s hz=%d %3d pages before, %3d after, %4d bytes may change   %s" % (step, hz, len(before_p), len(after_p), len(allowed), done))
    return 0


if __name__ == "__main__":
    sys.exit(main())
