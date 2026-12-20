#!/usr/bin/env python3
"""
Build and AArch64-Unicorn-emulate A7 IV 6.02 3.5K Open Gate main-processor helper:
  og35k_mpr_av_a7iv_v1 (levels 19 apply / 20 put back): av-cam.bin + libmpr.so

Relocates the unmapped >0x2ea000 stub region cleanly inside mapped libmpr.so LOAD[0]:
  - P1 (592 B): 0x2e9e50..0x2ea0a0 -> 0x9c7c0..0x9ca10 (_ZN3mpr3dbg5agingEiPPc)
  - P2 (356 B): 0x2ea0a0..0x2ea204 -> 0x2e9e50..0x2e9fb4 (mapped LOAD[0] tail slack)
keeping libmpr.so p_memsz=0x1649a8 / ELF headers untouched and 100% volatile RAM-only.

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM
from unicorn import arm64_const as A

HERE = Path(__file__).resolve().parent
SRC_C = HERE / "src/ff4k60_58k50_mp_av_lm.c"
REPO = HERE.parents[2]
HELPER_DIR = REPO / "windows/tools/camera_tests/CT6_memory_read_check/helper"
DESIGNS_DIR = REPO / "windows/tools/modding/designs"
XCSILENT_PLANS = HERE / "plans"

AV_PHYS = 0x401000000
AV_SPAN = 0xD00000
MAX_SO_BYTES = 65520

OLD_LO, SPLIT = 0x2E9E50, 0x250
P1_OLD, P1_LEN, P1_NEW = OLD_LO, SPLIT, 0x9C7C0
P2_OLD, P2_LEN, P2_NEW = OLD_LO + SPLIT, 948 - SPLIT, 0x2E9E50


def map_addr(a: int) -> int:
    if P1_OLD <= a < P1_OLD + P1_LEN:
        return a - P1_OLD + P1_NEW
    if P2_OLD <= a < P2_OLD + P2_LEN:
        return a - P2_OLD + P2_NEW
    return a


def reencode_insn(old_pc: int, new_pc: int, insn: int) -> int:
    if (insn & 0x9F000000) == 0x90000000:  # ADRP
        immlo = (insn >> 29) & 3
        immhi = (insn >> 5) & 0x7FFFF
        imm = (immhi << 2) | immlo
        if imm & (1 << 20):
            imm -= 1 << 21
        tgt_page = (old_pc & ~0xFFF) + (imm << 12)
        new_imm = (tgt_page - (new_pc & ~0xFFF)) >> 12
        assert -(1 << 20) <= new_imm < (1 << 20)
        u = new_imm & 0x1FFFFF
        return (insn & 0x9F00001F) | ((u & 3) << 29) | (((u >> 2) & 0x7FFFF) << 5)
    if (insn & 0x7C000000) == 0x14000000:  # B / BL
        imm26 = insn & 0x03FFFFFF
        if imm26 & 0x02000000:
            imm26 -= 0x04000000
        tgt = map_addr(old_pc + (imm26 << 2))
        new_off = (tgt - new_pc) >> 2
        assert -(1 << 25) <= new_off < (1 << 25)
        return (insn & 0xFC000000) | (new_off & 0x03FFFFFF)
    if (insn & 0xFF000010) == 0x54000000 or (insn & 0x7E000000) == 0x34000000:  # B.cond / CBZ / CBNZ
        imm19 = (insn >> 5) & 0x7FFFF
        if imm19 & 0x40000:
            imm19 -= 0x80000
        tgt = map_addr(old_pc + (imm19 << 2))
        new_off = (tgt - new_pc) >> 2
        assert -(1 << 18) <= new_off < (1 << 18)
        return (insn & 0xFF00001F) | ((new_off & 0x7FFFF) << 5)
    assert (insn & 0x9F000000) != 0x10000000
    assert (insn & 0x7E000000) != 0x36000000
    assert (insn & 0x3B000000) != 0x18000000
    return insn


def build_tables(av_raw: bytes, mpr_raw: bytes) -> tuple[list[dict], list[dict]]:
    av_j = json.loads((XCSILENT_PLANS / "opengate_av_iso_35k.json").read_text("utf-8"))
    mpr_j = json.loads((XCSILENT_PLANS / "opengate_ap_libmpr_iso_35k.json").read_text("utf-8"))

    # Verify av-cam.bin & libmpr.so stock baseline
    with tempfile.TemporaryFile() as _:
        pass
    assert len(av_raw) <= AV_SPAN
    guards = []
    for g in av_j["guards"]:
        va = int(g["va"], 16)
        exp = bytes.fromhex(g["expected"])
        assert av_raw[va:va + len(exp)] == exp, f"av guard mismatch {va:#x}"
        guards.append({"binary": "av-cam.bin", "va": va, "bytes": exp, "note": g.get("note", "")})
    for g in mpr_j["guards"]:
        va = int(g["va"], 16)
        exp = bytes.fromhex(g["expected"])
        assert mpr_raw[va:va + len(exp)] == exp, f"lm guard mismatch {va:#x}"
        guards.append({"binary": "libmpr.so", "va": va, "bytes": exp, "note": g.get("note", "")})
    # Add 16B guards around relocated P1/P2 caves in libmpr.so
    guards.append({"binary": "libmpr.so", "va": P1_NEW - 16, "bytes": mpr_raw[P1_NEW - 16:P1_NEW], "note": "pre-aging cave guard"})
    guards.append({"binary": "libmpr.so", "va": P2_NEW + P2_LEN, "bytes": mpr_raw[P2_NEW + P2_LEN:P2_NEW + P2_LEN + 16], "note": "post-tail cave guard"})

    patches = []
    # 1. av-cam.bin (17 patches)
    for p in av_j["patches"]:
        va = int(p["va"], 16)
        old = bytes.fromhex(p["old"])
        new = bytes.fromhex(p["new"])
        assert av_raw[va:va + len(old)] == old
        patches.append({"binary": "av-cam.bin", "kind": p.get("kind", "av"), "va": va, "old": old, "new": new, "note": p.get("note", "")})

    # 2. Relocated libmpr.so P1 (0x9c7c0, 592 B) & P2 (0x2e9e50, 356 B) FIRST (MP_LM_ORDERED!)
    blob = bytearray()
    for idx in (0, 1, 3, 4):
        blob.extend(bytes.fromhex(mpr_j["patches"][idx]["new"]))
    assert len(blob) == 948
    p1_new = b"".join(struct.pack("<I", reencode_insn(P1_OLD + o, P1_NEW + o, struct.unpack_from("<I", blob, o)[0])) for o in range(0, P1_LEN, 4))
    p2_new = b"".join(struct.pack("<I", reencode_insn(P2_OLD + o, P2_NEW + o, struct.unpack_from("<I", blob, SPLIT + o)[0])) for o in range(0, P2_LEN, 4))

    cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    cs.detail = True
    for base_o, base_n, old_s, new_s in ((P1_OLD, P1_NEW, blob[:SPLIT], p1_new), (P2_OLD, P2_NEW, blob[SPLIT:], p2_new)):
        for oi, ni in zip(cs.disasm(bytes(old_s), base_o), cs.disasm(new_s, base_n)):
            assert oi.mnemonic == ni.mnemonic
            if oi.mnemonic in ("adrp", "b", "bl") or oi.mnemonic.startswith("b."):
                assert map_addr(oi.operands[-1].imm) == ni.operands[-1].imm

    # Chunk P1 & P2 into <= 256B patches
    for base, new_b, tag in ((P1_NEW, p1_new, "P1 aging cave"), (P2_NEW, p2_new, "P2 mapped tail cave")):
        for off in range(0, len(new_b), 256):
            chunk = new_b[off:off + 256]
            va = base + off
            old_b = mpr_raw[va:va + len(chunk)]
            patches.append({"binary": "libmpr.so", "kind": "cave", "va": va, "old": old_b, "new": chunk, "note": f"{tag} +{off:#x}"})

    # 3. Remaining libmpr.so patches ([2], [5], and callers [6..35]) AFTER caves
    for idx, p in enumerate(mpr_j["patches"]):
        if idx in (0, 1, 3, 4):
            continue
        va = int(p["va"], 16)
        old_b = bytes.fromhex(p["old"])
        new_b = bytes.fromhex(p["new"])
        assert mpr_raw[va:va + len(old_b)] == old_b
        if idx >= 6 and new_b != bytes.fromhex("1f2003d5"):
            insn = struct.unpack_from("<I", new_b, 0)[0]
            assert (insn & 0x7C000000) == 0x14000000
            imm26 = insn & 0x03FFFFFF
            if imm26 & 0x02000000:
                imm26 -= 0x04000000
            new_tgt = map_addr(va + (imm26 << 2))
            new_off = (new_tgt - va) >> 2
            assert -(1 << 25) <= new_off < (1 << 25)
            new_b = struct.pack("<I", (insn & 0xFC000000) | (new_off & 0x03FFFFFF))
        patches.append({"binary": "libmpr.so", "kind": p.get("kind", "hook"), "va": va, "old": old_b, "new": new_b, "note": p.get("note", "")})

    return patches, guards


def write_header(patches: list[dict], guards: list[dict], hdr_path: Path) -> None:
    old_blob, new_blob, guard_blob = bytearray(), bytearray(), bytearray()
    s_lines, g_lines = [], []
    for p in patches:
        off = len(old_blob)
        old_blob.extend(p["old"])
        new_blob.extend(p["new"])
        is_av = 1 if p["binary"] == "av-cam.bin" else 0
        s_lines.append(f"    {{ {p['va']:#010x}u, {len(p['old'])}u, {is_av}u, {off}u }},")
    for g in guards:
        off = len(guard_blob)
        guard_blob.extend(g["bytes"])
        is_av = 1 if g["binary"] == "av-cam.bin" else 0
        g_lines.append(f"    {{ {g['va']:#010x}u, {len(g['bytes'])}u, {is_av}u, {off}u }},")

    def fmt_arr(name: str, data: bytes) -> str:
        rows = [", ".join(f"0x{b:02x}" for b in data[i:i + 16]) for i in range(0, len(data), 16)]
        return f"static const u8 {name}[{len(data)}] = {{\n    " + ",\n    ".join(rows) + "\n};"

    hdr_path.write_text("\n".join([
        '#define MP_DESIGN "og35k_mpr_av_a7iv_v1"',
        f"#define AV_PHYS   {AV_PHYS:#x}ULL",
        f"#define AV_SPAN   {AV_SPAN:#x}ULL",
        fmt_arr("old_blob", bytes(old_blob)),
        fmt_arr("new_blob", bytes(new_blob)),
        fmt_arr("guard_blob", bytes(guard_blob)),
        "static const struct mp_site mp_sites[] = {", *s_lines, "};",
        "static const struct mp_guard mp_guards[] = {", *g_lines, "};", "",
    ]), encoding="ascii")


def compile_libs(hdr_dir: Path, out_dir: Path) -> dict[int, Path]:
    flags = [
        sys.executable, "-m", "ziglang", "cc", "-target", "aarch64-linux-gnu",
        "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
        "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-builtin",
        "-fno-asynchronous-unwind-tables", "-Wl,-soname,libJit.so",
        "-Wl,--no-undefined", "-Wl,-z,now", "-g0", "-s", "-Wl,-z,max-page-size=4096",
    ]
    built = {}
    for lvl in (19, 20):
        so = out_dir / f"libJit_level{lvl}_og35k_mpr_av_a7iv_v1.so"
        subprocess.run(
            flags + [f"-DLEVEL={lvl}", '-DMP_H="expected_mp_og35k_mpr_av_a7iv_v1.h"',
                     "-I", str(hdr_dir), str(SRC_C), "-o", str(so)],
            check=True, capture_output=True, text=True,
        )
        assert so.stat().st_size <= MAX_SO_BYTES, f"{so.name} > {MAX_SO_BYTES}"
        built[lvl] = so
    return built


def _load_mp_uc(so_path: Path):
    elf = so_path.read_bytes()
    off, es, num = struct.unpack_from("<Q", elf, 0x20)[0], *struct.unpack_from("<HH", elf, 0x36)
    ph = [struct.unpack_from("<IIQQQQQQ", elf, off + k * es) for k in range(num)]
    SOB, AV_VA, MPR_VA, STACK, STOP = 0x10000000, 0x20000000, 0x7F80000000, 0x40000000, 0x50000000
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(A.UC_ARM64_REG_CPACR_EL1, mu.reg_read(A.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    for base, size in ((SOB, 0x100000), (AV_VA, 0xE00000), (MPR_VA, 0x500000), (STACK, 0x100000), (STOP, 0x1000)):
        mu.mem_map(base, size)
    for p in ph:
        if p[0] == 1:
            mu.mem_write(SOB + p[3], elf[p[2]:p[2] + p[5]])
    va2off = lambda va: next(p[2] + va - p[3] for p in ph if p[0] == 1 and p[3] <= va < p[3] + p[5])
    dyn = next(p for p in ph if p[0] == 2)
    tags, needed = {}, []
    for o in range(dyn[2], dyn[2] + dyn[5], 16):
        t, v = struct.unpack_from("<qQ", elf, o)
        if t == 0:
            break
        needed.append(v) if t == 1 else tags.__setitem__(t, v)
    assert not needed
    for t, s in ((7, 8), (23, 2)):
        for o in range(va2off(tags[t]), va2off(tags[t]) + tags[s], 24) if t in tags else ():
            where, info, add = struct.unpack_from("<QQq", elf, o)
            assert (info & 0xFFFFFFFF) == 1027
            mu.mem_write(SOB + where, struct.pack("<Q", SOB + add))
    init = [struct.unpack("<Q", mu.mem_read(SOB + tags[25] + o, 8))[0] for o in range(0, tags[27], 8)]
    return mu, SOB, AV_VA, MPR_VA, STACK, STOP, init


def run_mp_elf(so_path: Path, av_ram: bytearray, mpr_ram: bytearray,
               fail_write_after: int | None = None):
    mu, SOB, AV_VA, MPR_VA, STACK, STOP, init = _load_mp_uc(so_path)
    mu.mem_write(AV_VA, bytes(av_ram))
    # Map LOAD[0] at MPR_VA..MPR_VA+0x2ea000, LOAD[1] at MPR_VA+0x2fa000..
    mu.mem_write(MPR_VA, bytes(mpr_ram[:0x2EA000]))
    mu.mem_write(MPR_VA + 0x2FA448, bytes(mpr_ram[0x2EA448:0x2EA448 + 0x77F68]))
    maps_bytes = (
        f"7f70000000-7f70010000 r-xp 00000000 00:01 10 /lib/libc.so\n"
        f"{MPR_VA:x}-{MPR_VA + 0x2ea000:x} r-xp 00000000 00:01 11 /usr/local/lib/libmpr.so\n"
        f"{MPR_VA + 0x2fa000:x}-{MPR_VA + 0x45f000:x} rw-p 002ea000 00:01 11 /usr/local/lib/libmpr.so\n"
    ).encode()
    st = {"out": bytearray(), "fds": {}, "av_writes": 0, "lm_writes": 0, "total_writes": 0}
    X = lambda n: getattr(A, "UC_ARM64_REG_X%d" % n)

    def hook_svc(uc, _i, _):
        nr, a0, a1, a2, a3 = (uc.reg_read(X(i)) for i in (8, 0, 1, 2, 3))
        if nr == 56:
            p = uc.mem_read(a1, 128).split(b"\x00", 1)[0].decode()
            if p.endswith("readcheck_result.txt"):
                r = 3
            elif p == "/proc/self/maps":
                st["fds"][4] = [maps_bytes, 0]
                r = 4
            elif p == "/proc/self/mem":
                r = 5
            elif p == "/dev/mem":
                r = 6
            else:
                r = -2
        elif nr == 63:
            if a0 in st["fds"]:
                b, pos = st["fds"][a0]
                chunk = b[pos:pos + a2]
                if chunk:
                    uc.mem_write(a1, chunk)
                st["fds"][a0][1] = pos + len(chunk)
                r = len(chunk)
            else:
                r = 0
        elif nr == 64:
            if a0 == 3:
                st["out"].extend(uc.mem_read(a1, a2))
            r = a2
        elif nr == 67:  # pread64 on /proc/self/mem
            assert a0 == 5 and MPR_VA <= a3 and a3 + a2 <= MPR_VA + 0x2EA000
            uc.mem_write(a1, bytes(uc.mem_read(a3, a2)))
            r = a2
        elif nr == 68:  # pwrite64 on /proc/self/mem
            assert a0 == 5 and MPR_VA <= a3 and a3 + a2 <= MPR_VA + 0x2EA000
            st["total_writes"] += 1
            if fail_write_after is not None and st["total_writes"] == fail_write_after:
                r = a2  # simulate silent write fault -> readback mismatch -> undo!
            else:
                uc.mem_write(a3, bytes(uc.mem_read(a1, a2)))
                st["lm_writes"] += 1
                r = a2
        elif nr == 57:
            r = 0
        elif nr == 175:
            r = 0
        elif nr == 222:  # mmap(devmem) for AV_PHYS
            assert a3 == 1 and uc.reg_read(X(4)) == 6 and uc.reg_read(X(5)) == AV_PHYS
            r = AV_VA
        elif nr == 215:
            r = 0
        else:
            raise AssertionError(f"unexpected svc {nr}")
        uc.reg_write(X(0), r & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_INTR, hook_svc)
    for fn in init:
        mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
        mu.reg_write(A.UC_ARM64_REG_X30, STOP)
        mu.emu_start(fn, STOP)

    # Flush av_ram & mpr_ram changes back
    av_after = bytes(mu.mem_read(AV_VA, len(av_ram)))
    av_ram[:] = av_after
    mpr_ram[:0x2EA000] = bytes(mu.mem_read(MPR_VA, 0x2EA000))
    return st["out"].decode(), st


def emulate_all(av_raw: bytes, mpr_raw: bytes, built: dict[int, Path], patches: list[dict]) -> list[str]:
    av_ram, mpr_ram = bytearray(av_raw), bytearray(mpr_raw)
    lines = []

    # 1. Level 19 apply
    o19, st19 = run_mp_elf(built[19], av_ram, mpr_ram)
    assert "DONE: every site holds the target bytes (apply)" in o19
    for p in patches:
        buf = av_ram if p["binary"] == "av-cam.bin" else mpr_ram
        assert bytes(buf[p["va"]:p["va"] + len(p["new"])]) == p["new"]
    lines.append(f"[1/6] level 19 apply: {len(patches)} patches verified across av-cam.bin + libmpr.so, DONE")

    patched_av, patched_mpr = bytes(av_ram), bytes(mpr_ram)

    # 2. Idempotent re-apply
    o_id, st_id = run_mp_elf(built[19], av_ram, mpr_ram)
    assert "NOTHING TO DO" in o_id and st_id["lm_writes"] == 0
    lines.append("[2/6] level 19 idempotent re-apply: NOTHING TO DO, 0 writes")

    # 3. Functional AArch64 Unicorn proof of relocated libmpr.so stubs (flag 0x45ee80 == 0 vs 1)
    mu, _, _, MPR_VA, STACK, STOP, _ = _load_mp_uc(built[19])
    mu.mem_write(MPR_VA, patched_mpr[:0x2EA000])
    mu.mem_write(MPR_VA + 0x2FA448, patched_mpr[0x2EA448:0x2EA448 + 0x77F68])
    param = STACK + 0x1000
    mu.mem_write(param, struct.pack("<II", 0, 0x08700F00))  # [x27,#4]=3840, [x27,#6]=2160
    # Flag == 0 (stock): Main (w25=5) returns stock 3840
    mu.mem_write(MPR_VA + 0x45EE80, struct.pack("<I", 0))
    mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
    mu.reg_write(A.UC_ARM64_REG_X30, STOP)
    mu.reg_write(A.UC_ARM64_REG_X27, param)
    mu.reg_write(A.UC_ARM64_REG_W25, 5)
    mu.emu_start(MPR_VA + P1_NEW, STOP)
    assert mu.reg_read(A.UC_ARM64_REG_W0) == 3840
    # Flag == 1 (3.5K OG): Main (w25=5)->3456, HEVC Proxy (w25=6)->1728, AVC Proxy (w25=0xb)->1152
    mu.mem_write(MPR_VA + 0x45EE80, struct.pack("<I", 1))
    for stream_kind, exp_w in ((5, 3456), (6, 1728), (0xB, 1152)):
        mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
        mu.reg_write(A.UC_ARM64_REG_X30, STOP)
        mu.reg_write(A.UC_ARM64_REG_X27, param)
        mu.reg_write(A.UC_ARM64_REG_W25, stream_kind)
        mu.emu_start(MPR_VA + P1_NEW, STOP)
        assert mu.reg_read(A.UC_ARM64_REG_W0) == exp_w
    # Verify P2 packed 3456x2304 check (0x2e9e50) branches cleanly to 0x224f78
    mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
    mu.reg_write(A.UC_ARM64_REG_X30, STOP)
    mu.reg_write(A.UC_ARM64_REG_W0, 0x09000D80)
    mu.emu_start(MPR_VA + P2_NEW, MPR_VA + 0x224F78, count=16)
    assert mu.reg_read(A.UC_ARM64_REG_PC) == MPR_VA + 0x224F78
    lines.append("[3/6] functional libmpr.so AArch64 proof: P1/P2 stubs return 3840->3456/1728/1152 and packed branch hits 0x224f78")

    # 4. Level 20 reverse putback -> bit-exact restoration
    o20, _ = run_mp_elf(built[20], av_ram, mpr_ram)
    assert "DONE: every site holds the target bytes (put back)" in o20
    assert bytes(av_ram) == av_raw and bytes(mpr_ram) == mpr_raw
    o20_id, st20_id = run_mp_elf(built[20], av_ram, mpr_ram)
    assert "NOTHING TO DO" in o20_id and st20_id["lm_writes"] == 0
    lines.append("[4/6] level 20 putback + stock idempotence: restored bit-exact av-cam.bin & libmpr.so")

    # 5. Guard & site refusals (incl. 0x222bdc ogfile2560_hs_s_v2 conflict)
    refusals = 0
    for lvl, corrupt_mpr, corrupt_av in ((19, 0x222BDC, None), (19, None, 0x2146B4), (20, P1_NEW - 8, None)):
        a_b = bytearray(av_raw if lvl == 19 else patched_av)
        m_b = bytearray(mpr_raw if lvl == 19 else patched_mpr)
        if corrupt_mpr is not None:
            m_b[corrupt_mpr] ^= 0xFF
        if corrupt_av is not None:
            a_b[corrupt_av] ^= 0xFF
        a_before, m_before = bytes(a_b), bytes(m_b)
        o, st = run_mp_elf(built[lvl], a_b, m_b)
        assert st["lm_writes"] == 0 and bytes(a_b) == a_before and bytes(m_b) == m_before
        assert "nothing is written" in o
        refusals += 1
    lines.append(f"[5/6] guard & conflict refusals: {refusals}/{refusals} refused with 0 writes")

    # 6. Write/readback failure rollbacks
    rollbacks = 0
    for lvl, base_av, base_mpr, fail_pt in ((19, av_raw, mpr_raw, 5), (19, av_raw, mpr_raw, 25), (20, patched_av, patched_mpr, 10)):
        a_b, m_b = bytearray(base_av), bytearray(base_mpr)
        o, _ = run_mp_elf(built[lvl], a_b, m_b, fail_write_after=fail_pt)
        assert bytes(a_b) == base_av and bytes(m_b) == base_mpr
        assert "NOT DONE: a step failed; every site this run touched was put back" in o
        rollbacks += 1
    lines.append(f"[6/6] readback-failure rollbacks: {rollbacks}/{rollbacks} restored bit-exact")
    return lines


def write_design_json(patches: list[dict], guards: list[dict], dest_dir: Path) -> None:
    doc = {
        "design": "og35k_mpr_av_a7iv_v1",
        "build": "a7iv_602",
        "title": "3.5K Open Gate (3456x2304 & 1728x1152 Proxy) main-processor encoder/muxer (av-cam.bin + libmpr.so)",
        "kind": "main_processor",
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical hardware",
        "phys_base": hex(AV_PHYS),
        "guards": [
            {"binary": g["binary"], "va": hex(g["va"]), "expected": g["bytes"].hex(), "note": g["note"]}
            for g in guards
        ],
        "patches": [
            {"binary": p["binary"], "kind": p["kind"], "va": hex(p["va"]),
             "old": p["old"].hex(), "new": p["new"].hex(), "note": p["note"]}
            for p in patches
        ],
        "summary": {
            "av_patches": sum(1 for p in patches if p["binary"] == "av-cam.bin"),
            "libmpr_patches": sum(1 for p in patches if p["binary"] == "libmpr.so"),
            "libmpr_flag_va": "0x45ee80",
            "relocated_caves": {"P1": f"{P1_NEW:#x}..{P1_NEW + P1_LEN:#x}", "P2": f"{P2_NEW:#x}..{P2_NEW + P2_LEN:#x}"},
            "nvram_writes": 0,
            "goes_with": ["ff4k60_58k50_a7iv_cave_v1", "ff4k60_58k50_a7iv_commit_v1", "extfmt_a7iv_v1"],
        },
    }
    (dest_dir / "og35k_mpr_av_a7iv_v1.json").write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")


def main() -> None:
    args = [a for a in sys.argv[1:] if a != "--install"]
    install = "--install" in sys.argv[1:]
    if len(args) < 2:
        raise SystemExit("Usage: python build_og35k_mpr_av_a7iv.py <av-cam.bin> <libmpr.so> [out_dir] [--install]")
    av_path, mpr_path = Path(args[0]), Path(args[1])
    out_dir = Path(args[2]) if len(args) > 2 else HERE / "built"
    out_dir.mkdir(parents=True, exist_ok=True)

    av_raw, mpr_raw = av_path.read_bytes(), mpr_path.read_bytes()
    patches, guards = build_tables(av_raw, mpr_raw)

    with tempfile.TemporaryDirectory() as td_s:
        td = Path(td_s)
        write_header(patches, guards, td / "expected_mp_og35k_mpr_av_a7iv_v1.h")
        built = compile_libs(td, out_dir)

    lines = emulate_all(av_raw, mpr_raw, built, patches)
    for l in lines:
        print(l)
    for lvl, p in built.items():
        print(f"BUILT {p.name}: {p.stat().st_size} B sha256={hashlib.sha256(p.read_bytes()).hexdigest()}")

    if install:
        for p in built.values():
            shutil.copy2(p, HELPER_DIR / p.name)
        write_design_json(patches, guards, DESIGNS_DIR)
        print(f"Installed 2 .so files -> {HELPER_DIR.name}/, og35k_mpr_av_a7iv_v1.json -> {DESIGNS_DIR.name}/")


if __name__ == "__main__":
    main()
