# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
"""Design bkclamp3_a7iv_v1 (A7 IV 6.02, OFFLINE-EMULATED ONLY — NOT YET TESTED ON PHYSICAL HARDWARE):
Backup_write@PLT safety clamp protecting persistent flash backup against Cine EI / Base ISO settings
unsupported on stock firmware.

  APPFW=<appFw.so> python gen_bkw3_a7iv.py APPFW OUT_DIR ->
      OUT_DIR/expected_pb_bkclamp3_a7iv_v1.h and OUT_DIR/bkclamp3_a7iv_v1.json

BEHAVIOUR:
  The island sits in the dead .rela.dyn R_AARCH64_ABS64 tail at CAVE_START = 0x016EC020
  (24-byte and 16-byte aligned, clear of camid 0x016d2820, shutterangle3 0x016d3000, and
  cineei2 0x016eb3c0) and hooks the first word of Backup_write@PLT (0x01716A40).
  Uses caller-saved x14..x17 + NZCV only (plus `mov x2, x16` when redirecting), zero stack,
  zero calls.

  Intercepted persistent BKIDs (APP + MR):
    * Log Shooting (pid 0x59e): 0x02CF1443 (APP), 0x02CF1444 (MR)
      - Stock A7 IV (col 19 SL) supports 0 (Off) and 1 (Flexible ISO) ONLY.
      - Any low byte > 1 (2 = Cine EI Quick, 3 = Cine EI, >= 4) is redirected to a private
        8-byte .bss slot (0x08F54000 for WRAPPER_RETS workers, 0x08F54008 for THREAD_RET) with
        low byte clamped to 1 (Flexible ISO), upper 7 bytes preserved, caller buffer untouched.
      - Values 0 and 1 pass through untouched.
    * Base ISO (pid 0x664): 0x02CF1449 (APP), 0x02CF144A (MR)
      - Stock A7 IV (col 19 SL) hides Base ISO (stock = 0 -> ISO 800).
      - Any non-zero low byte (e.g. 1 = 2500 High, 4 = ---) is redirected to a private 8-byte
        .bss slot (0x08F54010 for WRAPPER_RETS workers, 0x08F54018 for THREAD_RET) with low
        byte clamped to 0 (ISO 800), upper 7 bytes preserved, caller buffer untouched.
      - Value 0 passes through untouched.

  Caller verification:
    Return offset (x30 - appFw_base) must match THREAD_RET (0x0364BDEC) or one of the 5
    WRAPPER_RETS (0x0308BE94, 0x030A27A4, 0x030A3358, 0x030B7BD8, 0x030B7F4C). Unknown callers,
    NULL x2 pointers, and all other BKIDs pass through untouched.
"""
from __future__ import annotations

import hashlib
import json
import struct
import sys
from pathlib import Path

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
from elftools.elf.elffile import ELFFile

A7IV_SHA = "1e1b9202eaa69198f20df03dbfdab2f103b206cc4ebcd2e7bd817e6a710018a2"
NAME = "bkclamp3_a7iv_v1"
RX_END = 0x050BBA57

STUB = 0x01716A40
STUB_PAGE = 0x05A57000
STUB_GOT = 0x05A57E60
GOT_LO12 = STUB_GOT - STUB_PAGE  # 0xE60

THREAD_COPY = 0x0364BDC8
THREAD_TAIL = 0x0364BDD4
THREAD_CALL = 0x0364BDE8
THREAD_RET = 0x0364BDEC
WRAPPER = 0x0364BE28
WRAPPER_TAIL = 0x0364BE34
WRAPPER_RETS = (
    0x0308BE94,
    0x030A27A4,
    0x030A3358,
    0x030B7BD8,
    0x030B7F4C,
)
DIRECT_SITES = (
    0x0364BF90, 0x0364C0D4, 0x0364C0E8, 0x0364C144, 0x0364C1A0,
    0x0364C5D4, 0x0364C694, 0x0364CD94, 0x0364CDA8, 0x0364CDBC,
    0x0364CE04, 0x0364CE18, 0x0364DA90, 0x0364DDB8,
)

BKID_LOG_APP = 0x02CF1443
BKID_LOG_MR = 0x02CF1444
BKID_ISO_APP = 0x02CF1449
BKID_ISO_MR = 0x02CF144A

SLOT_PAGE = 0x08F54000
SLOT_LOG_WRK = 0x000  # 0x08f54000
SLOT_LOG_THR = 0x008  # 0x08f54008
SLOT_ISO_WRK = 0x010  # 0x08f54010
SLOT_ISO_THR = 0x018  # 0x08f54018

TAKEN = {
    "pr-xml3x2": (0x0006E1C0, 0x0006E220),
    "camid_cave": (0x016D2820, 0x016D2940),
    "shutterangle3_cave": (0x016D3000, 0x016D3C00),
    "cineei2_cave": (0x016EB3C0, 0x016EB600),
}
CAVE_START = 0x016EC020
CAVE_SIZE = 288  # 72 instructions = 12 * 24-byte .rela.dyn records = 18 * 16-byte units


def u32(z: bytes, a: int) -> int:
    return struct.unpack_from("<I", z, a)[0]


def adrp(rd: int, pc: int, page: int) -> int:
    assert page % 0x1000 == 0
    imm = (page >> 12) - (pc >> 12)
    assert -(1 << 20) <= imm < (1 << 20)
    return 0x90000000 | ((imm & 3) << 29) | (((imm >> 2) & 0x7FFFF) << 5) | rd


def adr(rd: int, pc: int, to: int) -> int:
    d = to - pc
    assert -(1 << 20) <= d < (1 << 20)
    return 0x10000000 | ((d & 3) << 29) | (((d >> 2) & 0x7FFFF) << 5) | rd


def b(pc: int, to: int) -> int:
    d = (to - pc) // 4
    assert (to - pc) % 4 == 0 and -(1 << 25) <= d < (1 << 25)
    return 0x14000000 | (d & 0x3FFFFFF)


def bcond(pc: int, to: int, cond: int) -> int:
    d = (to - pc) // 4
    assert (to - pc) % 4 == 0 and -(1 << 18) <= d < (1 << 18)
    return 0x54000000 | ((d & 0x7FFFF) << 5) | cond


def cbz(rt: int, pc: int, to: int) -> int:
    d = (to - pc) // 4
    assert (to - pc) % 4 == 0 and -(1 << 18) <= d < (1 << 18)
    return 0xB4000000 | ((d & 0x7FFFF) << 5) | rt


def cbz_w(rt: int, pc: int, to: int) -> int:
    d = (to - pc) // 4
    assert (to - pc) % 4 == 0 and -(1 << 18) <= d < (1 << 18)
    return 0x34000000 | ((d & 0x7FFFF) << 5) | rt


def movz_w(rd: int, imm: int) -> int:
    assert 0 <= imm < 0x10000
    return 0x52800000 | (imm << 5) | rd


def movk_w16(rd: int, imm: int) -> int:
    assert 0 <= imm < 0x10000
    return 0x72A00000 | (imm << 5) | rd


def add_x(rd: int, rn: int, imm: int) -> int:
    assert 0 <= imm < 0x1000
    return 0x91000000 | (imm << 10) | (rn << 5) | rd


def ldr_x(rt: int, rn: int, off: int = 0) -> int:
    assert off % 8 == 0 and 0 <= off < 0x8000
    return 0xF9400000 | ((off // 8) << 10) | (rn << 5) | rt


def str_x(rt: int, rn: int, off: int = 0) -> int:
    assert off % 8 == 0 and 0 <= off < 0x8000
    return 0xF9000000 | ((off // 8) << 10) | (rn << 5) | rt


CC_EQ, CC_NE, CC_HS, CC_HI, CC_LS = 0, 1, 2, 8, 9


def island_bkclamp3(base: int) -> list[int]:
    """Assemble the Backup_write@PLT clamp island.

    x14 = low byte / scratch / ret_off, x15 = BKID / base, x16 = slot / STUB_PAGE, x17 = const.
    """
    w: list[int] = []
    fix: dict[int, tuple[str, int | None, int | None, bool]] = {}
    lab: dict[str, int] = {}
    pc = lambda: base + 4 * len(w)

    def br(name: str, cond: int | None = None, rt: int | None = None, is_w: bool = False) -> None:
        fix[len(w)] = (name, cond, rt, is_w)
        w.append(0)

    # 1. Quick null pointer guard: cbz x2, END
    br("END", rt=2)

    # 2. Match BKID in w1:
    #    Log Shooting {0x02CF1443, 0x02CF1444} -> w16 = 1 if clamped
    #    Base ISO     {0x02CF1449, 0x02CF144A} -> w16 = 0 if clamped
    w.append(movz_w(15, BKID_LOG_APP & 0xFFFF))
    w.append(movk_w16(15, BKID_LOG_APP >> 16))
    w.append(0x4B0F002E)                                  # sub w14, w1, w15
    w.append(0x710005DF)                                  # cmp w14, #1
    br("CHK_ISO", CC_HI)                                  # b.hi CHK_ISO (if not 0x1443/0x1444)

    # Log Shooting: clamp only if low byte (*x2) > 1
    w.append(0x3940004E)                                  # ldrb w14, [x2]
    w.append(0x710005DF)                                  # cmp w14, #1
    br("END", CC_LS)                                      # b.ls END (0 and 1 pass through)
    w.append(movz_w(17, 1))                               # w17 = clamp byte (1)
    w.append(movz_w(16, SLOT_LOG_WRK))                    # x16 = slot base offset (0x000)
    br("CHK_CALLER")

    lab["CHK_ISO"] = len(w)
    w.append(0x710019DF)                                  # cmp w14, #6 (0x1449 - 0x1443)
    br("CHK_ISO_B", CC_EQ)
    w.append(0x71001DDF)                                  # cmp w14, #7 (0x144A - 0x1443)
    br("END", CC_NE)
    lab["CHK_ISO_B"] = len(w)
    w.append(0x3940004E)                                  # ldrb w14, [x2]
    br("END", rt=14, is_w=True)                           # cbz w14, END (0 passes through)
    w.append(movz_w(17, 0))                               # w17 = clamp byte (0)
    w.append(movz_w(16, SLOT_ISO_WRK))                    # x16 = slot base offset (0x010)

    # 3. Verify caller return address (x30 - lib_base) matches THREAD_RET or one of 5 WRAPPER_RETS
    lab["CHK_CALLER"] = len(w)
    link = pc()
    w.append(adr(15, link, link))                         # adr x15, .
    w.append(movz_w(14, link & 0xFFFF))
    w.append(movk_w16(14, link >> 16))
    w.append(0xCB0E01EF)                                  # sub x15, x15, x14 -> appFw.so lo
    w.append(0xCB0F03CE)                                  # sub x14, x30, x15 -> return offset

    for ret_va in WRAPPER_RETS:
        w.append(movz_w(15, ret_va & 0xFFFF))
        w.append(movk_w16(15, ret_va >> 16))
        w.append(0xEB0F01DF)                              # cmp x14, x15
        br("DO_CLAMP", CC_EQ)                             # keeps x16 = +0x000 / +0x010 (WRK slot)

    w.append(movz_w(15, THREAD_RET & 0xFFFF))
    w.append(movk_w16(15, THREAD_RET >> 16))
    w.append(0xEB0F01DF)                                  # cmp x14, x15
    br("END", CC_NE)
    w.append(add_x(16, 16, 8))                            # thread slot = WRK slot + 8

    # 4. Copy *x2 preserving upper 7 bytes, replace low byte with w17 (0 or 1), redirect x2
    lab["DO_CLAMP"] = len(w)
    w.append(adrp(15, pc(), SLOT_PAGE))                   # x15 = SLOT_PAGE
    w.append(0x8B1001F0)                                  # add x16, x15, x16 -> private .bss slot
    w.append(ldr_x(14, 2, 0))                             # ldr x14, [x2]
    w.append(0xD348FC00 | (14 << 5) | 14)                 # lsr x14, x14, #8
    w.append(0xD378DC00 | (14 << 5) | 14)                 # lsl x14, x14, #8
    w.append(0xAA1101CE)                                  # orr x14, x14, x17
    w.append(str_x(14, 16, 0))                            # str x14, [x16]
    w.append(0xAA1003E2)                                  # mov x2, x16

    lab["END"] = len(w)
    w.append(adrp(16, pc(), STUB_PAGE))                   # replay replaced STUB[0]
    w.append(b(pc(), STUB + 4))                           # resume STUB + 4

    for k, (name, cond, rt, is_w) in fix.items():
        to = base + 4 * lab[name]
        if rt is not None:
            w[k] = cbz_w(rt, base + 4 * k, to) if is_w else cbz(rt, base + 4 * k, to)
        elif cond is None:
            w[k] = b(base + 4 * k, to)
        else:
            w[k] = bcond(base + 4 * k, to, cond)

    assert len(w) * 4 <= CAVE_SIZE, f"{len(w) * 4} > {CAVE_SIZE}"
    return w


def rela_info(z: bytes):
    shoff = struct.unpack_from("<Q", z, 0x28)[0]
    es, n, si = struct.unpack_from("<HHH", z, 0x3A)
    secs = [struct.unpack_from("<IIQQQQIIQQ", z, shoff + i * es) for i in range(n)]
    def nm(s):
        end = z.find(b"\x00", secs[si][4] + s, secs[si][4] + s + 128)
        return z[secs[si][4] + s:end].decode()
    return {nm(s[0]): s for s in secs}


def check_funnel(z: bytes) -> None:
    W = lambda a: u32(z, a)
    assert W(STUB) == adrp(16, STUB, STUB_PAGE)
    assert W(STUB + 4) == (0xF9400000 | ((GOT_LO12 // 8) << 10) | (16 << 5) | 17)
    assert W(STUB + 8) == (0x91000000 | (GOT_LO12 << 10) | (16 << 5) | 16)
    assert W(STUB + 12) == 0xD61F0220

    secs = rela_info(z)
    dsym, dstr = secs[".dynsym"], secs[".dynstr"]
    slot_sym = None
    for rn in (".rela.plt", ".rela.dyn"):
        if rn not in secs:
            continue
        r = secs[rn]
        for k in range(r[5] // 24):
            off, info, _ = struct.unpack_from("<QQq", z, r[4] + 24 * k)
            if off == STUB_GOT and (info & 0xFFFFFFFF) in (0x402, 0x401):
                p = dstr[4] + struct.unpack_from("<I", z, dsym[4] + (info >> 32) * 24)[0]
                end = z.find(b"\x00", p, p + 128)
                slot_sym = z[p:end].decode()
    assert slot_sym == "Backup_write", f"GOT slot {STUB_GOT:#x} resolves to {slot_sym!r}"

    text = secs[".text"]
    calls, tails, wcalls = [], [], []
    for off in range(text[3], text[3] + text[5], 4):
        w = W(off)
        if w >> 26 in (0b100101, 0b000101):
            tgt = off + ((((w & 0x3FFFFFF) ^ 0x2000000) - 0x2000000) * 4)
            if tgt == STUB:
                (calls if w >> 26 == 0b100101 else tails).append(off)
            elif tgt == WRAPPER and w >> 26 == 0b100101:
                wcalls.append(off)
    assert calls == sorted((THREAD_CALL,) + DIRECT_SITES), [hex(x) for x in calls]
    assert tails == [WRAPPER_TAIL], [hex(x) for x in tails]
    assert wcalls == sorted(r - 4 for r in WRAPPER_RETS), [hex(x) for x in wcalls]

    for site in DIRECT_SITES:
        vals = {}
        for k in range(20, 0, -1):
            w = W(site - 4 * k)
            if (w & 0xFF800000) == 0x52800000:
                reg, hw = w & 31, (w >> 21) & 3
                vals[reg] = ((w >> 5) & 0xFFFF) << (16 * hw)
            elif (w & 0xFF800000) == 0x72800000:
                reg, hw = w & 31, (w >> 21) & 3
                vals[reg] = vals.get(reg, 0) | (((w >> 5) & 0xFFFF) << (16 * hw))
        assert vals.get(1) not in (BKID_LOG_APP, BKID_LOG_MR, BKID_ISO_APP, BKID_ISO_MR), f"direct {site:#x}"


def main(appfw_path: str, out_dir: str) -> None:
    z = Path(appfw_path).read_bytes()
    sha = hashlib.sha256(z).hexdigest()
    assert sha == A7IV_SHA, f"expected A7 IV 6.02 appFw.so ({A7IV_SHA}), got {sha}"
    check_funnel(z)

    secs = rela_info(z)
    rela = secs[".rela.dyn"]
    assert rela[3] <= CAVE_START and CAVE_START + CAVE_SIZE <= rela[3] + rela[5]
    assert (CAVE_START - rela[3]) % 24 == 0 and CAVE_SIZE % 24 == 0 and CAVE_SIZE % 16 == 0
    for k in range(CAVE_SIZE // 24):
        _, info, add = struct.unpack_from("<QQq", z, CAVE_START + 24 * k)
        assert (info & 0xFFFFFFFF) == 0x101 and add == 0, f"bad .rela.dyn record at {CAVE_START + 24 * k:#x}"
    for tn, (tl, th) in TAKEN.items():
        assert not (CAVE_START < th and tl < CAVE_START + CAVE_SIZE), f"overlaps {tn}"

    words = island_bkclamp3(CAVE_START)
    old_cave = z[CAVE_START:CAVE_START + CAVE_SIZE]
    new_cave = bytearray(old_cave)
    for i, w in enumerate(words):
        new_cave[4 * i:4 * i + 4] = struct.pack("<I", w)

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    dis = list(md.disasm(bytes(new_cave[:4 * len(words)]), CAVE_START))
    assert len(dis) == len(words)
    assert dis[-2].mnemonic == "adrp" and dis[-2].op_str == f"x16, #0x{STUB_PAGE:x}"
    assert dis[-1].mnemonic == "b" and dis[-1].op_str == f"#0x{STUB + 4:x}"
    assert not any(d.mnemonic in ("bl", "blr", "br", "ret", "svc", "msr", "mrs", "stp", "ldp") for d in dis)

    sites, patches = [], []
    for o in range(0, CAVE_SIZE, 16):
        n = min(16, CAVE_SIZE - o)
        s, cn = old_cave[o:o + n], bytes(new_cave[o:o + n])
        if s != cn:
            sites.append((CAVE_START + o, n, 1, s, cn))
            patches.append(dict(
                binary="appFw.so", kind="S-cave", file_off=hex(CAVE_START + o), va=hex(CAVE_START + o),
                old=s.hex(), new=cn.hex(), code=True, note="bkclamp3 chunk (dead .rela.dyn ABS64 records)",
            ))

    hook_new = struct.pack("<I", b(STUB, CAVE_START))
    hook_old = z[STUB:STUB + 4]
    sites.append((STUB, 4, 1, hook_old, hook_new))
    patches.append(dict(
        binary="appFw.so", kind="S-hook", file_off=hex(STUB), va=hex(STUB),
        old=hook_old.hex(), new=hook_new.hex(), code=True, note="hook_bkclamp3_backup_write_stub",
    ))

    guards = [
        (0, 16, 0, z[0:16], b""),
        (STUB + 4, 12, 0, z[STUB + 4:STUB + 16], b""),
        (THREAD_CALL - 8, 16, 0, z[THREAD_CALL - 8:THREAD_CALL + 8], b""),
        (WRAPPER, 16, 0, z[WRAPPER:WRAPPER + 16], b""),
    ] + [(r - 8, 16, 0, z[r - 8:r + 8], b"") for r in WRAPPER_RETS]
    # Include untouched dead cave tail as guard if any padding words remain
    used_bytes = len(words) * 4
    pad_off = ((used_bytes + 15) // 16) * 16
    for o in range(pad_off, CAVE_SIZE, 16):
        n = min(16, CAVE_SIZE - o)
        guards.append((CAVE_START + o, n, 0, old_cave[o:o + n], b""))

    entries = guards + sites
    hx = lambda bs: ", ".join("0x%02x" % x for x in bs) + (", " if bs else "")
    hdr = [
        f"/* AUTO-GENERATED by gen_bkw3_a7iv.py from A7 IV 6.02 appFw.so ({sha[:12]}) — DO NOT EDIT. */",
        f'#define PB_DESIGN "{NAME}"',
        '#define PB_LIB "appFw.so"',
        f"#define PB_N_S0 {len(entries)}u",
        f"#define PB_RX_END 0x{RX_END:08x}u",
        "",
        "static const struct pb_site pb_s0[PB_N_S0] = {",
    ]
    for off, ln, kind, st_b, ch_b in entries:
        st_pad = hx(st_b.ljust(16, b"\x00"))
        ch_pad = hx(ch_b.ljust(16, b"\x00"))
        hdr.append(
            f"    {{ 0x{off:08x}u, {ln}u, {kind}u, {{ {st_pad} }}, {{ {ch_pad} }} }},"
        )
    hdr.append("};")
    hdr.append("")

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / f"expected_pb_{NAME}.h").write_text("\n".join(hdr), encoding="utf8")

    des = {
        "design": NAME,
        "build": "a7iv_602",
        "camera": "A7 IV (ILCE-7M4), firmware 6.02",
        "title": "Backup_write clamp for Log Shooting (0x02cf1443/4 >1->1) and Base ISO (0x02cf1449/a !=0->0) (OFFLINE-EMULATED ONLY — not yet tested on physical hardware)",
        "source": "ported from bkclamp3_c2_v1 / bkclamp3_a6700_v1, expanded for A7 IV Log Shooting + Base ISO BKIDs",
        "artifact_sha256": {"appFw.so": sha},
        "hooks": [hex(STUB)],
        "window": [hex(CAVE_START), hex(CAVE_START + CAVE_SIZE)],
        "bkids": [hex(BKID_LOG_APP), hex(BKID_LOG_MR), hex(BKID_ISO_APP), hex(BKID_ISO_MR)],
        "callers": [hex(r) for r in WRAPPER_RETS] + [hex(THREAD_RET)],
        "slots": [hex(SLOT_PAGE + SLOT_LOG_WRK), hex(SLOT_PAGE + SLOT_LOG_THR),
                  hex(SLOT_PAGE + SLOT_ISO_WRK), hex(SLOT_PAGE + SLOT_ISO_THR)],
        "patches": patches,
    }
    (out / f"{NAME}.json").write_text(json.dumps(des, indent=1) + "\n", encoding="utf8")
    print(f"generated {NAME}: {len(words)} insns ({len(words)*4}B) at {CAVE_START:#x}, {len(sites)} sites, {len(guards)} guards")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(f"usage: {sys.argv[0]} APPFW OUT_DIR")
    main(sys.argv[1], sys.argv[2])
