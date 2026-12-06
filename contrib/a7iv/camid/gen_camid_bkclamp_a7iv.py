"""Design camid_bkclamp_a7iv_v1 (A7 IV / ILCE-7M4 6.02, offline-emulated only, NOT YET RUN ON PHYSICAL HARDWARE):
Backup-only clamp for Cam ID + Reel# persistence safety.

  python gen_camid_bkclamp_a7iv.py A7IV_APPFW [OUT_DIR]

Hooks appFw.so's Backup_write PLT stub (0x1716a40) via RX cave 0x016d2820..0x016d2940 (12 dead .rela.dyn ABS64
records, strictly disjoint from all other caves including shutterangle3 0x016d3000..0x016d3a34) and uses
private 8-byte .bss slots 0x08f51000 (WRAPPER daemon callers) and 0x08f51008 (THREAD_RET 0x364bdec),
strictly disjoint from shutterangle3 (0x08f50000).

When Backup_write is called with x2 != NULL from one of the known Backup callers:
  * BKID 0x02cf1be3 (BKID_APP_UPDATE_REQUIRED_XAVCS_FILE_NAME_REEL_NUMBER):
    if low byte < 2 (0x00 UNSETTLED or 0x01 RUNNING), copy 8-byte payload into the private slot with low byte = 2 (OFF)
    and point x2 at the slot; values >= 2 (0x02 OFF, 0x03 ON) pass unchanged.
  * BKID 0x02cf0240 (BKID_APP_SETTING_XAVCS_AUTO_NAMING):
    if low byte != 0 (0x01 REEL, etc.), copy 8-byte payload into the private slot with low byte = 0 (STANDARD)
    and point x2 at the slot; value 0 passes unchanged.

The original RAM buffer pointed to by x2 is NEVER written (exactly one `str` instruction in the island, into [x17]).
Other BKIDs, other callers, and NULL payloads pass unchanged.
"""
from __future__ import annotations

import hashlib
import json
import struct
import sys
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

A7IV_SHA = "1e1b9202eaa69198f20df03dbfdab2f103b206cc4ebcd2e7bd817e6a710018a2"
STUB = 0x1716A40
STUB_GOT = 0x5A57E60
STUB_PAGE = 0x5A57000
GOT_LO12 = 0xE60

THREAD_COPY = 0x364BD9C
THREAD_TAIL = 0x364BDD8
THREAD_CALL = 0x364BDE8
THREAD_RET = 0x364BDEC
WRAPPER = 0x364BE28
WRAPPER_TAIL = 0x364BE34
WRAPPER_RETS = (
    0x30B7F4C,
    0x308BE94,
    0x30A27A4,
    0x30A3358,
    0x30B7BD8,
)
DIRECT_SITES = (
    0x364BF90, 0x364C0D4, 0x364C0E8, 0x364C144, 0x364C1A0,
    0x364C5D4, 0x364C694, 0x364CD94, 0x364CDA8, 0x364CDBC,
    0x364CE04, 0x364CE18, 0x364DA90, 0x364DDB8,
)

BKID_REEL = 0x02CF1BE3
BKID_NAMING = 0x02CF0240

PAGE = 0x08F51000
SLOT_A, SLOT_B = 0x000, 0x008  # shutterangle3 uses 0x08f50000

TAKEN = {
    "shutterangle3": (0x016D3000, 0x016D3C00),
}

CAVE_START = 0x016D2820
CAVE_SIZE = 288  # 12 * 24-byte dead .rela.dyn ABS64 records (72 insn cap; island is 59 insns = 236B)


def u32(z: bytes, a: int) -> int:
    return struct.unpack_from("<I", z, a)[0]


def hx(b: bytes) -> str:
    return ", ".join(f"0x{x:02x}" for x in b)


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


def movz_w(rd: int, imm: int) -> int:
    assert 0 <= imm < 0x10000
    return 0x52800000 | (imm << 5) | rd


def movk_w16(rd: int, imm: int) -> int:
    assert 0 <= imm < 0x10000
    return 0x72A00000 | (imm << 5) | rd


def island_camid_bkclamp(base: int) -> list[int]:
    CC_EQ, CC_NE, CC_HS = 0, 1, 2
    w: list[int] = []
    fix: list[tuple[int, str, int | None, int | None]] = []
    lab: dict[str, int] = {}

    def pc() -> int:
        return base + 4 * len(w)

    def br(name: str, cond: int | None, rt: int | None = None) -> None:
        fix.append((len(w), name, cond, rt))
        w.append(0)

    # Guard NULL x2 first
    br("END", None, 2)                                            # cbz x2, END

    # Branch 1: w1 == BKID_REEL -> if low byte < 2, clamp to 2 (OFF)
    w.append(movz_w(15, BKID_REEL & 0xFFFF))
    w.append(movk_w16(15, BKID_REEL >> 16))
    w.append(0x6B00001F | (15 << 16) | (1 << 5))                  # cmp w1, w15
    br("CHECK_NAMING", CC_NE)                                     # b.ne CHECK_NAMING
    w.append(0x39400000 | (2 << 5) | 14)                          # ldrb w14, [x2]
    w.append(0x71000800 | (14 << 5) | 31)                         # cmp w14, #2
    br("END", CC_HS)                                              # b.hs END (2=OFF, 3=ON unchanged)
    w.append(movz_w(16, 2))                                       # mov w16, #2
    br("CHECK_CALLER", None)                                      # b CHECK_CALLER

    # Branch 2: w1 == BKID_NAMING -> if low byte != 0, clamp to 0 (STANDARD)
    lab["CHECK_NAMING"] = len(w)
    w.append(movz_w(15, BKID_NAMING & 0xFFFF))
    w.append(movk_w16(15, BKID_NAMING >> 16))
    w.append(0x6B00001F | (15 << 16) | (1 << 5))                  # cmp w1, w15
    br("END", CC_NE)                                              # b.ne END
    w.append(0x39400000 | (2 << 5) | 14)                          # ldrb w14, [x2]
    br("END", None, 14)                                           # cbz w14, END (0=STANDARD unchanged)
    w.append(movz_w(16, 0))                                       # mov w16, #0

    # Caller offset verification using adr x15, .
    lab["CHECK_CALLER"] = len(w)
    link = base + 4 * len(w)
    w.append(adr(15, pc(), pc()))                                 # adr x15, .
    w.append(movz_w(17, link & 0xFFFF))
    w.append(movk_w16(17, link >> 16))
    w.append(0xCB000000 | (17 << 16) | (15 << 5) | 15)            # sub x15, x15, x17  (x15 = appFw base)
    w.append(0xCB000000 | (15 << 16) | (30 << 5) | 14)            # sub x14, x30, x15  (x14 = ret_off)
    for wret in WRAPPER_RETS:
        w.append(movz_w(17, wret & 0xFFFF))
        w.append(movk_w16(17, wret >> 16))
        w.append(0xEB00001F | (17 << 16) | (14 << 5))             # cmp x14, x17
        br("SLOTA", CC_EQ)
    w.append(movz_w(17, THREAD_RET & 0xFFFF))
    w.append(movk_w16(17, THREAD_RET >> 16))
    w.append(0xEB00001F | (17 << 16) | (14 << 5))                 # cmp x14, x17
    br("END", CC_NE)
    w.append(adrp(17, pc(), PAGE))                                # adrp x17, 0x08f51000
    w.append(0x91000000 | (SLOT_B << 10) | (17 << 5) | 17)        # add x17, x17, #0x008 (slot B)
    br("COPY", None)

    lab["SLOTA"] = len(w)
    w.append(adrp(17, pc(), PAGE))                                # adrp x17, 0x08f51000
    w.append(0x91000000 | (SLOT_A << 10) | (17 << 5) | 17)        # add x17, x17, #0x000 (slot A)

    # Copy 8 bytes into private slot [x17] with clamped low byte (x16), pass x2 = x17
    lab["COPY"] = len(w)
    w.append(0xF9400000 | (2 << 5) | 14)                          # ldr x14, [x2]
    w.append(0xD340FC00 | (8 << 16) | (14 << 5) | 14)             # lsr x14, x14, #8
    w.append(0xD3400000 | (56 << 16) | (55 << 10) | (14 << 5) | 14)  # lsl x14, x14, #8
    w.append(0xAA000000 | (16 << 16) | (14 << 5) | 14)            # orr x14, x14, x16
    w.append(0xF9000000 | (17 << 5) | 14)                         # str x14, [x17]
    w.append(0xAA1103E2)                                          # mov x2, x17

    lab["END"] = len(w)
    w.append(adrp(16, pc(), STUB_PAGE))                           # adrp x16, 0x5a57000
    w.append(b(pc(), STUB + 4))                                   # b 0x1716a44

    for k, name, cond, rt in fix:
        to = base + 4 * lab[name]
        if cond is None and rt is not None:
            w[k] = cbz(rt, base + 4 * k, to)
        elif cond is None:
            w[k] = b(base + 4 * k, to)
        else:
            w[k] = bcond(base + 4 * k, to, cond)
    assert len(w) == 59
    return w


WANT = [
    "cbz",
    "mov", "movk", "cmp", "b.ne", "ldrb", "cmp", "b.hs", "mov", "b",
    "mov", "movk", "cmp", "b.ne", "ldrb", "cbz", "mov",
    "adr", "mov", "movk", "sub", "sub",
] + ["mov", "movk", "cmp", "b.eq"] * len(WRAPPER_RETS) + [
    "mov", "movk", "cmp", "b.ne",
    "adrp", "add", "b",
    "adrp", "add",
    "ldr", "lsr", "lsl", "orr", "str", "mov",
    "adrp", "b",
]


def rela_info(z: bytes):
    shoff = struct.unpack_from("<Q", z, 0x28)[0]
    es, n, si = struct.unpack_from("<HHH", z, 0x3A)
    secs = [struct.unpack_from("<IIQQQQIIQQ", z, shoff + i * es) for i in range(n)]
    nm = lambda s: z[secs[si][4] + s:z.index(b"\0", secs[si][4] + s)].decode()
    return [s for s in secs if nm(s[0]) == ".rela.dyn"][0]


def check_funnel(z: bytes) -> tuple[int, int, int]:
    W = lambda a: u32(z, a)
    assert W(STUB) == adrp(16, STUB, STUB_PAGE)
    assert (
        W(STUB + 4) == 0xF9400000 | ((GOT_LO12 // 8) << 10) | (16 << 5) | 17
        and W(STUB + 8) == 0x91000000 | (GOT_LO12 << 10) | (16 << 5) | 16
        and W(STUB + 12) == 0xD61F0220
    )
    shoff = struct.unpack_from("<Q", z, 0x28)[0]
    es, n, si = struct.unpack_from("<HHH", z, 0x3A)
    secs = [struct.unpack_from("<IIQQQQIIQQ", z, shoff + i * es) for i in range(n)]
    nm = lambda s: z[secs[si][4] + s:z.index(b"\0", secs[si][4] + s)].decode()
    by = {nm(s[0]): s for s in secs}
    dsym, dstr = by[".dynsym"], by[".dynstr"]
    slot_sym = None
    for rn in (".rela.plt", ".rela.dyn"):
        r = by[rn]
        for k in range(r[5] // 24):
            off, info, _ = struct.unpack_from("<QQq", z, r[4] + 24 * k)
            if off == STUB_GOT and (info & 0xFFFFFFFF) in (0x402, 0x401):
                p = dstr[4] + struct.unpack_from("<I", z, dsym[4] + (info >> 32) * 24)[0]
                slot_sym = z[p:z.index(b"\0", p)].decode()
    assert slot_sym == "Backup_write", f"GOT slot {STUB_GOT:#x} resolves to {slot_sym!r}"
    text = by[".text"]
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
    assert [W(WRAPPER + 4 * k) for k in range(4)] == [0xAA0103E2, 0x2A0003E1, 0x53107C00, b(WRAPPER_TAIL, STUB)]
    tail = [W(THREAD_TAIL + 4 * k) for k in range(5)]
    assert tail == [0x910143A2, 0xB85E0C41, 0x91002042, 0x53107C20, b(THREAD_CALL, STUB) | 0x80000000]
    assert (W(THREAD_COPY), W(THREAD_COPY + 4), W(THREAD_COPY + 8)) == (0xA9401424, 0xD1004042, 0xA90317A4)
    return len(calls), len(tails), len(wcalls)


def build(z: bytes, hdr_dir: Path, design_dir: Path) -> None:
    name = "camid_bkclamp_a7iv_v1"
    cave = CAVE_START
    size = CAVE_SIZE
    rela = rela_info(z)
    assert rela[3] <= cave and cave + size <= rela[3] + rela[5]
    assert (cave - rela[3]) % 24 == 0 and size % 24 == 0
    assert all(u32(z, cave + 8 + 24 * k) == 0x101 for k in range(size // 24))
    for tn, (tl, th) in TAKEN.items():
        assert not (cave < th and tl < cave + size), f"cave {cave:#x}..{cave+size:#x} overlaps {tn}"

    words = island_camid_bkclamp(cave)
    assert len(words) * 4 <= size
    old = z[cave:cave + size]
    area = bytearray(old)
    for i, x in enumerate(words):
        area[4 * i:4 * i + 4] = struct.pack("<I", x)

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    dis = list(md.disasm(bytes(area[:4 * len(words)]), cave))
    assert [d.mnemonic for d in dis] == WANT, [d.mnemonic for d in dis]
    assert dis[-1].op_str == f"#0x{STUB + 4:x}"
    assert dis[-2].op_str == f"x16, #0x{STUB_PAGE:x}"
    stores = [d for d in dis if d.mnemonic == "str"]
    assert len(stores) == 1 and stores[0].op_str == "x14, [x17]", [s.op_str for s in stores]
    assert not any(d.mnemonic.startswith("st") and "[x2]" in d.op_str for d in dis)
    for d in dis:
        if d.mnemonic not in ("str", "b", "b.hs", "b.eq", "b.ne", "cbz", "cmp"):
            allowed = ("x14", "w14", "x15", "w15", "x16", "w16", "x17", "w17")
            if d.mnemonic == "mov" and d.op_str == "x2, x17":
                pass
            else:
                assert d.op_str.split(",")[0].strip() in allowed, f"{d.address:#x} {d.mnemonic} {d.op_str}"
        assert d.mnemonic not in ("bl", "blr", "br", "ret", "svc", "msr", "mrs", "stp", "ldp")
        if d.mnemonic in ("str", "ldr", "ldrb"):
            assert "sp" not in d.op_str

    ram = (PAGE + SLOT_A, PAGE + SLOT_B + 8)
    assert ram == (0x08F51000, 0x08F51010)

    sites, patches = [], []
    for o in range(0, size, 16):
        n = min(16, size - o)
        s, cn = old[o:o + n], bytes(area[o:o + n])
        sites.append((cave + o, n, 1 if s != cn else 0, s, cn if s != cn else b""))
        if s != cn:
            patches.append(dict(
                binary="appFw.so", kind="S-cave", file_off=hex(cave + o), va=hex(cave + o),
                old=s.hex(), new=cn.hex(), code=True, note="camid_bkclamp chunk (dead .rela.dyn ABS64 records)",
            ))
    hook_new = b(STUB, cave)
    so, sn = z[STUB:STUB + 4], struct.pack("<I", hook_new)
    sites.append((STUB, 4, 1, so, sn))
    patches.append(dict(
        binary="appFw.so", kind="S-hook", file_off=hex(STUB), va=hex(STUB),
        old=so.hex(), new=sn.hex(), code=True, note="hook_camid_bkclamp_backup_write_stub",
    ))

    guards = [
        (0, 16, 0, z[0:16], b""),
        (STUB + 4, 12, 0, z[STUB + 4:STUB + 16], b""),
        (STUB + 16, 16, 0, z[STUB + 16:STUB + 32], b""),
        (THREAD_TAIL, 16, 0, z[THREAD_TAIL:THREAD_TAIL + 16], b""),
        (THREAD_CALL, 4, 0, z[THREAD_CALL:THREAD_CALL + 4], b""),
        (WRAPPER, 16, 0, z[WRAPPER:WRAPPER + 16], b""),
    ]
    for gva, gn, _, _, _ in guards:
        assert not (gva <= STUB < gva + gn)

    allsites = guards + sites
    assert len(allsites) <= 256

    h = [
        f"/* Generated by gen_camid_bkclamp_a7iv.py {name}, every byte checked against appFw.so {A7IV_SHA[:16]}... (A7 IV, 6.02). Do not edit. */",
        "/* kind 1: a site of the design; kind 0: a guard, bytes that must be as in the file. Guards first, chunks, the hook last. */",
        f'#define PB_DESIGN "{name}"',
        '#define PB_LIB "appFw.so"',
        f"#define PB_N_S0 {len(allsites)}",
        "#define PB_N_DS 0",
        "#define PB_N_PTR 0",
        "#define PB_N_TREE 0",
        "#define PB_MAX 256",
        f"static const struct pb_site pb_s0[{len(allsites)}] = {{",
    ]
    h += [f"    {{ 0x{v:x}, {n}, {k}, {{ {hx(s)} }}, {{ {hx(cn)} }} }}," for v, n, k, s, cn in allsites]
    h += [
        "};",
        "static const struct pb_site pb_ds[1] = { { 0, 0, 0, { 0 }, { 0 } } };",
        "static const volatile u32 pb_ds_foff[1] = { 0 };",
        "static const struct pb_ptr pb_ptr[1] = { { 0, 0, 0, 0 } };",
        "static const volatile struct pb_treev pb_trees[1] = { { 0, 0, 0, 0 } };",
        "#define PB_BLOCK_BYTES 8UL",
        "static const u8 pb_block[8] = { 0 };",
    ]
    hdr_dir.mkdir(parents=True, exist_ok=True)
    design_dir.mkdir(parents=True, exist_ok=True)
    (hdr_dir / f"expected_pb_{name}.h").write_text("\n".join(h) + "\n", encoding="ascii")

    des = {
        "design": name,
        "build": "a7iv_602",
        "camera": "A7 IV (ILCE-7M4), firmware 6.02",
        "title": "Backup-only clamp for Cam ID + Reel# (OFFLINE-EMULATED ONLY, NOT YET RUN ON PHYSICAL HARDWARE): clamps BKID 0x02cf1be3 (0/1 -> 2 OFF) and BKID 0x02cf0240 (1+ -> 0 Standard) for all known Backup callers while leaving live RAM untouched",
        "source": "own design (ported from camid_bkclamp_s3_v1)",
        "artifact_sha256": {"appFw.so": A7IV_SHA},
        "hooks": [hex(STUB)],
        "ram": [hex(ram[0]), hex(ram[1])],
        "window": [hex(cave), hex(cave + size)],
        "bkids": [hex(BKID_REEL), hex(BKID_NAMING)],
        "callers": [hex(x) for x in WRAPPER_RETS + (THREAD_RET,)],
        "slots": [hex(PAGE + SLOT_A), hex(PAGE + SLOT_B)],
        "patches": patches,
        "not_checked": ["on a physical A7 IV camera (OFFLINE-EMULATED ONLY)"],
    }
    (design_dir / f"{name}.json").write_text(json.dumps(des, indent=1) + "\n", encoding="ascii")
    print(f"{name}: cave={cave:#x}..{cave+size:#x} ({4*len(words)}/{size}B), {len(guards)} guards + {len(sites)} chunks/hook, SLOTS={ram[0]:#x}..{ram[1]:#x}")


def main() -> int:
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    z = Path(sys.argv[1]).read_bytes()
    assert hashlib.sha256(z).hexdigest() == A7IV_SHA, "not A7 IV 6.02 appFw.so"
    calls, tails, wcalls = check_funnel(z)
    out = Path(sys.argv[2]) if len(sys.argv) > 2 else Path(__file__).resolve().parents[3] / "windows/tools/camera_tests/CT6_memory_read_check/helper"
    des = Path(__file__).resolve().parents[3] / "windows/tools/modding/designs"
    build(z, out, des)
    print(f"funnel verified: {calls} direct/thread calls, {tails} wrapper tail, {wcalls} wrapper calls")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
