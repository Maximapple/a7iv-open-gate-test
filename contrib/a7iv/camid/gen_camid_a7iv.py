"""Design camid_a7iv_v1 (ILCE-7M4 / A7 IV firmware 6.02; OFFLINE-EMULATED ONLY, NOT YET RUN ON PHYSICAL HARDWARE).

Show the hidden Camera ID, Reel Number, Camera Position and Cam ID + Reel# Settings rows of File Settings,
enable the "Cam ID + Reel#" choice of File Name Format, and skip BOTH 0x35dd = 0 (UNSETTLED) setter paths so
Movie REC lockout never triggers.

  python gen_camid_a7iv.py A7IV_APPFW AV_CAM_BIN OUT_HEADER_DIR OUT_DESIGN_DIR

Every address, offset, relocation and guard byte is re-derived and asserted against the 6.02 binaries:
  * Leaf File Settings 0x59543d8 lists 8 items (keys 0xd7..0xde); column 19 is the A7 IV,
    column 1 is the source model that shows the hidden items.
  * The 4 items Cam ID + Reel# Settings (0xda), Camera ID (0xdb), Reel Number (0xdc) and Camera Position (0xdd)
    have item+0x2c+38 == 0 (column 19) and item+0x2c+2 == 1 (column 1): 4 x u16, 0000 -> 0100 (mp_ld).
  * Choice records on A7 IV 6.02 are 0x80-byte entries in .rodata (PT_LOAD 0, va == file_off), with
    u16 class words at record + 0x44 (column 19 at record + 0x6a). 30 hidden choice records have
    col[19] == 0 and col[1] == 1: File Name Format (0xd9) rec 1 (option 709), Camera ID (0xdb) rec 0..25
    (options 713..738), and Camera Position (0xdd) rec 0..2 (options 739..741): 30 x u16, 0000 -> 0100 (mp_lm).
  * File Name Format (key 0xd9, pid 0x5c7, 5 choices) checks support table PRED_TABLE 0x562f900 + 24*0x5c7
    = 0x56383a8: { fn=0x294fe78, arr=0x4ac2218, count=5 }, arr={ 1, 0, 1, 1, 1 }. One byte at 0x4ac2219
    in .rodata (mp_lm): 00 -> 01.
  * Choice 1 of File Name Format reads its inhibit byte from 0x7feaba6 (.bss, 0x7feab90 + 0x16 via 0x1c855bc ->
    0x28f3b88): 1 byte in anonymous .bss (mp_ld kind 4): 01 -> 00.
  * Skip branches at 0x3456638 (b.ne -> b #0x3456658) and 0x345c3c0 (b.ne -> b #0x345c3ec) prevent
    property 0x35dd (BKID 0x02cf1be3) from being set to 0 (UNSETTLED).

100% volatile RAM-only (zero flash, NVRAM, or Backup writes). Offline-emulated only; not yet tested on hardware.
"""
import hashlib
import json
import struct
import sys
from pathlib import Path

A7IV_SHA = "1e1b9202eaa69198f20df03dbfdab2f103b206cc4ebcd2e7bd817e6a710018a2"
AV_SHA = "d70ea2d700bc5fb7aa1bcfdb46eb5adb45e7d8ed703f2167fb7526f89d177d3f"
FOFF = 0x10000
FIRST_LOAD_END = 0x50BBA57
DATA_VA_START = 0x50CC648
COLUMN = 19
SRC = 1

LEAF = 0x59543D8
LEAF_WORDS = 0x3A
ITEM_WORDS = 0x2C
REC_WORDS = 0x44
REC_STRIDE = 0x80
HALF = 16

ITEM_KEYS = {
    0xDA: "Cam ID + Reel# Settings",
    0xDB: "Camera ID",
    0xDC: "Reel Number",
    0xDD: "Camera Position",
}
REC_KEYS = {
    0xD9: "File Name Format",
    0xDB: "Camera ID",
    0xDD: "Camera Position",
}

PID = 0x5C7
PRED_TABLE = 0x562F900
PRED_FN = 0x294FE78
ARRAY = 0x4AC2218
ARRAY_N = 5
SITE = 0x4AC2219
STATE = 0x7FEABA6
INH_GETTER = 0x28F3B88
REC1_INH_FN = 0x1C855BC
VFN_TABLE = 0x510BFF0

AV_GUARDS = [(0x381B40, 16), (0x3838BC, 16)]
CODE_GUARDS = [(0x0, 16)]
FN_GUARD = [(PRED_FN, 16), (PRED_FN + 16, 16)]

# Prevent 0x35dd (BKID 0x02cf1be3) from being set to 0 (UNSETTLED) in the reel-scan setup handlers:
SKIP_REEL_SITES = (
    (0x3456638, bytes.fromhex("01010054"), bytes.fromhex("08000014"), "skip 0x35dd=0 UNSETTLED setter 1 (b.ne -> b #0x3456658)",
     [(0x3456628, 16), (0x345663C, 16), (0x3456C28, 4), (0x3456C40, 4)]),
    (0x345C3C0, bytes.fromhex("61010054"), bytes.fromhex("0b000014"), "skip 0x35dd=0 UNSETTLED setter 2 (b.ne -> b #0x345c3ec)",
     [(0x345C3B0, 16), (0x345C3C4, 16), (0x345CB7C, 4), (0x345CBAC, 4)]),
)
NAME = "camid_a7iv_v1"


def hx(b):
    return ", ".join("0x%02x" % x for x in b.ljust(16, b"\0"))


def parse_rela_dyn(z):
    shoff = struct.unpack_from("<Q", z, 0x28)[0]
    es, n, si = struct.unpack_from("<HHH", z, 0x3A)
    secs = [struct.unpack_from("<IIQQQQIIQQ", z, shoff + i * es) for i in range(n)]
    shstr_off = secs[si][4]
    shstr_sz = secs[si][5]
    shstr = z[shstr_off:shstr_off + shstr_sz]

    def sec_name(idx):
        end = shstr.find(b"\0", idx)
        if end < 0:
            return ""
        return shstr[idx:end].decode("ascii", "replace")

    rela = next(s for s in secs if sec_name(s[0]) == ".rela.dyn")
    rel = {}
    for o in range(rela[4], rela[4] + rela[5], 24):
        off, info, add = struct.unpack_from("<QQq", z, o)
        typ = info & 0xFFFFFFFF
        if typ:
            rel[off] = (typ, add)
    return rel


def guard_span(z, rel, lo, hi, skip):
    """Split [lo, hi) in appFw.so data segment around relocated pointers (kind 2) and write sites (skip)."""
    out = []
    pos = lo
    rels = sorted(r for r in rel if lo - 7 <= r < hi)
    for a, b in skip:
        assert all(r >= b or r + 8 <= a for r in rels), "reloc overlaps skip %#x..%#x" % (a, b)
    cuts = sorted([(a, b, "skip") for a, b in skip] + [(r, r + 8, "rel") for r in rels])
    for a, b, kind in cuts:
        if b <= lo or a >= hi:
            continue
        ca = max(a, lo)
        cb = min(b, hi)
        if pos < ca:
            p = pos
            while p < ca:
                step = min(16, ca - p)
                out.append((p, step, 0, z[p - FOFF:p - FOFF + step]))
                p += step
        if kind == "rel":
            assert a >= lo and b <= hi and rel[a][0] == 1027, "partial/non-relative reloc at %#x" % a
            add = struct.pack("<Q", rel[a][1] & 0xFFFFFFFFFFFFFFFF)
            out.append((a, 8, 2, add))
        pos = max(pos, cb)
    while pos < hi:
        step = min(16, hi - pos)
        out.append((pos, step, 0, z[pos - FOFF:pos - FOFF + step]))
        pos += step
    return out


def verify_inh_chain(z, rel, fnf_arr):
    """Assert File Name Format choice 1 inhibit function reads [0x7feab90 + 0x16] == 0x7feaba6."""
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    fn_idx = struct.unpack_from("<I", z, fnf_arr + REC_STRIDE + 0x74)[0] & 0xFFFF
    ent = VFN_TABLE + 8 * fn_idx
    assert rel.get(ent) == (1027, REC1_INH_FN), "choice 1 vfn mismatch: %s" % (rel.get(ent),)
    ins_inh = [(i.mnemonic, i.op_str) for i in md.disasm(z[REC1_INH_FN:REC1_INH_FN + 0x40], REC1_INH_FN)]
    assert any(m == "bl" and o == "#" + hex(INH_GETTER) for m, o in ins_inh), ins_inh
    assert any(m == "ldrb" and o == "w20, [x0, #0x16]" for m, o in ins_inh), ins_inh
    ins_get = [(i.mnemonic, i.op_str) for i in md.disasm(z[INH_GETTER:INH_GETTER + 0x14], INH_GETTER)]
    assert ins_get == [
        ("adrp", "x0, #0x7fcd000"),
        ("add", "x0, x0, #0xd20"),
        ("add", "x0, x0, #0x1c, lsl #12"),
        ("add", "x0, x0, #0xe70"),
        ("ret", ""),
    ], ins_get
    assert 0x7FCDD20 + 0x1CE70 + 0x16 == STATE


def main(appfw_path, av_path, hdr_dir, design_dir):
    z = Path(appfw_path).read_bytes()
    av = Path(av_path).read_bytes()
    assert hashlib.sha256(z).hexdigest() == A7IV_SHA, "not A7 IV 6.02 appFw.so"
    assert hashlib.sha256(av).hexdigest() == AV_SHA, "not A7 IV 6.02 av-cam.bin"
    rel = parse_rela_dyn(z)

    fo = lambda va: va if va < DATA_VA_START else va - FOFF
    u16 = lambda va: struct.unpack_from("<H", z, fo(va))[0]
    u32 = lambda va: struct.unpack_from("<I", z, fo(va))[0]
    u64 = lambda va: struct.unpack_from("<Q", z, fo(va))[0]

    n_items = u32(LEAF + 0x64)
    assert n_items == 8 and u16(LEAF + LEAF_WORDS + 2 * COLUMN) == 1, "Leaf 0x59543d8 is not visible File Settings (8 items)"
    items = {}
    for k in range(n_items):
        ent = LEAF + 0x70 + 16 * k
        assert (ent + 8) in rel and rel[ent + 8][0] == 1027
        items[u64(ent)] = rel[ent + 8][1]
    assert sorted(items) == list(range(0xD7, 0xDF)), [hex(k) for k in sorted(items)]

    # 1. Hidden menu items in .data.rel.ro (mp_ld)
    hidden = [k for k, p in items.items() if u16(p + ITEM_WORDS + 2 * COLUMN) == 0]
    assert sorted(hidden) == sorted(ITEM_KEYS), [hex(k) for k in hidden]
    item_sites = []
    for key in sorted(ITEM_KEYS):
        p = items[key]
        va = p + ITEM_WORDS + 2 * COLUMN
        assert u16(va) == 0 and u16(p + ITEM_WORDS + 2 * SRC) == 1
        assert all(r not in rel for r in range(va - 7, va + 2)), "reloc overlaps item site %#x" % va
        item_sites.append((va, "item %#x %s" % (key, ITEM_KEYS[key])))

    # 2. Hidden choice records in .rodata (mp_lm)
    rec_sites = []
    for key, p in sorted(items.items()):
        cnt = u32(p + 0x54)
        arr = rel[p + 0x58][1] if cnt else 0
        for j in range(cnt):
            rec = arr + REC_STRIDE * j
            assert rec + REC_STRIDE <= FIRST_LOAD_END, "record %#x outside PT_LOAD 0" % rec
            site = rec + REC_WORDS + 2 * COLUMN
            if u16(site) == 0 and u16(rec + REC_WORDS + 2 * SRC) == 1:
                assert key in REC_KEYS, "unexpected hidden record in item %#x" % key
                assert all(r not in rel for r in range(rec, rec + REC_STRIDE))
                rec_sites.append((site, "%s %#x record %d (opt %d)" % (REC_KEYS[key], p, j, u32(rec)), key, j))
    per = {k: [j for (_, _, kk, j) in rec_sites if kk == k] for k in REC_KEYS}
    assert per[0xD9] == [1] and per[0xDB] == list(range(26)) and per[0xDD] == [0, 1, 2], per
    assert len(rec_sites) == 30

    # 3. Support table entry + lookup function + array for property 0x5c7
    fnf = items[0xD9]
    fnf_arr = rel[fnf + 0x58][1]
    assert u32(fnf + 0x64) == PID and u32(fnf + 0x54) == 5
    ent = PRED_TABLE + 24 * PID
    assert rel.get(ent) == (1027, PRED_FN)
    assert rel.get(ent + 8) == (1027, ARRAY)
    assert u64(ent + 16) == ARRAY_N and (ent + 16) not in rel
    assert z[ARRAY:ARRAY + ARRAY_N] == bytes([1, 0, 1, 1, 1])
    assert z[ARRAY + ARRAY_N:ARRAY + 8] == bytes(3)
    assert all(r not in rel for r in range(ARRAY - 7, ARRAY + 8))

    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

    ins = [(i.mnemonic, i.op_str) for i in Cs(CS_ARCH_ARM64, CS_MODE_ARM).disasm(z[PRED_FN:PRED_FN + 32], PRED_FN)]
    assert ins == [
        ("cmp", "w0, w2"),
        ("mvn", "w3, w0"),
        ("cset", "w2, lt"),
        ("ands", "w3, w2, w3, lsr #31"),
        ("b.eq", "#0x294fe90"),
        ("ldrb", "w3, [x1, w0, sxtw]"),
        ("mov", "w0, w3"),
        ("ret", ""),
    ], ins

    verify_inh_chain(z, rel, fnf_arr)

    # 4. Build mp_ld (4 item sites + 1 .bss byte + guards) and mp_lm (2 code skips + 1 support byte + 30 record sites + guards)
    patches = []
    ld_entries = []
    skip_ld = [(va, va + 2) for va, _ in item_sites]
    for va, what in item_sites:
        patches.append(dict(binary="appFw.so", kind="data", file_off=hex(fo(va)), va=hex(va), old="0000", new="0100", code=False, note=what))
        ld_entries.append((va, 2, 1, b"\0\0", b"\1\0", what[:60]))

    ld_entries.append((STATE, 1, 4, bytes([1]), bytes([0]), "state byte of File Name Format choice 1 (Cam ID + Reel#): 1 -> 0"))
    patches.append(dict(binary="appFw.so", kind="bss", va=hex(STATE), old="01", new="00", code=False, note="state byte read by choice 1 inhibit fn 0x1c855bc (non-zero = greyed)"))

    spans = [(LEAF, LEAF + 0x68)] + [(va - HALF, va + HALF) for va, _ in item_sites]
    for a, b in spans:
        ld_entries += [(v, n, k, st, b"", "guard") for v, n, k, st in guard_span(z, rel, a, b, skip_ld)]
    ld_entries += [(v, n, k, st, b"", "support entry of property %#x" % PID) for v, n, k, st in guard_span(z, rel, ent, ent + 24, [])]

    seen_ld = {}
    for e in ld_entries:
        k = (e[0], e[1])
        if k in seen_ld:
            assert seen_ld[k][:4] == e[:4], "conflicting ld entries at %#x" % e[0]
            continue
        seen_ld[k] = e
    ld_entries = sorted(seen_ld.values())
    for a, b in zip(ld_entries, ld_entries[1:]):
        assert a[0] + a[1] <= b[0], "ld overlap: %#x+%d and %#x" % (a[0], a[1], b[0])
    for v, n, k, st, ch, _ in ld_entries:
        if k == 0:
            assert z[fo(v):fo(v) + n] == st
        assert not (k == 1 and any(r in rel for r in range(v - 7, v + n)))

    lm_entries = [(va, n, 0, z[va:va + n], b"", "code guard") for va, n in CODE_GUARDS]
    lm_entries += [(va, n, 0, z[va:va + n], b"", "support lookup function") for va, n in FN_GUARD]
    assert struct.unpack_from("<I", z, 0x3456C28)[0] == 0x5286BBA0 and struct.unpack_from("<I", z, 0x3456C40)[0] == 0xB900D3BF
    assert struct.unpack_from("<I", z, 0x345CB7C)[0] == 0x5286BBA0 and struct.unpack_from("<I", z, 0x345CBAC)[0] == 0xB9135BBF
    for va, old, new, note, guards in SKIP_REEL_SITES:
        assert z[va:va + 4] == old, "skip site %#x differs from stock" % va
        assert all(r not in rel for r in range(va - 7, va + 4)), "reloc touches skip site %#x" % va
        lm_entries.append((va, 4, 1, old, new, note))
        patches.insert(0, dict(binary="appFw.so", kind="code", file_off=hex(va), va=hex(va), old=old.hex(), new=new.hex(), code=True, note=note))
        for gva, gn in guards:
            assert all(r not in rel for r in range(gva - 7, gva + gn)), "reloc touches skip guard %#x" % gva
            lm_entries.append((gva, gn, 0, z[gva:gva + gn], b"", "skip guard"))
    lm_entries += [
        (ARRAY, 1, 0, bytes([1]), b"", "support array, choice 0"),
        (SITE, 1, 1, bytes([0]), bytes([1]), "support array: choice 1 (Cam ID + Reel#) 0 -> 1"),
        (ARRAY + 2, 3, 0, bytes([1, 1, 1]), b"", "support array, choices 2..4"),
    ]
    patches.insert(0, dict(binary="appFw.so", kind="rodata", file_off=hex(SITE), va=hex(SITE), old="00", new="01", code=False, note="support array of property 0x5c7, choice 1 (Cam ID + Reel#)"))

    for va, what, _, _ in rec_sites:
        patches.append(dict(binary="appFw.so", kind="rodata", file_off=hex(va), va=hex(va), old="0000", new="0100", code=False, note=what))
        lm_entries.append((va - 6, 6, 0, z[va - 6:va], b"", "guard before"))
        lm_entries.append((va, 2, 1, b"\0\0", b"\1\0", what[:60]))
        lm_entries.append((va + 2, 8, 0, z[va + 2:va + 10], b"", "guard after"))

    lm_entries.sort()
    for a, b in zip(lm_entries, lm_entries[1:]):
        assert a[0] + a[1] <= b[0], "lm overlap: %#x+%d and %#x" % (a[0], a[1], b[0])
    assert all(va + n <= FIRST_LOAD_END for va, n, *_ in lm_entries)
    for v, n, k, st, ch, _ in lm_entries:
        if k in (0, 1):
            assert z[v:v + n] == st

    # 5. Build A7 IV 6.02 av-cam.bin guards
    av_entries = [(off, n, 0, av[off:off + n], b"") for off, n in AV_GUARDS]
    first = min(o for o, *_ in av_entries) & ~0xFFF
    span = ((max(o + n for o, n, *_ in av_entries) - first) + 0xFFF) & ~0xFFF

    mp_max = max(256, ((max(len(ld_entries), len(lm_entries)) + 8 + 15) // 16) * 16)
    n_sites = sum(1 for e in ld_entries if e[2] in (1, 4)) + sum(1 for e in lm_entries if e[2] == 1)
    assert n_sites == 38 and len(patches) == 38

    h = [
        "/* Generated by gen_camid_a7iv.py %s (A7 IV 6.02; OFFLINE-EMULATED ONLY). Do not edit. */" % NAME,
        "/* appFw.so %s... (6.02). kind 1: site; kind 0: guard; kind 2 (mp_ld): relocated pointer; kind 4 (mp_ld): .bss byte. 38 sites: 33 in mp_lm (2 reel-scan skip branches + 1 support + 30 rodata choice words), 5 in mp_ld (4 item words + 1 bss state byte). */" % A7IV_SHA[:16],
        '#define MP_DESIGN "%s"' % NAME,
        '#define MP_LIB "appFw.so"',
        "#define MP_LD 1",
        "#define MP_MAX %d" % mp_max,
        "#define MP_AV_FIRST 0x%xUL" % first,
        "#define MP_AV_BYTES 0x%xUL" % span,
        "struct mp_site { u32 off; u8 len; u8 kind; u8 stock[16]; u8 changed[16]; };",
        "static const struct mp_site mp_av[] = {      /* av-cam.bin: file offsets */",
    ]
    h += ["    { 0x%x, %d, %d, { %s }, { %s } }," % (v, n, k, hx(s), hx(c)) for v, n, k, s, c in av_entries]
    h.append("};")
    h.append("static const struct mp_site mp_lm[] = {      /* appFw.so, first mapping: file offset = virtual address */")
    h += ["    { 0x%x, %d, %d, { %s }, { %s } },   /* %s */" % (v, n, k, hx(s), hx(c), nt) for v, n, k, s, c, nt in lm_entries]
    h.append("};")
    h.append("static const struct mp_site mp_ld[] = {      /* appFw.so data/bss segment: virtual addresses (load base added) */")
    h += ["    { 0x%x, %d, %d, { %s }, { %s } },   /* %s */" % (v, n, k, hx(s), hx(c), nt) for v, n, k, s, c, nt in ld_entries]
    h.append("};")
    h.append("static const u64 mp_ld_foff[] = {           /* file offsets of mp_ld entries (va - 0x10000; 0 for kind 4 bss) */")
    h += ["    0x%x," % (0 if k == 4 else fo(v)) for v, n, k, *_ in ld_entries]
    h.append("};")

    hdr_path = Path(hdr_dir)
    des_path = Path(design_dir)
    hdr_path.mkdir(parents=True, exist_ok=True)
    des_path.mkdir(parents=True, exist_ok=True)
    (hdr_path / ("expected_mp_%s.h" % NAME)).write_text("\n".join(h) + "\n", encoding="utf8")

    design = dict(
        design=NAME,
        title="A7 IV 6.02: show Camera ID, Reel Number, Camera Position, Cam ID + Reel# Settings and the Cam ID + Reel# file name format + skip both 0x35dd UNSETTLED reel-scan handlers (v2, OFFLINE-EMULATED ONLY)",
        generated_by="contrib/a7iv/camid/gen_camid_a7iv.py",
        library="appFw.so",
        artifact_sha256={"appFw.so": A7IV_SHA, "av-cam.bin": AV_SHA},
        build="a7iv_602",
        mechanism="a7iv_camid.c levels 18/19/20 (W18/W19/W20): 33 sites in first PT_LOAD (2 reel-scan skip branches + 1 support byte + 30 .rodata choice words), 4 u16 items in .data.rel.ro, 1 .bss inhibit byte, all or none; paired with camid_bkclamp_a7iv_v1 (W36/W37/W38); 100% volatile RAM-only",
        class_column=dict(column=COLUMN, copied_from_column=SRC, leaf_descriptor=hex(LEAF)),
        support=dict(property=hex(PID), table_entry=hex(ent), function=hex(PRED_FN), array=hex(ARRAY), site=hex(SITE)),
        inhibit_state=dict(va=hex(STATE), getter=hex(INH_GETTER), vfn=hex(REC1_INH_FN), vfn_table=hex(VFN_TABLE)),
        code_guards=[dict(va=hex(v), len=n, stock=s.hex(), what=nt) for v, n, k, s, c, nt in lm_entries if k == 0],
        not_checked=[
            "on a physical A7 IV camera (OFFLINE-EMULATED ONLY)",
            "live initial .bss value of 0x7feaba6 on hardware (verified via W18 read-only check)",
            "clip naming output and Backup behavior across power cycles",
        ],
        patches=patches,
    )
    (des_path / (NAME + ".json")).write_text(json.dumps(design, indent=1) + "\n", encoding="utf8")
    print("%s: %d sites (2 code skips, 1 support, 30 rodata records, 4 data items, 1 bss state), %d lm, %d ld, MP_MAX %d" % (
        NAME, n_sites, len(lm_entries), len(ld_entries), mp_max))


if __name__ == "__main__":
    if len(sys.argv) != 5:
        raise SystemExit(__doc__)
    main(*sys.argv[1:])
