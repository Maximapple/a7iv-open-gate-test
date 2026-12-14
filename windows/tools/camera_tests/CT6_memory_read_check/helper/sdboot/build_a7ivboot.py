# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>; Copyright (C) 2026 Maximapple (contributor; see NOTICE)
"""Build the Sony A7 IV 6.02 start-up loader ("a7ivboot" / "sdboot", offline-emulated only).

  A7IV_DEV=/path/to/0700_part_image/dev python3 -B build_a7ivboot.py [--regen]
"""
import hashlib
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
HELPER = HERE.parent                               # helper
CT6 = HELPER.parent                                # CT6_memory_read_check
DESIGNS = CT6.parents[1] / "modding/designs"       # windows/tools/modding/designs
ROOT = CT6.parents[3]
BUILD = "a7ivboot_v1"
LIMIT = 65520
CHUNK = 56000


def _default_zig():
    if os.environ.get("ZIG_CC"):
        return os.environ["ZIG_CC"].split()
    try:
        import ziglang  # noqa: F401
        return [sys.executable, "-m", "ziglang", "cc"]
    except ImportError:
        return [str(ROOT / "work/venv_zig/Scripts/python.exe"), "-m", "ziglang", "cc"]


ZIG = _default_zig()
DEV = Path(os.environ["A7IV_DEV"]) if os.environ.get("A7IV_DEV") else ROOT / "work/extracted/a7iv_602/0700_part_image/dev"

FLAGS = [
    "-target", "aarch64-linux-gnu", "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror",
    "-fPIC", "-shared", "-nostdlib", "-ffreestanding", "-fno-stack-protector",
    "-fno-builtin", "-fno-asynchronous-unwind-tables", "-Wl,--no-undefined",
    "-Wl,-z,now", "-g0", "-s", "-Wl,-z,max-page-size=4096",
]
HELPER_FLAGS = [
    "-target", "aarch64-linux-gnu", "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror",
    "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-builtin",
    "-fno-asynchronous-unwind-tables", "-static", "-Wl,--build-id=none", "-g0", "-s",
]

MP_DESIGNS = {
    "2560": ("ogfile2560_hs_s_v2", ("X18", 18), ("X19", 19), ("X20", 20)),
    "57":   ("ogfile57r300m1_v4",  ("X21", 18), ("X22", 19), ("X23", 20)),
    "69":   ("ogfile69r300m1_v4",  None,        ("X24", 19), ("X25", 20)),
    "6528": ("ogfile6528x4288_v1", None,        ("X26", 19), ("X27", 20)),
}

# Pinned kit coprocessor libraries (level, design) -> short code
KIT_STEPS = {
    "L13": (13, "dmmwb4688_v1"),
    "H5":  (5,  "ogsq_v3"),
    "P5":  (5,  "ogsq880_v1"),
    "K5":  (5,  "og57n_v1"),
    "J5":  (5,  "og57n880_v1"),
    "M5":  (5,  "ogan7008_v1"),
    "N5":  (5,  "ogan7008_880_v1"),
    "B5":  (5,  "og6528x4288n880_v1"),
    "L16": (16, "outsz2560_v1"),
    "K16": (16, "og57cp_v3"),
    "M16": (16, "ogan69cp_v1"),
    "B16": (16, "og6528x4288cp_v1"),
    "S16": (16, "lcdfill_v2"),
    "D16": (16, "ddxbase_a7iv_cave_v1"),
    "C16": (16, "ddxbase_a7iv_commit_v1"),
    "I16": (16, "ibisroll_a7iv_v1"),
}

PLANS = {
    "check":              (("X18",), (), 1),
    "check57":            (("X21",), (), 1),
    "og2560":             (("L13", "H5", "L16", "X19", "S16"), ("X20",), 0),
    "og2560pal":          (("L13", "P5", "L16", "X19", "S16"), ("X20",), 0),
    "og2560ddx":          (("L13", "H5", "L16", "X19", "S16", "D16", "C16"), ("X20",), 0),
    "og2560palddx":       (("L13", "P5", "L16", "X19", "S16", "D16", "C16"), ("X20",), 0),
    "og2560ibis":         (("L13", "H5", "L16", "X19", "S16", "I16"), ("X20",), 0),
    "og2560palibis":      (("L13", "P5", "L16", "X19", "S16", "I16"), ("X20",), 0),
    "og2560ddxibis":      (("L13", "H5", "L16", "X19", "S16", "D16", "C16", "I16"), ("X20",), 0),
    "og2560palddxibis":   (("L13", "P5", "L16", "X19", "S16", "D16", "C16", "I16"), ("X20",), 0),
    "og57":               (("L13", "K5", "K16", "X22", "S16"), ("X23",), 0),
    "og57pal":            (("L13", "J5", "K16", "X22", "S16"), ("X23",), 0),
    "og57ddx":            (("L13", "K5", "K16", "X22", "S16", "D16", "C16"), ("X23",), 0),
    "og57palddx":         (("L13", "J5", "K16", "X22", "S16", "D16", "C16"), ("X23",), 0),
    "og57ibis":           (("L13", "K5", "K16", "X22", "S16", "I16"), ("X23",), 0),
    "og57palibis":        (("L13", "J5", "K16", "X22", "S16", "I16"), ("X23",), 0),
    "og57ddxibis":        (("L13", "K5", "K16", "X22", "S16", "D16", "C16", "I16"), ("X23",), 0),
    "og57palddxibis":     (("L13", "J5", "K16", "X22", "S16", "D16", "C16", "I16"), ("X23",), 0),
    "og69":               (("L13", "M5", "M16", "X24", "S16"), ("X25",), 0),
    "og69pal":            (("L13", "N5", "M16", "X24", "S16"), ("X25",), 0),
    "og69ddx":            (("L13", "M5", "M16", "X24", "S16", "D16", "C16"), ("X25",), 0),
    "og69palddx":         (("L13", "N5", "M16", "X24", "S16", "D16", "C16"), ("X25",), 0),
    "og69ibis":           (("L13", "M5", "M16", "X24", "S16", "I16"), ("X25",), 0),
    "og69palibis":        (("L13", "N5", "M16", "X24", "S16", "I16"), ("X25",), 0),
    "og69ddxibis":        (("L13", "M5", "M16", "X24", "S16", "D16", "C16", "I16"), ("X25",), 0),
    "og69palddxibis":     (("L13", "N5", "M16", "X24", "S16", "D16", "C16", "I16"), ("X25",), 0),
    "og6528pal":          (("L13", "B5", "B16", "X26", "S16"), ("X27",), 0),
    "og6528palddx":       (("L13", "B5", "B16", "X26", "S16", "D16", "C16"), ("X27",), 0),
    "og6528palibis":      (("L13", "B5", "B16", "X26", "S16", "I16"), ("X27",), 0),
    "og6528palddxibis":   (("L13", "B5", "B16", "X26", "S16", "D16", "C16", "I16"), ("X27",), 0),
    "squeeze":            (("X20", "L13", "H5", "S16"), ("X20",), 0),
    "squeezepal":         (("X20", "L13", "P5", "S16"), ("X20",), 0),
}

PAYLOAD = (
    "a7ivboot_helper", "a7ivboot_cp.so", "a7ivboot_hook.so",
    "libJit_a7iv_X18.so", "libJit_a7iv_X19.so", "libJit_a7iv_X20.so",
    "libJit_a7iv_X21.so", "libJit_a7iv_X22.so", "libJit_a7iv_X23.so",
    "libJit_a7iv_X24.so", "libJit_a7iv_X25.so", "libJit_a7iv_X26.so", "libJit_a7iv_X27.so",
    "libJit_a7iv_L13.so", "libJit_a7iv_H5.so", "libJit_a7iv_P5.so",
    "libJit_a7iv_K5.so", "libJit_a7iv_J5.so", "libJit_a7iv_M5.so", "libJit_a7iv_N5.so", "libJit_a7iv_B5.so",
    "libJit_a7iv_L16.so", "libJit_a7iv_K16.so", "libJit_a7iv_M16.so", "libJit_a7iv_B16.so",
    "libJit_a7iv_S16.so", "libJit_a7iv_D16.so", "libJit_a7iv_C16.so", "libJit_a7iv_I16.so",
)

CTL = (
    ("W30", "MODE_RUN", None, "RAM only: start a7ivboot_helper once, now, from /tmp_wbshd/a7ivboot (no flash written)"),
    ("W40", "MODE_INSTALL", None, "FLASH: install start-up loader (/etc/a7ivboot and /etc/ld.so.preload)"),
    ("W41", "MODE_UNINSTALL", None, "FLASH: uninstall start-up loader (removes /etc/ld.so.preload first, then /etc/a7ivboot)"),
    ("W42", "MODE_STATUS", None, "read-only: status of start-up loader"),
    ("W50", "MODE_PLAN", "check", "RAM only: choose plan for W30: check (read-only 4K encoder check X18)"),
    ("W51", "MODE_PLAN", "og2560", "RAM only: choose plan for W30: og2560 (3840x2560 NTSC 24p)"),
    ("W52", "MODE_PLAN", "og2560pal", "RAM only: choose plan for W30: og2560pal (3840x2560 PAL 25p)"),
    ("W53", "MODE_PLAN", "og57", "RAM only: choose plan for W30: og57 (5760x3840 300 Mbps NTSC 24p)"),
    ("W54", "MODE_PLAN", "og57pal", "RAM only: choose plan for W30: og57pal (5760x3840 300 Mbps PAL 25p)"),
    ("W55", "MODE_PLAN", "og69", "RAM only: choose plan for W30: og69 (6912x2880 2.4:1 NTSC 24p)"),
    ("W56", "MODE_PLAN", "og69pal", "RAM only: choose plan for W30: og69pal (6912x2880 2.4:1 PAL 25p)"),
    ("W57", "MODE_PLAN", "squeeze", "RAM only: choose plan for W30: squeeze (full-sensor squeezed NTSC 24p)"),
    ("W58", "MODE_OFF", None, "FLASH (one empty file): switch start-up hook off (/etc/a7ivboot/off)"),
    ("W59", "MODE_ON", None, "FLASH: switch start-up hook on (removes /etc/a7ivboot/off)"),
    ("W60", "MODE_PLAN", "og57ddx", "RAM only: choose plan for W30: og57ddx (5.7K + DDX dead/hot-pixel fix)"),
    ("W61", "MODE_PLAN", "og2560ddx", "RAM only: choose plan for W30: og2560ddx (4K + DDX dead/hot-pixel fix)"),
    ("W62", "MODE_PLAN", "og6528pal", "RAM only: choose plan for W30: og6528pal (6528x4288 PAL 25p)"),
)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def cc(args, out):
    r = subprocess.run(ZIG + args + ["-o", str(out)], capture_output=True, text=True, cwd=str(HERE))
    if r.returncode:
        raise SystemExit("STOP: compiler failed for %s:\n%s\n%s" % (out.name, r.stdout[-3000:], r.stderr[-6000:]))
    for stray in (out.with_suffix(".lib"), out.with_suffix(".pdb")):
        stray.unlink(missing_ok=True)
    return out.read_bytes()


def elf_dyn(b):
    e_phoff, = struct.unpack_from("<Q", b, 32)
    e_shoff, = struct.unpack_from("<Q", b, 40)
    e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from("<HHHH", b, 54)
    phs = [struct.unpack_from("<IIQQQQQQ", b, e_phoff + i * e_phentsize) for i in range(e_phnum)]
    loads = [(p[3], p[2], p[5]) for p in phs if p[0] == 1]
    v2o = lambda va: next(va - v + o for v, o, n in loads if v <= va < v + n)
    dyn, needed = {}, []
    for p in phs:
        if p[0] == 2:
            for k in range(0, p[5], 16):
                tag, val = struct.unpack_from("<qQ", b, p[2] + k)
                if tag == 0:
                    break
                needed.append(val) if tag == 1 else dyn.setdefault(tag, val)
    st = v2o(dyn[5]) if 5 in dyn else None
    s = lambda o: b[st + o:b.index(b"\0", st + o)].decode()
    und, defd = [], []
    nsym = 0
    for i in range(e_shnum):
        sh = struct.unpack_from("<IIQQQQIIQQ", b, e_shoff + i * e_shentsize)
        if sh[1] == 11:
            nsym = sh[5] // 24
    if not nsym and 4 in dyn:
        nsym = struct.unpack_from("<I", b, v2o(dyn[4]) + 4)[0]
    if 6 in dyn:
        so = v2o(dyn[6])
        for i in range(1, nsym):
            name, info, other, shndx, value, size = struct.unpack_from("<IBBHQQ", b, so + i * 24)
            (und if shndx == 0 else defd).append(s(name))
    return {"needed": [s(o) for o in needed], "soname": s(dyn[14]) if 14 in dyn else None, "undefined": sorted(und), "defined": sorted(defd),
            "init_array": dyn.get(27, 0), "fini_array": dyn.get(28, 0), "pts": [p[0] for p in phs]}


def check_freestanding(name, b, soname, needs=None):
    d = elf_dyn(b)
    if needs:
        assert d["needed"] == [needs[0]] and d["undefined"] == sorted(needs[1]), "%s needs %s / %s" % (name, d["needed"], d["undefined"])
    else:
        assert not d["needed"] and not d["undefined"], "%s needs %s / %s" % (name, d["needed"], d["undefined"])
    assert d["soname"] == soname and d["init_array"] == 8 and not d["fini_array"], "%s: soname %s init %d" % (name, d["soname"], d["init_array"])
    assert len(b) <= LIMIT, "%s is %d bytes (> %d)" % (name, len(b), LIMIT)


def c_bytes(b):
    return ", ".join("0x%02x" % x for x in b)


def pad16(b):
    assert len(b) <= 16
    return b + b"\x00" * (16 - len(b))


def find_dev_lib(rel):
    for cand in (
        DEV / rel,
        DEV / rel.replace("nflasha15/", "nflasha15_unpacked/").replace("nflasha7/", "nflasha7_unpacked/").replace("nflasha3/", "nflasha3_unpacked/"),
    ):
        if cand.is_file():
            return cand
    raise SystemExit("STOP: missing %s under %s" % (rel, DEV))


def build_mp_entries(patches, raw_bin):
    sites = sorted((int(p["file_off"], 16), bytes.fromhex(p["old"]), bytes.fromhex(p["new"])) for p in patches)
    covered = set()
    for off, old, new in sites:
        assert 0 < len(old) <= 16 and len(old) == len(new) and old != new
        assert raw_bin[off : off + len(old)] == old, "site mismatch at %#x" % off
        covered.update(range(off, off + len(old)))
    guards = []
    used_g = set()
    for off, old, _ in sites:
        cand = (off - 8) & ~3
        if cand >= 0 and not any((cand + k) in covered or (cand + k) in used_g for k in range(4)):
            guards.append((cand, raw_bin[cand : cand + 4], b""))
            used_g.update(range(cand, cand + 4))
    rows = [(o, len(old), 1, old, new) for o, old, new in sites]
    rows += [(o, len(g), 0, g, b"") for o, g, _ in guards]
    rows.sort(key=lambda r: r[0])
    return rows


def generate_mp_headers(mp_dir: Path):
    mp_dir.mkdir(exist_ok=True)
    av_raw = find_dev_lib("nflasha3/av-cam.bin").read_bytes()
    lm_raw = find_dev_lib("nflasha15/lib/libmpr.so").read_bytes()
    headers = {}
    for key, spec in MP_DESIGNS.items():
        dname = spec[0]
        d = json.loads((DESIGNS / (dname + ".json")).read_text(encoding="utf8"))
        av_p = [p for p in d["patches"] if p["binary"] == "av-cam.bin"]
        lm_p = [p for p in d["patches"] if p["binary"] == "libmpr.so"]
        assert len(av_p) + len(lm_p) == len(d["patches"]), dname
        av_rows = build_mp_entries(av_p, av_raw)
        lm_rows = build_mp_entries(lm_p, lm_raw)
        av_first = min(r[0] for r in av_rows) & ~0xFFF
        av_last = (max(r[0] + r[1] for r in av_rows) + 0xFFF) & ~0xFFF
        av_bytes = av_last - av_first
        lines = [
            "/* GENERATED by build_a7ivboot.py from modding/designs/%s.json (A7 IV 6.02). Do not edit. */" % dname,
            '#define MP_DESIGN "%s"' % dname,
            "#define MP_AV_FIRST 0x%xUL" % av_first,
            "#define MP_AV_BYTES 0x%xUL" % av_bytes,
            "struct mp_site { u32 off; u8 len; u8 kind; u8 stock[16]; u8 changed[16]; };",
            "static const struct mp_site mp_av[] = {",
        ]
        for o, ln, kind, st, ch in av_rows:
            lines.append("    { 0x%x, %d, %d, { %s }, { %s } }," % (o, ln, kind, c_bytes(pad16(st)), c_bytes(pad16(ch))))
        lines += ["};", "static const struct mp_site mp_lm[] = {"]
        for o, ln, kind, st, ch in lm_rows:
            lines.append("    { 0x%x, %d, %d, { %s }, { %s } }," % (o, ln, kind, c_bytes(pad16(st)), c_bytes(pad16(ch))))
        lines.append("};")
        hp = mp_dir / ("expected_mp_%s.h" % dname)
        hp.write_bytes(("\n".join(lines) + "\n").encode("utf8"))
        headers[key] = hp
    return headers


def write_plans_header():
    rows = []
    for pname, (steps, backs, is_read) in PLANS.items():
        b_list = ", ".join('"%s"' % x for x in backs) + (", 0" if backs else "0")
        s_list = ", ".join('"%s"' % x for x in steps) + ", 0"
        rows.append('    { "%s", { %s }, %d, { %s } },' % (pname, b_list, is_read, s_list))
    (HERE / "a7ivboot_plans.h").write_bytes((
        "/* GENERATED by build_a7ivboot.py. Compiled-in plan allowlist for a7ivboot_helper. Do not edit. */\n"
        + '#define A7IVBOOT_BUILD "%s"\n' % BUILD
        + "struct a7ivboot_plan { const char *name; const char *backs[4]; int is_read; const char *steps[12]; };\n"
        + "static const struct a7ivboot_plan a7ivboot_plans[] = {\n" + "\n".join(rows) + "\n};\n"
    ).encode("utf8"))


def main():
    sys.path.insert(0, str(CT6))
    import ct6_level1_run

    mp_headers = generate_mp_headers(HERE / "mp")

    pins = {}
    def pin(step, name, data, what):
        pins[step] = {"file": name, "sha256": sha(data), "size": len(data), "what": what}

    for key, spec in MP_DESIGNS.items():
        dname = spec[0]
        hdr = mp_headers[key]
        for entry in spec[1:]:
            if entry is None:
                continue
            step, lvl = entry
            verb = "read-only check" if lvl == 18 else ("apply" if lvl == 19 else "put back")
            fl = FLAGS + ["-Wl,-soname,libJit.so", '-DMP_H="mp/%s"' % hdr.name, "-DAVCAM_PHYS=0x401000000UL", "-DLEVEL=%d" % lvl, "a7ivboot_mp.c"]
            fn = "libJit_a7iv_%s.so" % step
            b = cc(fl, HERE / fn)
            check_freestanding(step, b, "libJit.so")
            pin(step, fn, b, "outside im.elf: %s encoder design (%s)" % (verb, dname))

    cp = cc(["-target", "aarch64-linux-gnu", "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
             "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-builtin", "-fno-asynchronous-unwind-tables",
             "-Wl,--no-undefined", "-Wl,-z,now", "-g0", "-s", "-Wl,-z,max-page-size=4096",
             "-Wl,-soname,libsencore.so", "a7ivboot_cp.c",
             str(find_dev_lib("nflasha15/lib/libosal_uipc.so")), str(find_dev_lib("nflasha7/lib/libc-2.25.so"))],
            HERE / "a7ivboot_cp.so")
    d = elf_dyn(cp)
    assert d["needed"] == ["libosal_uipc.so", "libc.so.6"] and d["soname"] == "libsencore.so", d
    assert set(d["defined"]) >= {"_Z9dmm_allocjPj", "_Z8dmm_freej", "sen_dma_transfer"} and not d["init_array"], d
    assert len(cp) <= LIMIT

    for short, (lvl, design) in KIT_STEPS.items():
        fname, exp_sha = ct6_level1_run.DESIGN_LIBS[design][lvl]
        b = (HELPER / fname).read_bytes()
        assert sha(b) == exp_sha, "%s (%s) mismatch" % (short, fname)
        k = elf_dyn(b)
        assert k["needed"] in ([], ["libsencore.so"]) and set(k["undefined"]) <= set(d["defined"]), (short, k)
        assert len(b) <= LIMIT
        (HERE / ("libJit_a7iv_%s.so" % short)).write_bytes(b)

    write_plans_header()
    hlp = cc(HELPER_FLAGS + ["a7ivboot_helper.c"], HERE / "a7ivboot_helper")
    hd = elf_dyn(hlp)
    assert 2 not in hd["pts"] and 3 not in hd["pts"], "a7ivboot_helper must be static"

    files = [n for n in PAYLOAD if n != "a7ivboot_hook.so"]
    rows = []
    for n in files:
        b = (HERE / n).read_bytes()
        assert len(n) < 40 and len(b) <= 256 * 1024
        rows.append('    { "%s", %d, { %s } },' % (n, len(b), c_bytes(hashlib.sha256(b).digest())))
    (HERE / "a7ivboot_manifest.h").write_bytes((
        "/* GENERATED by build_a7ivboot.py. Files of build %s verified by hook and ctl. Do not edit. */\n" % BUILD
        + '#define A7IVBOOT_BUILD "%s"\n' % BUILD
        + "struct a7ivboot_file { char name[40]; unsigned int size; unsigned char sha256[32]; };\n"
        + "static const struct a7ivboot_file a7ivboot_files[] = {\n" + "\n".join(rows) + "\n};\n"
        + "__attribute__((unused)) static const char a7ivboot_plans[][24] = { %s };\n" % ", ".join('"%s"' % p for p in PLANS)
    ).encode("utf8"))
    hook = cc(FLAGS + ["-Wl,-soname,a7ivboot_hook.so", "a7ivboot_hook.c"], HERE / "a7ivboot_hook.so")
    check_freestanding("a7ivboot_hook.so", hook, "a7ivboot_hook.so")
    (HERE / "a7ivboot_hookfile.h").write_bytes((
        "/* GENERATED by build_a7ivboot.py. Start-up hook of build %s. Do not edit. */\n" % BUILD
        + 'static const struct a7ivboot_file a7ivboot_hook = { "a7ivboot_hook.so", %d, { %s } };\n' % (len(hook), c_bytes(hashlib.sha256(hook).digest()))
    ).encode("utf8"))

    put_dir = HERE / "put"
    put_dir.mkdir(exist_ok=True)
    for old in list(put_dir.glob("*.h")) + [p for p in HERE.glob("libJit_a7iv_W*.so")]:
        old.unlink()
    step = 0
    order = []
    for n in PAYLOAD:
        b = (HERE / n).read_bytes()
        parts = [(o, b[o:o + CHUNK]) for o in range(0, len(b), CHUNK)]
        for k, (off, chunk) in enumerate(parts):
            step += 1
            wn = step
            name = "W%d" % wn
            h = put_dir / ("put_%s.h" % name)
            h.write_bytes(("/* GENERATED by build_a7ivboot.py: %s bytes %d..%d of %d. */\n" % (n, off, off + len(chunk), len(b))
                         + '#define PUT_NAME "%s"\n#define PUT_TOTAL %dUL\n#define PUT_OFFSET %dUL\n' % (n, len(b), off)
                         + "static const u8 put_bytes[%d] = { %s };\n" % (len(chunk), c_bytes(chunk))).encode("utf8"))
            lib = cc(FLAGS + ["-Wl,-soname,libJit.so", "-DLEVEL=%d" % (100 + wn), '-DPUT_H="put/%s"' % h.name, "a7ivboot_put.c"],
                     HERE / ("libJit_a7iv_%s.so" % name))
            check_freestanding(name, lib, "libJit.so")
            piece = "" if len(parts) == 1 else ", piece %d of %d" % (k + 1, len(parts))
            pin(name, "libJit_a7iv_%s.so" % name, lib, "RAM only: bring %s (%d bytes%s) to /tmp_wbshd/a7ivboot" % (n, len(b), piece))
            order.append(name)
    assert step < 30, "unexpected >29 chunks: %d" % step

    for name, mode, plan, what in CTL:
        extra = ['-DPLAN_NAME="%s"' % plan] if plan else []
        lib = cc(FLAGS + ["-Wl,-soname,libJit.so", "-DLEVEL=%d" % (100 + int(name[1:])), "-DMODE=%s" % mode] + extra + ["a7ivboot_ctl.c"],
                 HERE / ("libJit_a7iv_%s.so" % name))
        check_freestanding(name, lib, "libJit.so")
        pin(name, "libJit_a7iv_%s.so" % name, lib, what)

    out = {
        "build": BUILD,
        "stage_order": order,
        "plans": {k: {"steps": list(v[0]), "backs": list(v[1]), "is_read": bool(v[2])} for k, v in PLANS.items()},
        "files": {n: {"sha256": sha((HERE / n).read_bytes()), "size": (HERE / n).stat().st_size} for n in PAYLOAD},
        "steps": pins,
    }
    (HERE / "a7ivboot_pins.json").write_bytes((json.dumps(out, indent=1) + "\n").encode("utf8"))
    print("Built a7ivboot_v1: %d payload files, %d stage chunks, %d total steps" % (len(PAYLOAD), len(order), len(pins)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
