#!/usr/bin/env python3
"""Generate hs10bit_a7iv_v1 and ntscpal_a7iv_v1 design JSONs, PB_H headers, and libJit_level{36,37,38}_*.so for A7 IV 6.02.

Implements Erlla Method 13 as two independent 100% volatile RAM-only appFw.so step sets:
  1. hs10bit_a7iv_v1 (31 sites, 124 bytes): suppresses XAVC HS 4:2:2 10bit playback environment caution
     0x45c -> 0x4cf (CAUTION_ID_NO_CAUTION_DISPLAY) across File Format, Rec Setting option rows, Fn, S&Q,
     and Timelapse. Takes effect immediately in RAM.
  2. ntscpal_a7iv_v1 (2 sites, 8 bytes): skips "Running on NTSC." (0x379) / "Running on PAL." (0x381) modal
     checks in rep_boot_controller::init. Applies to warm standby/resume cycles only (not cold boot).

Zero flash, NAND, Backup.bin, or sdboot-loader writes.
OFFLINE-EMULATED ONLY -- not yet tested on physical hardware.

Usage:
  python build_suppress_popups_a7iv.py [--appfw PATH] [--compile]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
DESIGNS_DIR = ROOT / "windows/tools/modding/designs"
PB_C = HERE / "suppress_popups_pb.c"

APPFW_SHA256 = "1e1b9202eaa69198f20df03dbfdab2f103b206cc4ebcd2e7bd817e6a710018a2"

NTSCPAL_PATCHES = [
    ("NTSCPAL-boot-1", 0x02108AD0, "15020034", "10000014", "rep_boot_controller::init", "cbz w21, #0x2108b10 -> b #0x2108b10 (skip NTSC/PAL modal 1)"),
    ("NTSCPAL-boot-2", 0x02108FDC, "f5010034", "0f000014", "rep_boot_controller::init", "cbz w21, #0x2109018 -> b #0x2109018 (skip NTSC/PAL modal 2)"),
]

NTSCPAL_GUARDS = [
    (0x00000000, 16, "7f454c46020101030000000000000000", "ELF64 header magic"),
    (0x02108AC0, 16, "883fd897150040b9e00313aafe783794", "rep_boot_controller::init NTSC/PAL site 1 pre-guard"),
    (0x02108AD4, 16, "a0cf40b9400100341f04007140010054", "rep_boot_controller::init NTSC/PAL site 1 post-guard"),
    (0x02108FCC, 16, "453ed897150040b9e00313aabb773794", "rep_boot_controller::init NTSC/PAL site 2 pre-guard"),
    (0x02108FE0, 16, "a0cf40b9e00000341f04007120010054", "rep_boot_controller::init NTSC/PAL site 2 post-guard"),
]

HS10BIT_OPTION_ROW_VAS = (
    0x04066588, 0x04066688, 0x04066888, 0x04066988, 0x0406AD08, 0x0406AE08,
    0x0406E788, 0x0406E888, 0x0406EA88, 0x0406EB88, 0x04071788, 0x04071A08,
    0x04071B08, 0x04074E88, 0x04077488, 0x04077588, 0x04079E08, 0x04079F08,
)

HS10BIT_PATCHES = [
    ("HS10-rec-branch", 0x01B491D4, "e1020037", "17000014", "RecSettingSelect", "tbnz w1, #0, #0x1b49230 -> b #0x1b49230 (skip 0x45c push)"),
    ("HS10-fmt-branch", 0x01B4C160, "41040054", "22000014", "FileFormatSelect", "b.ne #0x1b4c1e8 -> b #0x1b4c1e8 (skip 0x45c push on 0xe8)"),
    ("HS10-get-1",  0x01CDD8D0, "818b8052", "e1998052", "caution_getter_1",  "mov w1, #0x45c -> mov w1, #0x4cf"),
    ("HS10-get-2",  0x01CDDA5C, "948b8052", "f4998052", "caution_getter_2",  "mov w20, #0x45c -> mov w20, #0x4cf"),
    ("HS10-get-3",  0x01CDDB08, "948b8052", "f4998052", "caution_getter_3",  "mov w20, #0x45c -> mov w20, #0x4cf"),
    ("HS10-get-4",  0x01CDDB44, "808b8052", "e0998052", "caution_getter_4",  "mov w0, #0x45c -> mov w0, #0x4cf"),
    ("HS10-get-5",  0x01CDDB90, "808b8052", "e0998052", "caution_getter_5",  "mov w0, #0x45c -> mov w0, #0x4cf"),
    ("HS10-get-6",  0x01CDDBF0, "808b8052", "e0998052", "caution_getter_6",  "mov w0, #0x45c -> mov w0, #0x4cf"),
    ("HS10-get-7",  0x01CDDC40, "808b8052", "e0998052", "caution_getter_7",  "mov w0, #0x45c -> mov w0, #0x4cf"),
    ("HS10-get-8",  0x01CDDC7C, "818b8052", "e1998052", "caution_getter_8",  "mov w1, #0x45c -> mov w1, #0x4cf"),
    ("HS10-get-9",  0x01CDDCEC, "808b8052", "e0998052", "caution_getter_9",  "mov w0, #0x45c -> mov w0, #0x4cf"),
    ("HS10-get-10", 0x01CDDD3C, "808b8052", "e0998052", "caution_getter_10", "mov w0, #0x45c -> mov w0, #0x4cf"),
    ("HS10-get-11", 0x01CDDD78, "818b8052", "e1998052", "caution_getter_11", "mov w1, #0x45c -> mov w1, #0x4cf"),
    *[
        (f"HS10-opt-{idx}", va, "5c040000", "cf040000", "option_row_table", "option-row caution_id 0x45c -> 0x4cf")
        for idx, va in enumerate(HS10BIT_OPTION_ROW_VAS, 1)
    ],
]

HS10BIT_GUARDS = [
    (0x00000000, 16, "7f454c46020101030000000000000000", "ELF64 header magic"),
    (0x01B491C4, 16, "a11480d20108a0f22124d79ae10321aa", "Rec Setting hs10bit pre-guard"),
    (0x01B491D8, 16, "808b8052e30314aaa2130191a1030191", "Rec Setting hs10bit post-guard"),
    (0x01B4C150, 16, "11082c94e00314aa75d92894dfa20371", "File Format 0xe8 pre-guard"),
    (0x01B4C164, 16, "808b805275e20591b7030191a04300b9", "File Format 0xe8 post-guard"),
    (0x01CDD8C0, 16, "e00313aa947e00517f2548949f060071", "caution getter 1 pre-guard"),
    (0x01CDDA4C, 16, "e00313aa1d2548949f120071c05a8052", "caution getter 2 pre-guard"),
    (0x01CDDAF8, 16, "bf1a007160000054bf32007101fbff54", "caution getter 3 pre-guard"),
    (0x01CDDB34, 16, "737e0051e32448947f060071c15a8052", "caution getter 4 pre-guard"),
    (0x01CDDB80, 16, "737e0051d02448947f060071c15a8052", "caution getter 5 pre-guard"),
    (0x01CDDBE0, 16, "800000547f420071e099805241000054", "caution getter 6 pre-guard"),
    (0x01CDDC30, 16, "800000547f5e0071e099805241000054", "caution getter 7 pre-guard"),
    (0x01CDDC6C, 16, "140040b9e00313aa942448949f120071", "caution getter 8 pre-guard"),
    (0x01CDDCDC, 16, "800000547f420071e099805241000054", "caution getter 9 pre-guard"),
    (0x01CDDD2C, 16, "800000547f5e0071e099805241000054", "caution getter 10 pre-guard"),
    (0x01CDDD68, 16, "140040b9e00313aa552448949f120071", "caution getter 11 pre-guard"),
    (0x04066578, 16, "bfa40002ffffffffad850002ffffffff", "option-row 1 pre-guard"),
    (0x04079EF8, 16, "bfa40002ffffffffad850002ffffffff", "option-row 18 pre-guard"),
]

SPECS = {
    "hs10bit_a7iv_v1": {
        "title": "Suppress XAVC HS 4:2:2 10bit caution popup (0x45c -> 0x4cf, volatile RAM)",
        "timing_note": "Takes effect immediately in RAM; cold boot restores stock.",
        "caution_ids": {"hs10bit": "0x45c", "no_caution": "0x4cf"},
        "patches": HS10BIT_PATCHES,
        "guards": HS10BIT_GUARDS,
    },
    "ntscpal_a7iv_v1": {
        "title": "Suppress NTSC/PAL boot modal popups (0x379/0x381, volatile RAM, warm resume only)",
        "timing_note": "Applies to warm standby/resume cycles only (not cold boot).",
        "caution_ids": {"ntsc": "0x379", "pal": "0x381"},
        "patches": NTSCPAL_PATCHES,
        "guards": NTSCPAL_GUARDS,
    },
}


def fmt_c_bytes(data: bytes) -> str:
    padded = list(data) + [0] * (16 - len(data))
    return "{ " + ", ".join(f"0x{b:02x}" for b in padded) + " }"


def verify_layout_and_binary(design_name: str, appfw_path: Path | None) -> None:
    spec = SPECS[design_name]
    covered: set[int] = set()
    for pid, off, old_hex, new_hex, _, _ in spec["patches"]:
        assert len(old_hex) == 8 and len(new_hex) == 8 and old_hex != new_hex, pid
        for b in range(off, off + 4):
            assert b not in covered, f"{design_name}: overlapping patch byte at 0x{b:x}"
            covered.add(b)
    for off, ln, exp_hex, note in spec["guards"]:
        assert 1 <= ln <= 16 and len(bytes.fromhex(exp_hex)) == ln, note
        for b in range(off, off + ln):
            assert b not in covered, f"{design_name}: guard {note} overlaps patch at 0x{b:x}"

    if appfw_path is None:
        return
    raw = appfw_path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    if sha != APPFW_SHA256:
        raise SystemExit(f"appFw.so SHA-256 mismatch: got {sha}, expected {APPFW_SHA256}")
    for off, ln, exp_hex, note in spec["guards"]:
        actual = raw[off:off + ln]
        expected = bytes.fromhex(exp_hex)
        if actual != expected:
            raise SystemExit(f"{design_name} guard mismatch at 0x{off:x} ({note})")
    for pid, off, old_hex, _, _, _ in spec["patches"]:
        actual = raw[off:off + 4]
        expected = bytes.fromhex(old_hex)
        if actual != expected:
            raise SystemExit(f"{design_name} site mismatch at 0x{off:x} ({pid})")


def write_design(design_name: str) -> str:
    spec = SPECS[design_name]
    design = {
        "schema_version": 1,
        "design": design_name,
        "build": "a7iv_602",
        "camera": "ILCE-7M4 (A7 IV), firmware 6.02",
        "title": spec["title"],
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical hardware",
        "timing_note": spec["timing_note"],
        "target_library": "appFw.so",
        "persistent_writes": False,
        "caution_ids": spec["caution_ids"],
        "artifact_sha256": {"appFw.so": APPFW_SHA256},
        "patches": [
            {
                "id": pid,
                "binary": "appFw.so",
                "kind": "code" if off < 0x37aefa0 else "rodata",
                "function": fn,
                "file_off": f"0x{off:x}",
                "va": f"0x{off:x}",
                "old": old_hex,
                "new": new_hex,
                "code": off < 0x37aefa0,
                "note": note,
            }
            for pid, off, old_hex, new_hex, fn, note in spec["patches"]
        ],
        "guards": [
            {
                "binary": "appFw.so",
                "file_off": f"0x{off:x}",
                "va": f"0x{off:x}",
                "len": ln,
                "expected": exp_hex,
                "note": note,
            }
            for off, ln, exp_hex, note in spec["guards"]
        ],
    }
    txt = json.dumps(design, indent=1) + "\n"
    (DESIGNS_DIR / f"{design_name}.json").write_text(txt, encoding="utf8")
    (HERE / f"{design_name}.json").write_text(txt, encoding="utf8")
    build_id = hashlib.sha256(txt.encode("utf8")).hexdigest()[:32]

    s0_entries = [
        f"    {{ 0x{off:x}, {ln}, 0, {fmt_c_bytes(bytes.fromhex(exp_hex))}, {{ 0 }} }}, /* guard: {note} */"
        for off, ln, exp_hex, note in spec["guards"]
    ] + [
        f"    {{ 0x{off:x}, 4, 1, {fmt_c_bytes(bytes.fromhex(old_hex))}, {fmt_c_bytes(bytes.fromhex(new_hex))} }}, /* {pid} */"
        for pid, off, old_hex, new_hex, _, _ in spec["patches"]
    ]
    pb_max = max(64, len(s0_entries) + 8)
    hdr = "\n".join([
        f"/* Generated by contrib/a7iv/suppress_popups/build_suppress_popups_a7iv.py. Do not edit. */",
        f"/* appFw.so {APPFW_SHA256[:16]}... (ILCE-7M4 / A7 IV, firmware 6.02). */",
        f'#define PB_DESIGN "{design_name}"',
        '#define PB_LIB "appFw.so"',
        f'#define PB_BUILD_ID "{build_id}"',
        f"#define PB_N_S0 {len(s0_entries)}",
        "#define PB_N_DS 0",
        "#define PB_N_PTR 0",
        "#define PB_N_TREE 0",
        "#define PB_BLOCK_BYTES 0",
        f"#define PB_MAX {pb_max}",
        "static const struct pb_site pb_s0[PB_N_S0] = {",
        *s0_entries,
        "};",
        "static const struct pb_site pb_ds[1] = { { 0 } };",
        "static const u32 pb_ds_foff[1] = { 0 };",
        "static const struct pb_ptr pb_ptr[1] = { { 0 } };",
        "static const struct pb_treev pb_trees[1] = { { 0 } };",
        "static const u8 pb_block[1] = { 0 };",
        "",
    ])
    (HERE / f"expected_pb_{design_name}.h").write_text(hdr, encoding="utf8")
    return build_id


def compile_libs(design_name: str, build_id: str) -> None:
    base_flags = [
        sys.executable, "-m", "ziglang", "cc", "-target", "aarch64-linux-gnu",
        "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
        "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-builtin",
        "-fno-asynchronous-unwind-tables", "-Wl,-soname,libJit.so",
        "-Wl,--no-undefined", "-Wl,-z,now", "-g0", "-s", "-Wl,-z,max-page-size=4096",
    ]
    for lvl in (36, 37, 38):
        out_so = CT6 / "helper" / f"libJit_level{lvl}_{design_name}.so"
        subprocess.run(
            base_flags + [
                f"-DLEVEL={lvl}",
                f'-DPB_H="expected_pb_{design_name}.h"',
                f'-DPB_BUILD_ID="{build_id}"',
                "-I", str(HERE),
                str(PB_C),
                "-o", str(out_so),
            ],
            check=True,
        )
        sha = hashlib.sha256(out_so.read_bytes()).hexdigest()
        print(f"{design_name} level={lvl} size={out_so.stat().st_size} sha={sha}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Build hs10bit_a7iv_v1 and ntscpal_a7iv_v1 designs and .so helpers.")
    ap.add_argument("--appfw", type=Path, default=None, help="Optional A7 IV 6.02 appFw.so path for verification")
    ap.add_argument("--compile", action="store_true", help="Compile libJit_level{36,37,38}_*.so via ziglang")
    args = ap.parse_args()

    appfw_path = args.appfw or (Path(os.environ["A7IV_APPFW"]) if os.environ.get("A7IV_APPFW") else None)
    for design_name in SPECS:
        verify_layout_and_binary(design_name, appfw_path)
        build_id = write_design(design_name)
        print(f"wrote {design_name} build_id={build_id}")
        if args.compile:
            compile_libs(design_name, build_id)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
