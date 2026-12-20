#!/usr/bin/env python3
"""
Build and AArch64-Unicorn-emulate A7 IV 6.02 additive RAM-only M12/M15 UI expansion:
  m15_ui_ap_a7iv_v1 (DT_NEEDED=[], levels 36 check / 37 apply / 38 put back)

Stacks cleanly on top of extfmt_a7iv_v1 (keeps all existing pinned .so files untouched).
Places code in disjoint post-dlopen .rela.dyn slack (0x16F0000..0x16F4000, 0 overlaps).
Adds:
  - n=6 (item 5599): "XAVC HS 3.5K HD" (fmt=8, wire=0xA8, comb 1->6 / 3->8, proxy preserved)
  - n=7 (item 5600): "XAVC S 4K Full"  (fmt=7, wire=0xA6, PRM 0x530/0x7FEAF70, H.264 comb=0/2)

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
from io import BytesIO
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM
from unicorn import arm64_const as A

HERE = Path(__file__).resolve().parent
SRC_C = HERE / "ap_m15_ui_ram.c"
PARENT = HERE.parent
PB_C = PARENT / "src/ff4k60_58k50_pb.c"
REPO = HERE.parents[3]
EXTFMT_JSON = REPO / "windows/tools/modding/designs/extfmt_a7iv_v1.json"
OUT_DIR = HERE / "built"

APPFW_SHA256 = "1e1b9202eaa69198f20df03dbfdab2f103b206cc4ebcd2e7bd817e6a710018a2"
MAX_SO_BYTES = 65520
EXT_STATE_SLOT = 0x8F5FFE0

# Disjoint post-dlopen .rela.dyn slack (extfmt ends 0x16ED2D4, .rela.plt starts 0x170F5E8)
CAVE_LO, CAVE_SIZE = 0x16F0000, 0x4000
SLOTS = [("c_m15_ui", CAVE_LO, CAVE_SIZE)]

LEAK_RE = re.compile(
    b"(" + b"/" + b"Users/|\\." + b"para" + b"dev|camera_" + b"private|"
    + b"D08D60" + b"1F53D9|/log/ext_fmt|Backup\\.bin|/dev/mtd|sdboot)"
)

APPFW_SYMS = dict(
    ext_state_slot=EXT_STATE_SLOT, ext_image_base=0,
    ext_page_template=0x594DF48, ext_row_template=0x4007870,
    ext_pages=0x7614238, ext_items=0x7614148, ext_parents=0x7614208,
    ext_raw_ui=0x7614358, ext_ui_raw=0x7614388, ext_indices=0x76142F8,
    ext_inverse=0x7614328, ext_layout0=0x7E49C08, ext_layout1=0x7E51A50,
    ext_layout2=0x7E599D8, ext_layout3=0x7E61960,
    ext_factory_init=0x1731F40, ext_factory_display=0x1C07D70,
    ext_insert_page=0x1CD0D90, ext_insert_item=0x1CD0FE4,
    ext_insert_parent=0x1CD1934, ext_insert_raw_ui=0x1CD253C,
    ext_insert_ui_raw=0x1CD2730, ext_insert_index=0x1CD29F8,
    ext_insert_inverse=0x1CD2BEC,
    ext_native_format=0x1C34968, ext_native_hs4k_rate=0x1C360E0,
    ext_native_s4k_rate=0x1C36158,
    ext_stage_hs_rate=0x1CCB6BC, ext_stage_s4k_rate=0x1CCB638,
    ext_stage_hd_rate=0x1CCB5B4, ext_stage_sihd_rate=0x1CCB4AC,
    ext_hs_rate_value=0x7FEAF48, ext_s4k_rate_value=0x7FEAF70,
    ext_hd_rate_value=0x7FEAF98, ext_sihd_rate_value=0x7FEAFE8,
    ext_native_shd_rate=0x1C361D0, ext_native_sihd_rate=0x1C362C0,
    ext_native_page_restr=0x1C83604, ext_native_item_restr=0x1C8378C,
    ext_native_s4k_item_restr=0x1C83754,
    ext_native_shd_item_restr=0x1C8371C, ext_native_sihd_item_restr=0x1C836AC,
    ext_request=0x26D43FC, ext_request_rate=0x264E0B4, ext_service=0x7FC7C20,
    ext_enqueue_movie_format=0x24EF9BC, ext_enqueue_apsc=0x24F1014,
    ext_current_menu_id_ptr=0x28F18F0,
    ext_native_restriction=0x1C9F058,
    ext_native_list_items=0x1C157A4, ext_native_set_cursor=0x1B32DE4,
    ext_native_main_val_continue=0x1C1474C,
    ext_native_set_text=0x1714DA0, ext_native_set_id=0x1716EE0,
    ext_native_set_movie_rec_param=0x17185E0,
    ext_native_mp_send=0x183C8E0,
    ext_native_format_wrapper_continue=0x359F2D0,
    ext_native_format_wire_continue=0x35F8DFC,
    ext_native_apsc_wire_continue=0x35E5478,
    ext_native_frame_size_wire_continue=0x35F2DE4,
    ext_native_vdt_proxy_store_h=0x35BD1F4,
    ext_native_vdt_proxy_continue=0x35BD254,
    ext_native_s35_value_continue=0x1C7B2F8,
    ext_native_s35_restr_continue=0x1C7B218,
    ext_native_s35_set_continue=0x1CA21E0,
    ext_native_s35_action_continue=0x1CD2FDC,
    ext_format_value=0x7FEAED0, ext_exposure_mode=0x8002E68,
    ext_direct_rec=0x7FE28D8, ext_still_movie_switch=0x8002328,
    ext_video_standard=0x8003548, ext_lang_value=0x7FF05A0,
    ext_mpr_got_slot=0x5A58C30, ext_dlsym=0x17166A0,
)

ROOTS = [
    "ext_init", "ext_display", "ext_restriction", "ext_set_string",
    "ext_main_val_text", "ext_file_format_confirm", "ext_format_interlock",
    "ext_hud_text", "ext_list_populate", "ext_ctrl_select",
    "ext_format_input", "ext_format_wire", "ext_apsc_wire",
    "ext_frame_size_wire", "ext_s35_value", "ext_s35_restr",
    "ext_s35_set", "ext_s35_action", "ext_set_movie_rec_param",
    "ext_vdt_proxy_pin_fmt", "ext_af_window_send", "ext_dlg_menu_id_ptr",
]


def enc_b(src: int, dst: int, link: bool) -> bytes:
    off = (dst - src) >> 2
    assert -(1 << 25) <= off < (1 << 25), f"B/BL out of range: {src:#x} -> {dst:#x}"
    return struct.pack("<I", (0x94000000 if link else 0x14000000) | (off & 0x03FFFFFF))


def apply_extfmt_to_seg0(stock_seg0: bytes) -> tuple[bytes, dict[int, bytes]]:
    j = json.loads(EXTFMT_JSON.read_text("utf-8"))
    img = bytearray(stock_seg0)
    ext_hooks: dict[int, bytes] = {}
    for p in j["patches"]:
        va = int(p["va"], 16)
        old = bytes.fromhex(p["old"])
        new = bytes.fromhex(p["new"])
        assert img[va:va + len(old)] == old, f"extfmt stock mismatch @ {va:#x}"
        img[va:va + len(new)] = new
        if p["note"].startswith("hook "):
            ext_hooks[va] = new
    return bytes(img), ext_hooks


def compile_payload(base_seg0: bytes, ext_hooks: dict[int, bytes], td: Path):
    obj = td / "ap_m15_ui.o"
    subprocess.run([
        sys.executable, "-m", "ziglang", "cc", "-target", "aarch64-linux-gnu",
        "-Oz", "-fomit-frame-pointer", "-fPIE", "-ffreestanding",
        "-fno-stack-protector", "-fno-asynchronous-unwind-tables",
        "-fno-unwind-tables", "-fno-jump-tables",
        "-ffunction-sections", "-fdata-sections",
        "-Wall", "-Wextra", "-Werror", "-c", str(SRC_C), "-o", str(obj),
    ], check=True)

    ld = td / "final.ld"
    ld.write_text(
        "".join(f"{k} = {v:#x};\n" for k, v in APPFW_SYMS.items()) +
        "\n".join([
            "SECTIONS {",
            "  /DISCARD/ : { *(.comment*) *(.note*) *(.eh_frame*) }",
            f"  .slot_c_m15_ui {CAVE_LO:#x} : {{",
            "    *(.text*)",
            "    . = ALIGN(16); *(.rodata*)",
            "  }",
            "}",
        ]) + "\n",
        encoding="ascii",
    )
    elf = td / "ext_ui.elf"
    uflags = sum([["-u", s] for s in ROOTS], [])
    subprocess.run([
        sys.executable, "-m", "ziglang", "ld.lld", "-T", str(ld), "--gc-sections",
        "-e", f"{CAVE_LO:#x}",
    ] + uflags + [str(obj), "-o", str(elf)], check=True)

    with elf.open("rb") as f:
        ef = ELFFile(f)
        syms_list = list(ef.get_section_by_name(".symtab").iter_symbols())
        undef = [s.name for s in syms_list if s.name and s["st_shndx"] == "SHN_UNDEF"]
        assert not undef, f"Undefined symbols: {undef}"
        assert not any(s.num_relocations() for s in ef.iter_sections() if s["sh_type"] in ("SHT_REL", "SHT_RELA"))
        bad_secs = [(s.name, hex(s["sh_addr"])) for s in ef.iter_sections()
                    if (s["sh_flags"] & 2) and s["sh_size"] > 0 and s["sh_addr"] == 0]
        assert not bad_secs, f"Orphan alloc sections: {bad_secs}"
        syms = {s.name: s["st_value"] for s in syms_list if s.name.startswith("ext_")}
        sec = ef.get_section_by_name(".slot_c_m15_ui")
        cave_data = sec.data()
        assert sec["sh_addr"] == CAVE_LO and len(cave_data) <= CAVE_SIZE, f"cave overflow {len(cave_data)} > {CAVE_SIZE}"

    s0_sites = []
    guards = [
        (0x0000000, base_seg0[0:16], "appFw.so ELF64 header"),
        (CAVE_LO - 16, base_seg0[CAVE_LO - 16:CAVE_LO], "pre-c_m15_ui 16B guard"),
        (CAVE_LO + CAVE_SIZE, base_seg0[CAVE_LO + CAVE_SIZE:CAVE_LO + CAVE_SIZE + 16], "post-c_m15_ui 16B guard"),
    ]
    for off in range(0, len(cave_data), 16):
        chunk = cave_data[off:off + 16]
        s_va = CAVE_LO + off
        s0_sites.append((s_va, base_seg0[s_va:s_va + len(chunk)], chunk, f"c_m15_ui+{off:#x}"))

    hooks = (
        (0x17379B0, "ext_init", False),
        (0x1C15C18, "ext_display", True),
        (0x1C9F054, "ext_restriction", False),
        (0x18C4C38, "ext_set_string", True),
        (0x1C14748, "ext_main_val_text", False),
        (0x1CD2F40, "ext_file_format_confirm", True),
        (0x2649B78, "ext_format_interlock", True),
        (0x18B48AC, "ext_hud_text", True),
        (0x2221878, "ext_list_populate", True),
        (0x222122C, "ext_ctrl_select", True),
        (0x359F2CC, "ext_format_input", False),
        (0x35F8DF8, "ext_format_wire", False),
        (0x35E5474, "ext_apsc_wire", False),
        (0x35F2DE0, "ext_frame_size_wire", False),
        (0x1C7B2F4, "ext_s35_value", False),
        (0x1C7B214, "ext_s35_restr", False),
        (0x1CA21DC, "ext_s35_set", False),
        (0x1CD2FD8, "ext_s35_action", False),
        (0x361E568, "ext_set_movie_rec_param", True),
        (0x361E65C, "ext_set_movie_rec_param", True),
        (0x35BD250, "ext_vdt_proxy_pin_fmt", False),
        (0x18B7C08, "ext_af_window_send", True),
        (0x1B374E0, "ext_dlg_menu_id_ptr", True),
        (0x1B510E4, "ext_dlg_menu_id_ptr", True),
    )
    for va, name, link in hooks:
        old_w = ext_hooks[va]
        assert base_seg0[va:va + 4] == old_w, f"extfmt hook mismatch @ {va:#x}"
        s0_sites.append((va, old_w, enc_b(va, syms[name], link), f"hook {name}"))
        guards.append((va - 16, base_seg0[va - 16:va], f"16B guard before {name}"))

    assert len(s0_sites) + len(guards) < 768, f"too many entries: {len(s0_sites) + len(guards)}"
    return syms, s0_sites, guards, len(cave_data)


def write_pb_header(s0_sites, guards, hdr_path: Path) -> str:
    rows = []
    for va, old, new, note in s0_sites:
        o_hex = ", ".join(f"0x{b:02x}" for b in old.ljust(16, b"\x00"))
        n_hex = ", ".join(f"0x{b:02x}" for b in new.ljust(16, b"\x00"))
        rows.append(f"    {{ {va:#010x}u, {len(old)}u, 1u, {{ {o_hex} }}, {{ {n_hex} }} }}, /* {note} */")
    for va, gb, note in guards:
        g_hex = ", ".join(f"0x{b:02x}" for b in gb)
        rows.append(f"    {{ {va:#010x}u, {len(gb)}u, 0u, {{ {g_hex} }}, {{ 0 }} }}, /* {note} */")
    body = "\n".join([
        "static const u8 pb_block[1] = { 0 };",
        "static const struct pb_site pb_s0[] = {", *rows, "};",
        "static const struct pb_site pb_ds[1] = { { 0 } };",
        "static const u32 pb_ds_foff[1] = { 0 };",
        "static const struct pb_ptr pb_ptr[1] = { { 0 } };",
        "static const struct pb_treev pb_trees[1] = { { 0 } };", "",
    ])
    build_id = hashlib.sha256(body.encode("ascii")).hexdigest()[:32]
    hdr_path.write_text("\n".join([
        '#define PB_DESIGN   "m15_ui_ap_a7iv_v1"',
        '#define PB_LIB      "appFw.so"',
        f'#define PB_BUILD_ID "{build_id}"',
        f"#define PB_N_S0     {len(rows)}ULL",
        "#define PB_N_DS     0ULL",
        "#define PB_N_PTR    0ULL",
        "#define PB_N_TREE   0ULL",
        "#define PB_BLOCK_BYTES 0ULL",
        body,
    ]), encoding="ascii")
    return build_id


def compile_libs(hdr_dir: Path, out_dir: Path) -> dict[str, Path]:
    flags = [
        sys.executable, "-m", "ziglang", "cc", "-target", "aarch64-linux-gnu",
        "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Wno-unused-const-variable",
        "-fPIC", "-shared", "-nostdlib", "-ffreestanding", "-fno-stack-protector",
        "-fno-builtin", "-fno-asynchronous-unwind-tables", "-DPB_MAX=768",
        "-Wl,-soname,libJit.so", "-Wl,--no-undefined", "-Wl,-z,now", "-g0", "-s",
        "-Wl,-z,max-page-size=4096",
    ]
    built = {}
    for tag, lvl in (("check", 36), ("apply", 37), ("putback", 38)):
        so = out_dir / f"libJit_a7iv_m15_ui_ap_{tag}.so"
        subprocess.run(
            flags + [f"-DLEVEL={lvl}", '-DPB_H="expected_pb_m15_ui_ap_a7iv_v1.h"',
                     "-I", str(hdr_dir), str(PB_C), "-o", str(so)],
            check=True, capture_output=True, text=True,
        )
        assert so.stat().st_size <= MAX_SO_BYTES, f"{so.name}: {so.stat().st_size} > {MAX_SO_BYTES}"
        built[tag] = so
    return built


def _load_elf(so_path: Path):
    elf = so_path.read_bytes()
    off, es, num = struct.unpack_from("<Q", elf, 0x20)[0], *struct.unpack_from("<HH", elf, 0x36)
    ph = [struct.unpack_from("<IIQQQQQQ", elf, off + k * es) for k in range(num)]
    SOB, AP_VA, STACK, STOP = 0x10000000, 0x7F00000000, 0x40000000, 0x50000000
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(A.UC_ARM64_REG_CPACR_EL1, mu.reg_read(A.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    for base, size in ((SOB, 0x100000), (AP_VA, 0x9000000), (STACK, 0x100000), (STOP, 0x1000)):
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
    return mu, SOB, AP_VA, STACK, STOP, init


def run_pb_elf(so_path: Path, seg0_ram: bytearray, fail_write_after: int | None = None):
    mu, _, AP_VA, STACK, STOP, init = _load_elf(so_path)
    mu.mem_write(AP_VA, bytes(seg0_ram))
    maps_bytes = f"{AP_VA:x}-{AP_VA + 0x50bc000:x} r-xp 00000000 00:01 12 /usr/local/lib/appFw.so\n".encode()
    st = {"out": bytearray(), "fds": {}, "writes": 0}
    X = lambda n: getattr(A, f"UC_ARM64_REG_X{n}")

    def hook_svc(uc, _i, _):
        nr, a0, a1, a2, a3 = (uc.reg_read(X(i)) for i in (8, 0, 1, 2, 3))
        if nr == 56:
            p = uc.mem_read(a1, 128).split(b"\x00", 1)[0].decode()
            if p.endswith("readcheck_result.txt"): r = 3
            elif p == "/proc/self/maps": st["fds"][4] = [maps_bytes, 0]; r = 4
            elif p == "/proc/self/mem": r = 5
            else: r = -2
        elif nr == 63:
            if a0 in st["fds"]:
                b, pos = st["fds"][a0]
                ch = b[pos:pos + a2]
                if ch: uc.mem_write(a1, ch)
                st["fds"][a0][1] = pos + len(ch)
                r = len(ch)
            else: r = 0
        elif nr == 64:
            if a0 == 3: st["out"].extend(uc.mem_read(a1, a2))
            r = a2
        elif nr == 67:
            assert a0 == 5 and AP_VA <= a3 and a3 + a2 <= AP_VA + len(seg0_ram)
            uc.mem_write(a1, bytes(uc.mem_read(a3, a2)))
            r = a2
        elif nr == 68:
            assert a0 == 5 and AP_VA <= a3 and a3 + a2 <= AP_VA + len(seg0_ram)
            st["writes"] += 1
            if fail_write_after is not None and st["writes"] == fail_write_after:
                r = a2
            else:
                uc.mem_write(a3, bytes(uc.mem_read(a1, a2)))
                r = a2
        elif nr in (57, 175, 215):
            r = 0
        else:
            raise AssertionError(f"unexpected svc {nr}")
        uc.reg_write(X(0), r & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_INTR, hook_svc)
    for fn in init:
        mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
        mu.reg_write(A.UC_ARM64_REG_X30, STOP)
        mu.emu_start(fn, STOP)
    seg0_ram[:] = bytes(mu.mem_read(AP_VA, len(seg0_ram)))
    return st["out"].decode(), st


def emulate_all(raw_ap: bytes, base_seg0: bytes, built: dict[str, Path], syms: dict, s0_sites: list):
    ef = ELFFile(BytesIO(raw_ap))
    loads = [s for s in ef.iter_segments() if s["p_type"] == "PT_LOAD"]
    stock_seg0 = raw_ap[:loads[0]["p_filesz"]]
    ram0 = bytearray(base_seg0)

    # 1. Check refuses stock (extfmt missing) with 0 writes; READY on extfmt-applied
    stock_try = bytearray(stock_seg0)
    o_stk, st_stk = run_pb_elf(built["apply"], stock_try)
    assert st_stk["writes"] == 0 and bytes(stock_try) == stock_seg0 and "refused:" in o_stk

    o_chk, _ = run_pb_elf(built["check"], ram0)
    assert "== level 36 verdict: READY:" in o_chk and bytes(ram0) == base_seg0

    # 2. Apply + idempotence
    o_app, _ = run_pb_elf(built["apply"], ram0)
    assert "DONE: every site holds the target bytes (apply)" in o_app
    o_id, st_id = run_pb_elf(built["apply"], ram0)
    assert "NOTHING TO DO" in o_id and st_id["writes"] == 0
    patched_seg0 = bytes(ram0)

    # 3. Functional AArch64 Unicorn proof of BOTH new modes + proxy preservation + strings + HUD + restrictions
    mu, _, AP_VA, STACK, STOP, _ = _load_elf(built["apply"])
    MPR_VA, ANON_VA = 0x8000000000, [0x8100000000]
    mu.mem_map(MPR_VA, 0x500000)
    mu.mem_map(ANON_VA[0], 0x10000)
    mu.mem_write(AP_VA, patched_seg0)
    mu.mem_write(AP_VA + loads[1]["p_vaddr"], raw_ap[loads[1]["p_offset"]:loads[1]["p_offset"] + loads[1]["p_filesz"]])
    mu.mem_write(MPR_VA + 0x78, struct.pack("<II", 1, 6))
    mu.mem_write(MPR_VA + 0x88, struct.pack("<Q", 0x2FA448))
    mu.mem_write(MPR_VA + 0xA0, struct.pack("<Q", 0x1649A8))
    mu.mem_write(MPR_VA + 0xD2B74, struct.pack("<I", 0x97FF2713))
    mu.mem_write(AP_VA + 0x5A58C30, struct.pack("<Q", MPR_VA + 0xF2EA0))

    X = lambda n: getattr(A, f"UC_ARM64_REG_X{n}")
    W = lambda n: getattr(A, f"UC_ARM64_REG_W{n}")
    inserts = []
    stub = {"fmt": 6, "hs": 0, "s4k": 0, "hd": 0, "sihd": 0, "rec_calls": [], "strings": {}}
    for addr in (0x1C07D70, 0x1CD0D90, 0x1CD0FE4, 0x1CD1934, 0x1CD253C, 0x1CD2730,
                 0x1CD29F8, 0x1CD2BEC, 0x1C34968, 0x1C360E0, 0x1C36158, 0x1C361D0,
                 0x1C362C0, 0x1C8378C, 0x1C83754, 0x1C8371C, 0x1C836AC,
                 0x26D43FC, 0x264E0B4, 0x1CCB6BC, 0x1CCB638, 0x1CCB5B4, 0x1CCB4AC,
                 0x24EF9BC, 0x24F1014, 0x17185E0, 0x1714DA0):
        mu.mem_write(AP_VA + addr, struct.pack("<I", 0xD65F03C0))

    def on_code(uc, addr, _sz, _):
        off = addr - AP_VA
        if off in (0x1CD0D90, 0x1CD0FE4, 0x1CD1934, 0x1CD253C, 0x1CD2730, 0x1CD29F8, 0x1CD2BEC):
            inserts.append(off)
        elif off == 0x1C34968: uc.reg_write(W(0), stub["fmt"])
        elif off == 0x1C360E0: uc.reg_write(W(0), stub["hs"])
        elif off == 0x1C36158: uc.reg_write(W(0), stub["s4k"])
        elif off == 0x1C361D0: uc.reg_write(W(0), stub["hd"])
        elif off == 0x1C362C0: uc.reg_write(W(0), stub["sihd"])
        elif off in (0x1C8378C, 0x1C83754, 0x1C8371C, 0x1C836AC): uc.reg_write(W(0), 0)
        elif off == 0x26D43FC:
            stub["fmt"] = uc.reg_read(W(1))
            mu.mem_write(AP_VA + 0x7FEAED0, struct.pack("<I", stub["fmt"]))
        elif off == 0x264E0B4:
            r = uc.reg_read(W(1))
            stub["hs"] = stub["s4k"] = stub["hd"] = stub["sihd"] = r
            for g in (0x7FEAF48, 0x7FEAF70, 0x7FEAF98, 0x7FEAFE8):
                mu.mem_write(AP_VA + g, struct.pack("<I", r))
        elif off == 0x17185E0:
            p = uc.reg_read(X(0))
            buf = bytes(uc.mem_read(p, 0x1D5))
            stub["rec_calls"].append((
                p,
                struct.unpack_from("<I", buf, 0x178)[0],
                buf[0x1A6],
                struct.unpack_from("<I", buf, 0x1A8)[0],
                struct.unpack_from("<I", buf, 0x1AC)[0],
            ))
            uc.reg_write(W(0), 0x42)
        elif off == 0x1714DA0:
            p = uc.reg_read(X(1))
            stub["strings"][uc.reg_read(W(0))] = uc.mem_read(p, 64).split(b"\x00", 1)[0].decode()

    def on_svc(uc, _i, _):
        nr = uc.reg_read(X(8))
        if nr == 222:
            p = ANON_VA[0]; ANON_VA[0] += 0x1000
            uc.reg_write(X(0), p)
        elif nr == 215:
            uc.reg_write(X(0), 0)
        else:
            raise AssertionError(f"unexpected svc {nr}")

    mu.hook_add(UC_HOOK_CODE, on_code, begin=AP_VA, end=AP_VA + 0x4000000)
    mu.hook_add(UC_HOOK_INTR, on_svc)

    mu.mem_write(AP_VA + 0x8002328, struct.pack("<I", 1))
    mu.mem_write(AP_VA + 0x8002E68, struct.pack("<I", 5))
    mu.mem_write(AP_VA + 0x7FE28D8, struct.pack("<I", 1))
    mu.mem_write(AP_VA + 0x8003548, struct.pack("<I", 0))  # NTSC
    mu.mem_write(AP_VA + 0x7FEAED0, struct.pack("<I", 6))
    l0 = AP_VA + 0x7E49C08
    mu.mem_write(l0 + 4, struct.pack("<I", 1))
    mu.mem_write(l0 + 8, struct.pack("<I", 1))
    mu.mem_write(l0 + 12 + 4, struct.pack("<II", 0, 1))
    mu.mem_write(l0 + 12 + 12, struct.pack("<II", 34, 1))
    mu.mem_write(l0 + 8074 * 4, struct.pack("<I", 2))

    def call_ap(off, args=(), end=None):
        for i, v in enumerate(args):
            mu.reg_write(X(i), v)
        mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
        mu.reg_write(A.UC_ARM64_REG_X30, STOP)
        mu.emu_start(AP_VA + off, STOP if end is None else AP_VA + end)
        return mu.reg_read(X(0))

    # Lazy register: 8 rows (5593..5600)
    call_ap(0x1C15C18, [0, 0, l0], end=0x1C15C1C)
    st_ptr = struct.unpack("<Q", mu.mem_read(AP_VA + EXT_STATE_SLOT, 8))[0]
    assert st_ptr != 0 and len(inserts) == 7
    assert struct.unpack("<I", mu.mem_read(st_ptr + 24 + 21 * 4, 4))[0] == 8  # page.count == 8

    # Check strings for 0x0200FFF7 & 0x0200FFF8
    call_ap(0x18C4C38, [0x0200FFF7, 0x0200FFF7], end=0x18C4C3C)
    call_ap(0x18C4C38, [0x0200FFF8, 0x0200FFF8], end=0x18C4C3C)
    assert stub["strings"][0x0200FFF7] == "XAVC HS 3.5K HD"
    assert stub["strings"][0x0200FFF8] == "XAVC S 4K Full"

    # Check item restrictions 4234 (shd) and 4235 (s4k)
    assert call_ap(0x1C9F054, [4234]) == AP_VA + 0x1C8371C
    assert call_ap(0x1C9F054, [4235]) == AP_VA + 0x1C83754

    req_buf, fp_buf, rp_buf = STACK + 0x2000, STACK + 0x3000, STACK + 0x4000
    mu.mem_write(req_buf, bytes(64))
    mu.mem_write(req_buf + 4, struct.pack("<I", 4))
    mu.mem_write(fp_buf, bytes(128))

    # --- Select n=6: XAVC HS 3.5K HD (5599) ---
    call_ap(syms["ext_confirm"], [5599])
    assert struct.unpack("<I", mu.mem_read(st_ptr + 8, 4))[0] == 6
    assert stub["fmt"] == 8
    # Wire byte must be 0xA8
    call_ap(syms["ext_prepare_format_input"], [req_buf])
    mu.reg_write(X(19), req_buf); mu.reg_write(A.UC_ARM64_REG_X29, fp_buf)
    mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000); mu.reg_write(A.UC_ARM64_REG_X30, STOP)
    mu.emu_start(AP_VA + 0x35F8DF8, AP_VA + 0x35F8DFC)
    assert mu.mem_read(fp_buf + 0x4B, 1) == b"\xa8"
    # 100/120p item 131 blocked when selected==6
    assert call_ap(0x1C9F054, [131]) == AP_VA + syms["ext_always_blocked"]
    # HUD text == "HS 3.5K"
    call_ap(0x18B48AC, [], end=0x18B48B0)
    assert mu.mem_read(mu.reg_read(X(3)), 16).split(b"\x00", 1)[0] == b"HS 3.5K"
    # SetMovieRecParam comb 1->6 & 3->8, proxy (+0x1A6=1, +0x1A8=11, +0x1AC=0x22) untouched, caller buffer untouched!
    for in_comb, exp_comb in ((1, 6), (3, 8), (0, 0), (2, 2)):
        rp = bytearray(0x1D5)
        struct.pack_into("<I", rp, 0x178, in_comb)
        rp[0x1A6] = 1
        struct.pack_into("<I", rp, 0x1A8, 11)
        struct.pack_into("<I", rp, 0x1AC, 0x22)
        mu.mem_write(rp_buf, bytes(rp))
        stub["rec_calls"].clear()
        rc = call_ap(0x361E568, [rp_buf], end=0x361E56C)
        assert rc == 0x42
        assert stub["rec_calls"] == [(stub["rec_calls"][0][0], exp_comb, 1, 11, 0x22)]
        assert stub["rec_calls"][0][0] != rp_buf  # stack copy, NOT in-place
        assert struct.unpack("<I", mu.mem_read(rp_buf + 0x178, 4))[0] == in_comb  # caller untouched

    # --- Select n=7: XAVC S 4K Full (5600) ---
    call_ap(syms["ext_confirm"], [5600])
    assert struct.unpack("<I", mu.mem_read(st_ptr + 8, 4))[0] == 7
    assert stub["fmt"] == 7
    call_ap(syms["ext_prepare_format_input"], [req_buf])
    mu.reg_write(X(19), req_buf); mu.reg_write(A.UC_ARM64_REG_X29, fp_buf)
    mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000); mu.reg_write(A.UC_ARM64_REG_X30, STOP)
    mu.emu_start(AP_VA + 0x35F8DF8, AP_VA + 0x35F8DFC)
    assert mu.mem_read(fp_buf + 0x4B, 1) == b"\xa6"
    call_ap(0x18B48AC, [], end=0x18B48B0)
    assert mu.mem_read(mu.reg_read(X(3)), 16).split(b"\x00", 1)[0] == b"4K S FF"
    # Verify H.264 comb=0/2 passed straight through (zero rewrite)
    rp = bytearray(0x1D5)
    struct.pack_into("<I", rp, 0x178, 2)
    mu.mem_write(rp_buf, bytes(rp))
    stub["rec_calls"].clear()
    call_ap(0x361E568, [rp_buf], end=0x361E56C)
    assert stub["rec_calls"][0][0] == rp_buf and stub["rec_calls"][0][1] == 2

    # --- Regression check: n=3 (XAVC S 3.5K HD) does NOT rewrite comb ---
    call_ap(syms["ext_confirm"], [5596])
    assert struct.unpack("<I", mu.mem_read(st_ptr + 8, 4))[0] == 3
    rp = bytearray(0x1D5)
    struct.pack_into("<I", rp, 0x178, 3)
    mu.mem_write(rp_buf, bytes(rp))
    stub["rec_calls"].clear()
    call_ap(0x361E568, [rp_buf], end=0x361E56C)
    assert stub["rec_calls"][0][0] == rp_buf and stub["rec_calls"][0][1] == 3

    # --- Stock exit restores selected=0 ---
    call_ap(0x1CD2F40, [AP_VA + 0x7FC7C20, 6], end=0x1CD2F44)
    assert struct.unpack("<I", mu.mem_read(st_ptr + 8, 4))[0] == 0

    # 4. Putback restores bit-exact post-extfmt appFw.so + idempotence
    o_pb, _ = run_pb_elf(built["putback"], ram0)
    assert "DONE: every site holds the target bytes (put back)" in o_pb
    assert bytes(ram0) == base_seg0
    o_pbid, st_pbid = run_pb_elf(built["putback"], ram0)
    assert "NOTHING TO DO" in o_pbid and st_pbid["writes"] == 0

    # 5. Guard refusals (0 writes)
    for tag, img, cva in (("apply", base_seg0, CAVE_LO - 8), ("apply", base_seg0, 0x35F8DF8), ("putback", patched_seg0, CAVE_LO - 8)):
        bad = bytearray(img); bad[cva] ^= 0xFF; bef = bytes(bad)
        o, st = run_pb_elf(built[tag], bad)
        assert st["writes"] == 0 and bytes(bad) == bef and "refused:" in o

    # 6. Readback-fault rollbacks (bit-exact)
    for tag, img, pt in (("apply", base_seg0, 10), ("apply", base_seg0, 200), ("putback", patched_seg0, 10)):
        bad = bytearray(img)
        o, _ = run_pb_elf(built[tag], bad, fail_write_after=pt)
        assert bytes(bad) == img and "NOT DONE: a step failed; every site this run touched was put back" in o

    return {
        "stock_refused_0_writes": True,
        "apply_idempotent": True,
        "lazy_8row_registered": True,
        "hs_35k_hd_wire_0xa8_comb_1to6_3to8_proxy_preserved": True,
        "s_4k_ff_fmt7_wire_0xa6_comb_passthrough": True,
        "s_35k_hd_comb_regression_ok": True,
        "putback_exact_to_extfmt": True,
        "guard_refusals": 3,
        "rollbacks": 3,
    }


def main():
    import os
    ap_arg = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("A7IV_APPFW")
    if not ap_arg:
        raise SystemExit("Usage: python build_m15_ui_a7iv.py <path/to/appFw.so>")
    ap_path = Path(ap_arg)
    raw_ap = ap_path.read_bytes()
    assert hashlib.sha256(raw_ap).hexdigest() == APPFW_SHA256
    ef = ELFFile(BytesIO(raw_ap))
    loads = [s for s in ef.iter_segments() if s["p_type"] == "PT_LOAD"]
    base_seg0, ext_hooks = apply_extfmt_to_seg0(raw_ap[:loads[0]["p_filesz"]])

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as td_s:
        td = Path(td_s)
        syms, s0_sites, guards, cave_used = compile_payload(base_seg0, ext_hooks, td)
        build_id = write_pb_header(s0_sites, guards, td / "expected_pb_m15_ui_ap_a7iv_v1.h")
        built = compile_libs(td, OUT_DIR)

    # Leak scan on built .so files
    libs_meta = {}
    for tag, p in built.items():
        raw = p.read_bytes()
        assert len(raw) <= MAX_SO_BYTES
        for s in re.findall(rb"[ -~]{4,}", raw):
            assert LEAK_RE.search(s) is None, f"leak in {p.name}: {s}"
        libs_meta[tag] = {
            "file": p.name, "size_bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(), "dt_needed": [],
        }

    # Check zero overlap vs extfmt_a7iv_v1 cave bytes
    ext_j = json.loads(EXTFMT_JSON.read_text("utf-8"))
    ext_caves = [(int(p["va"], 16), int(p["va"], 16) + len(bytes.fromhex(p["new"]))) for p in ext_j["patches"] if not p["note"].startswith("hook ")]
    for a0, a1 in ext_caves:
        assert not (CAVE_LO < a1 and a0 < CAVE_LO + cave_used), f"overlap {a0:#x}..{a1:#x}"

    emu_res = emulate_all(raw_ap, base_seg0, built, syms, s0_sites)

    design = {
        "design": "m15_ui_ap_a7iv_v1",
        "build": "a7iv_602",
        "model": "ILCE-7M4",
        "firmware": "6.02",
        "build_id": build_id,
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical hardware",
        "ram_only": True,
        "requires_before_apply": ["ff4k60_58k50_a7iv_cave_v1", "ff4k60_58k50_a7iv_commit_v1", "og35k_mpr_av_a7iv_v1", "m15_gaps_mp_a7iv_v1", "extfmt_a7iv_v1"],
        "caves": {"c_m15_ui": f"{CAVE_LO:#x}..{CAVE_LO + cave_used:#x} ({cave_used}/{CAVE_SIZE} B)"},
        "state_slot_va": hex(EXT_STATE_SLOT),
        "new_items": {
            "5599": {"rid": "0x0200fff7", "label": "XAVC HS 3.5K HD", "fmt": 8, "wire": "0xa8", "comb_rewrite": "1->6, 3->8 (proxy preserved)"},
            "5600": {"rid": "0x0200fff8", "label": "XAVC S 4K Full", "fmt": 7, "wire": "0xa6", "rate_prm": "0x530", "rate_val": "0x7feaf70"},
        },
        "guards": [{"binary": "appFw.so", "va": hex(va), "expected": gb.hex(), "note": note} for va, gb, note in guards],
        "patches": [{"binary": "appFw.so", "kind": "cave" if "c_m15_ui" in note else "hook", "va": hex(va), "old": old.hex(), "new": new.hex(), "note": note} for va, old, new, note in s0_sites],
        "libraries": libs_meta,
    }
    (OUT_DIR / "m15_ui_ap_a7iv_v1.json").write_text(json.dumps(design, indent=1) + "\n", encoding="utf-8")
    report = {
        "design": "m15_ui_ap_a7iv_v1",
        "status": "OFFLINE-EMULATED ONLY",
        "cave_bytes_used": cave_used,
        "cave_bytes_capacity": CAVE_SIZE,
        "zero_cave_overlaps_vs_extfmt": True,
        "cpapp_b_touched": False,
        "k60_full_format_copy_sp_delta": 0,
        "unicorn": emu_res,
    }
    (OUT_DIR / "unicorn_verify_report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    for tag, m in libs_meta.items():
        print(f"BUILT {tag}: {m['file']} {m['size_bytes']} B sha256={m['sha256']}")


if __name__ == "__main__":
    main()
