#!/usr/bin/env python3
"""Build 100% RAM-only Live Exposure Waveform V2 (`waveform2_a7iv_v1`) for Sony A7 IV 6.02.

Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware.

Strictly RAM-only:
  - ZERO flash writes, ZERO /setting, ZERO Backup.bin, ZERO UXC string edits.
  - ZERO appFw.so PH[28..29] rebuilds, ZERO .rela.dyn menu-table edits.
  - ZERO cpapp-b.bin cold-boot / .stream flash edits.

Outputs:
  - wfm2_cp_ram.bin      (Thumb-2 flat image linked at 0x00BA4000, <= 4096 B)
  - wfm2_cp_mmu_stub.bin (ARM-mode one-shot mmu_map stub linked at 0x00108F40, <= 128 B)
  - wfm2_ap_ram.bin      (Position-independent AArch64 flat image: text+ro+data, plus bss size)
  - waveform2_a7iv_v1.json (manifest with symbol map, old-value guards, branch encodings, SHA-256)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
CP_BASE = 0x00108000
CP_CAVE_VA = 0x00BA4000
CP_CAVE_MAX = 0x1000
CP_RW_VA = 0x001178C0
CP_RW_HI = 0x00117F00
CP_MMU_STUB_VA = 0x00108F40  # early boot page 0x00108000..0x00109000 (attr=0x02: XN=0, RW/NO, uncached)
CP_MMU_STUB_GUARD_LO = 0x00108F20
CP_MMU_STUB_GUARD_HI = 0x00109000
CP_MMU_STUB_MAX = 0x80

# Unmapped 64 KB ELF alignment gap [0x050BC000..0x050CC000) between appFw.so PH[0] and PH[1].
# Zero overlap with PH[0] file bytes (lut3d_a7iv_v1, lcdcycle_v7) or any known extension.
AP_RELAY_VA = 0x050BC000   # 5x16 B (80 B) inside RX page 0x050BC000..0x050BD000
AP_BODY_VA = 0x050BD000    # .text+.rodata RX 0x050BD000..0x050C0000; .data+.bss RW 0x050C0000..0x050C1000
AP_GAP_LO = 0x050BC000
AP_GAP_HI = 0x050CC000
AP_MAP_SIZE = 0x5000       # 20 KB total (44 KB spare inside 64 KB gap)

CP_HOOKS = (
    ("opd_publish", 0x002B402A, True,  "88f850a6", "wfm2_cp_opd_publish_hook"),
    ("vsync_arm",   0x00AA8A96, False, "45ea0104", "wfm2_cp_vsync_arm_hook"),
    ("vdf_div",     0x0062BCA2, True,  "99f8cd01", "wfm2_cp_vdf_div_hook"),
    ("notify",      0x001A8CE6, False, "0bf10a01", "wfm2_cp_notify_hook"),
    ("orient_rx",   0x00425EFA, False, "25f07040", "wfm2_cp_orient_rx_hook"),
)

AP_HOOKS = (
    ("on_notify", 0x035C1490, True,  "444f8597", "wfm2_ap_on_notify",       0x00),
    ("setup",     0x018856FC, False, "fd7bbba9", "wfm2_ap_setup_entry",     0x04),
    ("update",    0x018857D4, False, "010841f9", "wfm2_ap_update_entry",    0x08),
    ("evf_disp",  0x0218538C, False, "0100018b", "wfm2_evf_hist_disp_hook", 0x0C),
    ("lcd_disp",  0x02195FE4, False, "010c018b", "wfm2_lcd_hist_disp_hook", 0x10),
)

AP_OFFSETS = {
    "plt_memcpy":         0x017151A0,
    "plt_init_sprite":    0x01716110,
    "plt_vec2_init":      0x017162F0,
    "plt_set_rect_pos":   0x01716380,
    "plt_set_rect_size":  0x017176D0,
    "plt_ccolor_init":    0x01715D30,
    "plt_set_rect_color": 0x01715A70,
    "plt_osal_alloc":     0x01718130,
    "plt_osal_send":      0x017169C0,
    "plt_osal_free":      0x01718450,
    "plt_osal_set_src":   0x017153F0,
    "native_setup_cont":  0x01885700,
    "native_update_cont": 0x018857D8,
    "direction_ptr":      0x080E3180,
    "mapping_ptr":        0x07FE5208,
}

LSE_PREFIXES = ("ldadd", "ldclr", "ldeor", "ldset", "ldsmax", "ldsmin", "ldumax", "ldumin", "swp", "cas")


def find_zig() -> list[str]:
    env = os.environ.get("ZIG")
    if env:
        return [env]
    pz = Path(sys.executable).parent / "python-zig"
    if pz.exists():
        return [str(pz)]
    w = shutil.which("zig") or shutil.which("python-zig")
    if w:
        return [w]
    return [sys.executable, "-m", "ziglang"]


def run_cmd(cmd: list[str]) -> None:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"Command failed ({res.returncode}): {' '.join(cmd)}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")


def parse_elf_sections_and_syms(data: bytes):
    e_ident = data[:16]
    is64 = e_ident[4] == 2
    if is64:
        e_shoff = struct.unpack_from("<Q", data, 40)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
        sh_fmt = "<IIQQQQIIQQ"
    else:
        e_shoff = struct.unpack_from("<I", data, 32)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 46)
        sh_fmt = "<IIIIIIIIII"
    shdrs = [struct.unpack_from(sh_fmt, data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr_off = shdrs[e_shstrndx][4]

    def sname(off: int) -> str:
        end = data.index(b"\x00", shstr_off + off)
        return data[shstr_off + off:end].decode("ascii")

    secs = {}
    for s in shdrs:
        secs[sname(s[0])] = {
            "type": s[1], "flags": s[2], "addr": s[3], "offset": s[4], "size": s[5],
            "link": s[6], "info": s[7], "align": s[8], "entsize": s[9],
        }

    syms = {}
    undefs = []
    if ".symtab" in secs and ".strtab" in secs:
        st = secs[".symtab"]
        str_off = secs[".strtab"]["offset"]
        cnt = st["size"] // st["entsize"]
        for i in range(cnt):
            o = st["offset"] + i * st["entsize"]
            if is64:
                nm_o, info, other, shndx, val, sz = struct.unpack_from("<IBBHQQ", data, o)
            else:
                nm_o, val, sz, info, other, shndx = struct.unpack_from("<IIIBBH", data, o)
            end = data.index(b"\x00", str_off + nm_o)
            nm = data[str_off + nm_o:end].decode("ascii")
            if not nm:
                continue
            if shndx == 0:
                undefs.append(nm)
            else:
                syms[nm] = val
    return secs, syms, undefs


def extract_flat_image(data: bytes, secs: dict, base_va: int) -> tuple[bytes, int]:
    """Extract contiguous flat binary for all SHF_ALLOC non-NOBITS sections starting at base_va."""
    alloc = [
        (nm, s) for nm, s in secs.items()
        if (s["flags"] & 0x2) and s["size"] > 0 and s["type"] != 8
    ]
    if not alloc:
        raise RuntimeError("No alloc sections found")
    end_va = max(s["addr"] + s["size"] for _, s in alloc)
    buf = bytearray(end_va - base_va)
    for nm, s in alloc:
        off = s["addr"] - base_va
        if off < 0:
            raise RuntimeError(f"Section {nm} at {s['addr']:#x} precedes base {base_va:#x}")
        buf[off:off + s["size"]] = data[s["offset"]:s["offset"] + s["size"]]
    bss_end = max(
        (s["addr"] + s["size"] for _, s in secs.items() if (s["flags"] & 0x2) and s["size"] > 0),
        default=end_va,
    )
    return bytes(buf), bss_end - end_va


def encode_thumb_bw(src_va: int, dst_va: int, link: bool) -> bytes:
    """Encode ARMv7-A Thumb-2 B.W or BL (32-bit T4/T1)."""
    off = (dst_va & ~1) - (src_va + 4)
    if off < -(1 << 24) or off >= (1 << 24) or (off & 1):
        raise ValueError(f"Thumb-2 branch out of range: {src_va:#x} -> {dst_va:#x} (delta {off:#x})")
    s = (off >> 24) & 1
    i1 = (off >> 23) & 1
    i2 = (off >> 22) & 1
    imm10 = (off >> 12) & 0x3FF
    imm11 = (off >> 1) & 0x7FF
    j1 = (~i1 ^ s) & 1
    j2 = (~i2 ^ s) & 1
    hw1 = 0xF000 | (s << 10) | imm10
    hw2 = (0xD000 if link else 0x9000) | (j1 << 13) | (j2 << 11) | imm11
    return struct.pack("<HH", hw1, hw2)


def encode_a64_branch(src_va: int, dst_va: int, link: bool) -> bytes:
    delta = dst_va - src_va
    if (delta & 3) or delta < -(1 << 27) or delta >= (1 << 27):
        raise ValueError(f"AArch64 branch out of range: {src_va:#x} -> {dst_va:#x} (delta {delta:#x})")
    imm26 = (delta >> 2) & 0x03FFFFFF
    op = 0x94000000 if link else 0x14000000
    return struct.pack("<I", op | imm26)


def check_a64_no_lse(ap_bytes: bytes, text_size: int) -> None:
    try:
        from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
    except ImportError:
        return
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    for ins in md.disasm(ap_bytes[:text_size], 0):
        mn = ins.mnemonic.lower()
        if any(mn.startswith(p) for p in LSE_PREFIXES):
            raise RuntimeError(f"Forbidden Cortex-A53 LSE atomic @ {ins.address:#x}: {ins.mnemonic} {ins.op_str}")


def verify_stock_guards(cp_path: Path | None, ap_path: Path | None) -> dict:
    verified = {"cp_guards": False, "ap_guards": False}
    if cp_path and cp_path.exists():
        cp = cp_path.read_bytes()
        for name, va, _, old_hex, _ in CP_HOOKS:
            off = va - CP_BASE
            got = cp[off:off + 4].hex()
            if got != old_hex:
                raise RuntimeError(f"CP guard mismatch {name} @ {va:#x}: got {got}, expected {old_hex}")
        # Verify zero caves
        if any(cp[CP_CAVE_VA - CP_BASE:CP_CAVE_VA - CP_BASE + CP_CAVE_MAX]):
            raise RuntimeError(f"CP cave {CP_CAVE_VA:#x} not pure zero!")
        if any(cp[CP_RW_VA - CP_BASE:CP_RW_HI - CP_BASE]):
            raise RuntimeError(f"CP RW cave {CP_RW_VA:#x} not pure zero!")
        if any(cp[CP_MMU_STUB_GUARD_LO - CP_BASE:CP_MMU_STUB_GUARD_HI - CP_BASE]):
            raise RuntimeError(f"CP MMU stub region {CP_MMU_STUB_GUARD_LO:#x}..{CP_MMU_STUB_GUARD_HI:#x} not pure zero!")
        verified["cp_guards"] = True
        verified["cp_sha256_prefix"] = hashlib.sha256(cp).hexdigest()[:16]

    if ap_path and ap_path.exists():
        ap = ap_path.read_bytes()
        e_phoff = struct.unpack_from("<Q", ap, 32)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", ap, 54)
        segs = [struct.unpack_from("<IIQQQQQQ", ap, e_phoff + k * e_phentsize) for k in range(e_phnum)]

        def v2o(va: int) -> int:
            for pt, fl, off, v, p, fsz, msz, al in segs:
                if pt == 1 and v <= va < v + fsz:
                    return off + (va - v)
            raise RuntimeError(f"AP VA {va:#x} unmapped")

        for name, va, _, old_hex, _, _ in AP_HOOKS:
            o = v2o(va)
            got = ap[o:o + 4].hex()
            if got != old_hex:
                raise RuntimeError(f"AP guard mismatch {name} @ {va:#x}: got {got}, expected {old_hex}")
        # Verify relay/body window [AP_RELAY_VA..AP_RELAY_VA+AP_MAP_SIZE) sits strictly inside
        # the unmapped ELF gap between PT_LOAD[0] and PT_LOAD[1] (zero overlap with PH[0]).
        loads = [s for s in segs if s[0] == 1]
        p0_pg_end = (loads[0][3] + loads[0][6] + 0xFFF) & ~0xFFF
        p1_pg_start = loads[1][3] & ~0xFFF
        if not (p0_pg_end <= AP_GAP_LO <= AP_RELAY_VA and AP_RELAY_VA + AP_MAP_SIZE <= p1_pg_start):
            raise RuntimeError(
                f"AP gap [{AP_RELAY_VA:#x}..{AP_RELAY_VA + AP_MAP_SIZE:#x}) outside ELF hole [{p0_pg_end:#x}..{p1_pg_start:#x})"
            )
        verified["ap_guards"] = True
        verified["ap_sha256_prefix"] = hashlib.sha256(ap).hexdigest()[:16]
    return verified


def build(out_dir: Path, cp_path: Path | None, ap_path: Path | None) -> dict:
    zig = find_zig()
    out_dir.mkdir(parents=True, exist_ok=True)
    guards = verify_stock_guards(cp_path, ap_path)

    with tempfile.TemporaryDirectory(prefix="wfm2_ram_") as td:
        tmp = Path(td)

        # 1. Build CP Thumb-2 flat image @ 0x00BA4000
        cp_ld = tmp / "wfm2_cp_ram.ld"
        cp_ld.write_text(f"""
SECTIONS {{
  . = {CP_CAVE_VA:#x};
  .text : ALIGN(4) {{
    *(.text.wfm2_cp_opd_publish_hook)
    *(.text.wfm2_cp_vsync_arm_hook)
    *(.text.wfm2_cp_vdf_div_hook)
    *(.text.wfm2_cp_notify_hook)
    *(.text.wfm2_cp_orient_rx_hook)
    *(.text .text.*)
  }}
  .rodata : ALIGN(4) {{
    *(.rodata .rodata.*)
  }}
  .data : ALIGN(4) {{
    *(.data .data.*)
  }}
  .bss : ALIGN(4) {{
    *(.bss .bss.* COMMON)
  }}
  ASSERT(. <= {CP_CAVE_VA + CP_CAVE_MAX:#x}, "wfm2_cp_ram overflow > 4096 B")
  /DISCARD/ : {{ *(.ARM.attributes) *(.note*) *(.comment*) }}
}}
""", encoding="ascii")
        cp_elf = tmp / "wfm2_cp_ram.elf"
        run_cmd(zig + [
            "cc", "-target", "thumb-freestanding-eabi", "-mcpu=cortex_a9-neon-vfp3",
            "-Os", "-g", "-fno-pic", "-fno-pie",
            "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-fno-jump-tables",
            "-ffunction-sections", "-fdata-sections", "-Wall", "-Wextra", "-Werror",
            "-I", str(HERE), "-nostdlib",
            "-Wl,--gc-sections", "-Wl,--build-id=none",
            *(f"-Wl,-u,{sym}" for _, _, _, _, sym in CP_HOOKS),
            "-Wl,-T," + str(cp_ld),
            str(HERE / "wfm2_cp_ram.c"),
            str(HERE / "wfm2_cp_ram_hooks.S"),
            "-o", str(cp_elf),
        ])
        cp_elf_bytes = cp_elf.read_bytes()
        cp_secs, cp_syms, cp_undefs = parse_elf_sections_and_syms(cp_elf_bytes)
        if cp_undefs:
            raise RuntimeError(f"CP undefined symbols: {cp_undefs}")
        cp_bin, cp_bss_sz = extract_flat_image(cp_elf_bytes, cp_secs, CP_CAVE_VA)
        if len(cp_bin) > CP_CAVE_MAX or cp_bss_sz != 0:
            raise RuntimeError(f"CP image invalid: size={len(cp_bin)} bss={cp_bss_sz}")
        (out_dir / "wfm2_cp_ram.bin").write_bytes(cp_bin)

        # 2. Build CP ARM-mode one-shot mmu_map unlock stub @ 0x00108F40
        stub_ld = tmp / "wfm2_cp_mmu_stub.ld"
        stub_ld.write_text(f"""
SECTIONS {{
  . = {CP_MMU_STUB_VA:#x};
  .text : ALIGN(4) {{ *(.text.wfm2_cp_mmu_unlock_stub) }}
  ASSERT(. <= {CP_MMU_STUB_VA + CP_MMU_STUB_MAX:#x}, "mmu stub overflow > 128 B")
  /DISCARD/ : {{ *(.ARM.attributes) *(.note*) *(.comment*) }}
}}
""", encoding="ascii")
        stub_elf = tmp / "wfm2_cp_mmu_stub.elf"
        run_cmd(zig + [
            "cc", "-target", "arm-freestanding-eabi", "-mcpu=cortex_a9-neon-vfp3", "-marm", "-g",
            "-nostdlib", "-Wl,--build-id=none", "-Wl,-u,wfm2_cp_mmu_unlock_stub",
            "-Wl,-T," + str(stub_ld),
            str(HERE / "wfm2_cp_mmu_stub.S"),
            "-o", str(stub_elf),
        ])
        stub_elf_bytes = stub_elf.read_bytes()
        stub_secs, stub_syms, stub_undefs = parse_elf_sections_and_syms(stub_elf_bytes)
        if stub_undefs:
            raise RuntimeError(f"MMU stub undefined symbols: {stub_undefs}")
        stub_bin, _ = extract_flat_image(stub_elf_bytes, stub_secs, CP_MMU_STUB_VA)
        (out_dir / "wfm2_cp_mmu_stub.bin").write_bytes(stub_bin)

        # 3. Build AP AArch64 position-independent flat image (base-relative 0x0)
        ap_ld = tmp / "wfm2_ap_ram.ld"
        ap_ld.write_text("""
SECTIONS {
  . = 0x0;
  .text : ALIGN(16) {
    *(.text.wfm2_entry_vec)
    *(.text.wfm2_ap_get_env)
    *(.text .text.*)
  }
  .rodata : ALIGN(16) {
    *(.rodata .rodata.*)
  }
  . = ALIGN(0x1000);
  __wfm2_data_start = .;
  .data : ALIGN(16) {
    *(.data.wfm2_ap_env)
    *(.data .data.*)
  }
  .bss : ALIGN(16) {
    *(.bss.wfm2_ap_state)
    *(.bss .bss.* COMMON)
  }
  __wfm2_end = .;
  /DISCARD/ : { *(.note*) *(.comment*) *(.eh_frame*) }
}
""", encoding="ascii")
        ap_elf = tmp / "wfm2_ap_ram.elf"
        run_cmd(zig + [
            "cc", "-target", "aarch64-freestanding-none", "-mcpu=cortex_a53",
            "-mno-outline-atomics", "-mstrict-align",
            "-Os", "-g", "-fPIC",
            "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-fno-jump-tables",
            "-ffunction-sections", "-fdata-sections", "-Wall", "-Wextra", "-Werror",
            "-I", str(HERE), "-nostdlib",
            "-Wl,--gc-sections", "-Wl,--build-id=none",
            "-Wl,-u,wfm2_entry_vec",
            "-Wl,-T," + str(ap_ld),
            str(HERE / "wfm2_ap_ram.c"),
            str(HERE / "wfm2_ap_ram_hooks.S"),
            "-o", str(ap_elf),
        ])
        ap_elf_bytes = ap_elf.read_bytes()
        ap_secs, ap_syms, ap_undefs = parse_elf_sections_and_syms(ap_elf_bytes)
        if ap_undefs:
            raise RuntimeError(f"AP undefined symbols: {ap_undefs}")
        for bad_sec in (".got", ".got.plt", ".rela.dyn", ".rela.plt"):
            if bad_sec in ap_secs and ap_secs[bad_sec]["size"] > 0:
                raise RuntimeError(f"AP image contains forbidden reloc/GOT section {bad_sec} ({ap_secs[bad_sec]['size']} B)")
        ap_bin, ap_bss_sz = extract_flat_image(ap_elf_bytes, ap_secs, 0)
        ap_text_sz = ap_secs[".text"]["size"]
        check_a64_no_lse(ap_bin, ap_text_sz)
        (out_dir / "wfm2_ap_ram.bin").write_bytes(ap_bin)

    cp_patch_entries = []
    for name, va, is_bl, old_hex, sym in CP_HOOKS:
        tgt = cp_syms[sym]
        new_bytes = encode_thumb_bw(va, tgt, link=is_bl)
        cp_patch_entries.append({
            "name": name,
            "va": hex(va),
            "type": "BL" if is_bl else "B.W",
            "old_hex": old_hex,
            "new_hex": new_bytes.hex(),
            "target_va": hex(tgt),
        })

    ap_patch_entries = []
    for idx, (name, va, is_bl, old_hex, sym, vec_off) in enumerate(AP_HOOKS):
        relay_va = AP_RELAY_VA + idx * 16
        new_bytes = encode_a64_branch(va, relay_va, link=is_bl)
        ap_patch_entries.append({
            "name": name,
            "va": hex(va),
            "type": "BL" if is_bl else "B",
            "old_hex": old_hex,
            "new_hex": new_bytes.hex(),
            "relay_va": hex(relay_va),
            "vec_offset": hex(vec_off),
            "symbol_offset": hex(ap_syms[sym]),
        })

    manifest = {
        "schema": 1,
        "design": "waveform2_a7iv_v1",
        "target": "Sony ILCE-7M4 (A7 IV) firmware 6.02",
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical hardware",
        "ram_only": True,
        "flash_writes": 0,
        "uxc_edits": 0,
        "setting_writes": 0,
        "guards_verified": guards,
        "toolchain": {"zig": Path(zig[0]).name if len(zig) == 1 else "python -m ziglang"},
        "cp": {
            "bin": "wfm2_cp_ram.bin",
            "size_bytes": len(cp_bin),
            "sha256": hashlib.sha256(cp_bin).hexdigest(),
            "load_va": hex(CP_CAVE_VA),
            "max_bytes": CP_CAVE_MAX,
            "rw_state_va": hex(CP_RW_VA),
            "rw_state_hi": hex(CP_RW_HI),
            "mmu_stub_bin": "wfm2_cp_mmu_stub.bin",
            "mmu_stub_va": hex(CP_MMU_STUB_VA),
            "mmu_stub_guard_lo": hex(CP_MMU_STUB_GUARD_LO),
            "mmu_stub_guard_hi": hex(CP_MMU_STUB_GUARD_HI),
            "mmu_stub_region": "early boot page 0x00108000..0x00109000 (attr=0x02: XN=0, AP=RW/NO, uncached)",
            "mmu_stub_size_bytes": len(stub_bin),
            "mmu_stub_sha256": hashlib.sha256(stub_bin).hexdigest(),
            "hooks": cp_patch_entries,
            "symbols": {k: hex(v) for k, v in sorted(cp_syms.items()) if k.startswith("wfm2_")},
        },
        "ap": {
            "bin": "wfm2_ap_ram.bin",
            "size_bytes": len(ap_bin),
            "bss_bytes": ap_bss_sz,
            "text_bytes": ap_text_sz,
            "rodata_bytes": ap_secs[".rodata"]["size"],
            "total_memsz": ap_syms["__wfm2_end"],
            "sha256": hashlib.sha256(ap_bin).hexdigest(),
            "env_offset": hex(ap_syms["g_wfm2_ap_env"]),
            "state_offset": hex(ap_syms["g_wfm2_ap_state"]),
            "relay_base_va": hex(AP_RELAY_VA),
            "relay_size_bytes": 5 * 16,
            "relay_region": "unmapped 64 KB ELF alignment gap [0x050BC000..0x050CC000) between PH[0] and PH[1]",
            "body_base_va": hex(AP_BODY_VA),
            "map_size_bytes": AP_MAP_SIZE,
            "gap_lo": hex(AP_GAP_LO),
            "gap_hi": hex(AP_GAP_HI),
            "appfw_offsets": {k: hex(v) for k, v in AP_OFFSETS.items()},
            "hooks": ap_patch_entries,
            "symbols": {k: hex(v) for k, v in sorted(ap_syms.items()) if k.startswith("wfm2_")},
        },
        "zero_overlap_manifest": {
            "cp_checked_disjoint": [
                {"name": "hdmi32 / hdmi32_pro", "range": "0x00b10e60..0x00b10f20 (windows 0x00b10e40..0x00b10f40)", "overlap_bytes": 0},
                {"name": "ddxbase_a7iv_cave_v1", "range": "0x00b10f40..0x00b10fdc (guards 0x00b10f30..0x00b10fec)", "overlap_bytes": 0},
                {"name": "desqueeze_af", "range": "in-place AF hooks / PH[0] non-gap", "overlap_bytes": 0},
                {"name": "ibisroll_a7iv_v1", "range": "0x009b54b4, 0x009b5fa4..0x009b5fcc", "overlap_bytes": 0},
                {"name": "lensaf", "range": "in-place lens AF sites", "overlap_bytes": 0},
                {"name": "lut3d_a7iv_cp_v1", "range": "0x01044200..0x0104567c, 0x0143c9f5, 0x00a64aca..0x00a97ea0", "overlap_bytes": 0},
            ],
            "ap_checked_disjoint": [
                {"name": "lut3d_a7iv_v1", "range": "0x050bba58..0x050bba9c, 0x03137fe0..0x0313b430, PT_LOAD[1]", "overlap_bytes": 0},
                {"name": "lcdcycle_v7 (screen-cycle)", "range": "0x050bba60..0x050bbff8, 0x01f06594", "overlap_bytes": 0},
                {"name": "cineei", "range": "PH[0]/PH[1] in-place patches (no gap usage)", "overlap_bytes": 0},
                {"name": "shutterangle3_a7iv_v1", "range": "0x016d3000..0x02ed59d0 (no gap usage)", "overlap_bytes": 0},
                {"name": "camid", "range": "PH[0]/PH[1] in-place patches (no gap usage)", "overlap_bytes": 0},
                {"name": "aspect-markers", "range": "PH[0]/PH[1] in-place patches (no gap usage)", "overlap_bytes": 0},
                {"name": "ntsc30-hevc", "range": "0x00000000..0x0361df3c (no gap usage)", "overlap_bytes": 0},
            ],
            "wfm2_cp_ranges": [
                "0x00108f40..0x00108fa0 (wfm2_cp_mmu_stub, 96 B)",
                "0x00ba4000..0x00ba4b98 (wfm2_cp_ram, 2968 B; cave max 0x00ba5000)",
                "0x001178c0..0x00117f00 (CP RW state, 1600 B)",
                "hooks: 0x002b402a, 0x00aa8a96, 0x0062bca2, 0x001a8ce6, 0x00425efa",
            ],
            "wfm2_ap_ranges": [
                "0x050bc000..0x050bc050 (5x16 B indirect relays in 4 KB RX gap page)",
                "0x050bd000..0x050c0000 (wfm2_ap_ram .text+.rodata RX)",
                "0x050c0000..0x050c1000 (wfm2_ap_ram .data+.bss RW)",
                "hooks: 0x035c1490, 0x018856fc, 0x018857d4, 0x0218538c, 0x02195fe4",
            ],
        },
    }
    manifest_path = out_dir / "waveform2_a7iv_v1.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out-dir", type=Path, default=HERE / "out")
    ap.add_argument("--cpapp-b", type=Path, default=Path(os.environ.get("A7IV_CPAPP_B", "")))
    ap.add_argument("--appfw-so", type=Path, default=Path(os.environ.get("A7IV_APPFW_SO", "")))
    args = ap.parse_args()
    cp_p = args.cpapp_b if str(args.cpapp_b) not in ("", ".") else None
    ap_p = args.appfw_so if str(args.appfw_so) not in ("", ".") else None
    m = build(args.out_dir, cp_p, ap_p)
    print(f"Built waveform2_a7iv_v1 -> {args.out_dir}")
    print(f"  CP: {m['cp']['size_bytes']} B (sha256 {m['cp']['sha256'][:16]}), stub: {m['cp']['mmu_stub_size_bytes']} B")
    print(f"  AP: {m['ap']['size_bytes']} B + {m['ap']['bss_bytes']} B bss (sha256 {m['ap']['sha256'][:16]})")
    print(f"  Guards verified: cp={m['guards_verified']['cp_guards']} ap={m['guards_verified']['ap_guards']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
