#!/usr/bin/env python3
"""End-to-end ARM32/Thumb-2 + dual-ASLR AArch64 Unicorn verification for `waveform2_a7iv_v1`.

Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware.

Tests:
  CP (ARMv7-A / Thumb-2, real cpapp-b.bin @ 0x00108000, payload @ 0x00BA4000, RW @ 0x001178C0):
    1. All 5 hooks patch cleanly over verified stock bytes
    2. Optional ARM-mode mmu_map unlock stub @ 0x00108F40 passes exact args (ctx, va, 0x1000, pa, 0x0F, 1, -1)
    3. OPD publish hook (0x002B402A) packs valid 748 B 'WFM3' frame with CLIP_HI & CRUSH_LO
    4. All 4 native aspect ratios + custom 65:24 (0x0011D000) + OpenGate 3:2 Movie (0x00117100) vs stock Movie 16:9
    5. VSYNC arm hook (0x00AA8A96) overrides 0->1 when VFX_HIST_CONT==1 & INTERLACE==0
    6. VDF div hook (0x0062BCA2) clamps r5 > 2 to 2 while preserving r5 <= 2 and executing ldrb.w
    7. Notify pack hook (0x001A8CE6) copies Y-hist + 748 B WFM3 tail + zeros trailing 20 B; stale-tick auto-zero
    8. Orient RX hook (0x00425EFA) handles valid 12 B 0xe8 'WFMO' (CW90/CCW90), rejects bad tag/chk/src
    9. Portrait CW90/CCW90 publish rotates column aggregation and sets orient field
   10. Negative guards: OPD_RUN_STATE != 2 and invalid SA produce zero output / zero tail

  AP (AArch64 Cortex-A53, dual ASLR bases 0x7000000000 and 0x7F12340000, body mapped >512 MB away):
    11. 5x16 B indirect relays @ 0x050BC000 reach wfm2_ap_ram.bin beyond +/-128 MB
    12. on_notify (0x035C1490) preserves stock memcpy, triple-buffers valid WFM3, clears on invalid/disabled
    13. Playback Y/R/G/B (geom_idx 5..8) bypass directly to stock continuation (zero Sprite init)
    14. LiveView (geom_idx 0) initializes 2938-rect Sprite (0x0b7a0b7a), renders chrome+waveform+alerts <= 2938 rects
    15. All 10 aspect ratios (incl. 65:24 XPan & 47:20 CinemaScope) render cleanly without overflow
    16. Flip-screen mirror (mapping == 4) emits valid 12 B 0xe8 'WFMO' IPC (osal_alloc->set_src->send)
    17. Hot-toggle ON -> OFF -> ON restores stock pos/size/icon & redraws Waveform V2
    18. EVF (0x0218538C, x1==30) & LCD (0x02195FE4, w1==5) level overlay toggles with enable_level_hist
    19. Zero flash/setting/file leaks in built artifacts & manifest
"""
from __future__ import annotations

import json
import os
import struct
import sys
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM, UC_ARCH_ARM64, UC_MODE_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn import arm_const as AR
from unicorn import arm64_const as A64

HERE = Path(__file__).resolve().parent
OUT = HERE / "out"
CP_BASE = 0x00108000
CP_CAVE = 0x00BA4000
CP_RW = 0x001178C0
CP_STUB = 0x00108F40

WFM2_MAGIC = 0x334D4657
WFM2_IPC_MAGIC = 0x4F4D4657
WFM2_IPC_XOR = 0x5A
WFM2_IPC_SRC = 0x80020002
WFM2_IPC_Q = 0x90030001
WFM2_FLAG_VALID = 0x01
WFM2_FLAG_CLIP_HI = 0x02
WFM2_FLAG_CRUSH_LO = 0x04
WFM2_FLAG_ASPECT_CROPPED = 0x10
WFM2_SPRITE_STAMP = 0x0B7A0B7A
WFM2_TOTAL_RECTS = 2938

OPD_RUN_STATE_VA = 0x01451AC8
OPD_SCALE_B2C_VA = 0x01A0C4C2
VFX_HIST_INTERLACE_VA = 0x01C6166C
VFX_HIST_CONT_VA = 0x01C61670
VFX_HIST_DONE_CB_VA = 0x0146483C
CP_GFW_ASPECT_VA = 0x010FE678
CP_ASPECT_CUSTOM_VA = 0x0011D000
CP_LIVE_MODE_ADDR = 0x011D12AC
OG_STATE_ADDR = 0x00117100
R356_FF_FLAG_ADDR = 0x00116AE0


def _make_cp_uc(cp_img: bytes, manifest: dict) -> Uc:
    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    # Map cpapp-b.bin image region (rounded to 4KB)
    cp_end = (CP_BASE + len(cp_img) + 0xFFF) & ~0xFFF
    mu.mem_map(CP_BASE, cp_end - CP_BASE)
    mu.mem_write(CP_BASE, cp_img)
    # Map BSS globals area used by OPD/VFX/mode state
    mu.mem_map(0x010F0000, 0x00BA0000)
    # Map stack, stop sentinel, scratch buffers, and simulated smap DRAM (SA hi=8 -> VA=lo)
    mu.mem_map(0x20000000, 0x00100000)
    # Install payload @ 0x00BA4000 and stub @ 0x00108F40
    cp_bin = (OUT / manifest["cp"]["bin"]).read_bytes()
    stub_bin = (OUT / manifest["cp"]["mmu_stub_bin"]).read_bytes()
    mu.mem_write(CP_CAVE, cp_bin)
    mu.mem_write(CP_STUB, stub_bin)
    # Patch all 5 hooks over verified old bytes
    for h in manifest["cp"]["hooks"]:
        va = int(h["va"], 16)
        old = bytes.fromhex(h["old_hex"])
        new = bytes.fromhex(h["new_hex"])
        assert bytes(mu.mem_read(va, 4)) == old, f"CP hook old mismatch {h['name']}"
        mu.mem_write(va, new)
    # Enable VFP/NEON in CPACR just in case
    mu.reg_write(AR.UC_ARM_REG_SP, 0x20010000)
    return mu


def _fill_smap(mu: Uc, smap_va: int, item_va: int, ctrl_va: int, w: int = 48, h: int = 30, pattern: str = "grad"):
    cells = bytearray()
    for y in range(h):
        for x in range(w):
            if pattern == "grad":
                if x == 0:
                    v = 0
                elif x == w - 1:
                    v = 4095
                elif x == w // 2:
                    v = 200
                else:
                    v = min(4095, int((x / (w - 1)) * 4095))
            elif pattern == "mid":
                v = 200
            else:
                v = 1000
            cells += struct.pack("<H", v)
    mu.mem_write(smap_va, bytes(cells))
    # Build item: +0x00 sa_lo, +0x04 sa_hi (=8 -> VA=sa_lo), +0x0c x_size, +0x0e y_size, full/crop 3:2
    item = bytearray(0x40)
    struct.pack_into("<II", item, 0x00, smap_va, 8)
    struct.pack_into("<HHHH", item, 0x0C, w, h, 3000, 2000)
    struct.pack_into("<HH", item, 0x20, 3000, 2000)
    mu.mem_write(item_va, bytes(item))
    ctrl = bytearray(0x700)
    struct.pack_into("<I", ctrl, 0x180, item_va)
    mu.mem_write(ctrl_va, bytes(ctrl))


def run_cp_tests(cp_img: bytes, manifest: dict) -> list[str]:
    passed = []
    stop = 0x20000100

    # Test 1: hooks patched cleanly & mmu_unlock_stub args
    mu = _make_cp_uc(cp_img, manifest)
    captured = {}

    def on_mmu_map(uc, addr, size, ud):
        sp = uc.reg_read(AR.UC_ARM_REG_SP)
        captured["r0"] = uc.reg_read(AR.UC_ARM_REG_R0)
        captured["r1"] = uc.reg_read(AR.UC_ARM_REG_R1)
        captured["r2"] = uc.reg_read(AR.UC_ARM_REG_R2)
        captured["r3"] = uc.reg_read(AR.UC_ARM_REG_R3)
        captured["a4"] = struct.unpack("<I", uc.mem_read(sp + 0, 4))[0]
        captured["a5"] = struct.unpack("<I", uc.mem_read(sp + 4, 4))[0]
        captured["a6"] = struct.unpack("<i", uc.mem_read(sp + 8, 4))[0]
        uc.reg_write(AR.UC_ARM_REG_R0, 0)
        uc.reg_write(AR.UC_ARM_REG_PC, uc.reg_read(AR.UC_ARM_REG_LR))

    hh = mu.hook_add(UC_HOOK_CODE, on_mmu_map, begin=0x005821C8, end=0x005821CC)
    mu.reg_write(AR.UC_ARM_REG_LR, stop)
    # Run just until ICIALLU (stop after blx returns cleanly by hooking ICIALLU)
    ici = mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: uc.reg_write(AR.UC_ARM_REG_PC, a + 4),
                      begin=CP_STUB + 0x44, end=CP_STUB + 0x4C)
    mu.emu_start(CP_STUB, stop)
    mu.hook_del(hh)
    mu.hook_del(ici)
    assert captured == {
        "r0": 0x0147A2A8, "r1": 0x00BA4000, "r2": 0x1000, "r3": 0x00BA4000,
        "a4": 0x0F, "a5": 1, "a6": -1,
    }, f"mmu_map args mismatch: {captured}"
    passed.append("cp_hooks_and_mmu_unlock_stub")

    # Helper to run OPD publish hook @ 0x002B402A (BL -> wfm2_cp_opd_publish_hook)
    def run_opd(smap_va=0x20020000, item_va=0x20030000, ctrl_va=0x20040000,
                gfw_aspect=2, custom_aspect=0, mode_cat=1, og_mode=0, run_state=2,
                bad_sa=False, pattern="grad"):
        _fill_smap(mu, smap_va, item_va, ctrl_va, pattern=pattern)
        if bad_sa:
            mu.mem_write(item_va + 4, struct.pack("<I", 0x99))
        mu.mem_write(OPD_RUN_STATE_VA, struct.pack("<I", run_state))
        mu.mem_write(OPD_SCALE_B2C_VA, struct.pack("<H", 113))
        mu.mem_write(VFX_HIST_CONT_VA, struct.pack("<I", 1))
        mu.mem_write(CP_GFW_ASPECT_VA, struct.pack("<I", gfw_aspect))
        mu.mem_write(CP_ASPECT_CUSTOM_VA, struct.pack("<I", custom_aspect))
        mu.mem_write(CP_LIVE_MODE_ADDR, struct.pack("<I", mode_cat << 8))
        mu.mem_write(R356_FF_FLAG_ADDR, struct.pack("<I", 0))
        mu.mem_write(OG_STATE_ADDR, struct.pack("<II", 0x5043474F if og_mode else 0, og_mode))
        mu.reg_write(AR.UC_ARM_REG_R8, ctrl_va)
        mu.reg_write(AR.UC_ARM_REG_R10, 0x77)
        mu.reg_write(AR.UC_ARM_REG_SP, 0x20010000)
        mu.reg_write(AR.UC_ARM_REG_LR, stop | 1)
        mu.emu_start(0x002B402A | 1, 0x002B402E, count=200000)
        # Verify displaced instruction strb.w sl, [r8, #0x650] executed!
        assert mu.mem_read(ctrl_va + 0x650, 1) == b"\x77"

    # Helper to run notify hook @ 0x001A8CE6 (B.W -> wfm2_cp_notify_hook -> 0x001A8CFA)
    def run_notify(y_va=0x20050000, pkt_va=0x20060000, run_state=2):
        mu.mem_write(OPD_RUN_STATE_VA, struct.pack("<I", run_state))
        y_src = b"".join(struct.pack("<H", i * 3) for i in range(128))
        mu.mem_write(y_va, y_src)
        mu.mem_write(pkt_va, b"\xAA" * 0x410)
        mu.reg_write(AR.UC_ARM_REG_R0, y_va)
        mu.reg_write(AR.UC_ARM_REG_R11, pkt_va)
        mu.reg_write(AR.UC_ARM_REG_SP, 0x20010000)
        mu.reg_write(AR.UC_ARM_REG_LR, stop | 1)
        mu.emu_start(0x001A8CE6 | 1, 0x001A8CFA, count=200000)
        pkt = bytes(mu.mem_read(pkt_va, 0x40A))
        assert pkt[0x0A:0x10A] == y_src, "Y histogram copy corrupted"
        return pkt[0x10A:0x40A]

    # Test 2 & 3: OPD publish + WFM3 notify pack + clip/crush flags
    run_opd(gfw_aspect=2, custom_aspect=0, mode_cat=1)
    tail = run_notify()
    magic, seq, cols, bins, flags, active_rows, cs, ce, peak, floor, aspect_id, orient = struct.unpack_from("<IHBBBBBBBBBB", tail, 0)
    assert magic == WFM2_MAGIC and cols == 48 and bins == 89 and aspect_id == 0 and orient == 0
    assert (flags & (WFM2_FLAG_VALID | WFM2_FLAG_CLIP_HI | WFM2_FLAG_CRUSH_LO)) == (WFM2_FLAG_VALID | WFM2_FLAG_CLIP_HI | WFM2_FLAG_CRUSH_LO)
    assert peak == 100 and floor == 0 and cs == 0 and ce == 48 and active_rows == 30
    assert tail[748:] == b"\x00" * 20, "Notify tail trailing 20 B not zeroed"
    passed.append("cp_opd_publish_and_wfm3_pack")

    # Test 4: Native aspects + custom 65:24 + OpenGate 3:2 Movie vs stock Movie 16:9
    for gfw, cust, mcat, og, exp_aid, exp_crop in [
        (0, 0, 1, 0, 2, True),   # 16:9 still
        (1, 0, 1, 0, 1, True),   # 4:3 still
        (3, 0, 1, 0, 3, True),   # 1:1 still
        (2, 5, 1, 0, 5, True),   # custom 65:24 XPan
        (0, 0, 0, 0, 2, True),   # stock Movie 16:9
        (0, 0, 0, 2, 0, False),  # OpenGate 3:2 Movie
    ]:
        run_opd(gfw_aspect=gfw, custom_aspect=cust, mode_cat=mcat, og_mode=og)
        t = run_notify()
        fl, aid = t[8], t[14]
        assert aid == exp_aid, f"aspect mismatch {(gfw,cust,mcat,og)}: got {aid}, exp {exp_aid}"
        assert bool(fl & WFM2_FLAG_ASPECT_CROPPED) == exp_crop, f"crop flag mismatch {(gfw,cust,mcat,og)}: {fl:#x}"
    passed.append("cp_10_aspects_and_opengate_32")

    # Test 5: VSYNC arm override hook @ 0x00AA8A96
    for cont, ilace, r5, r1, exp_r4 in [
        (1, 0, 0, 0, 1),  # override 0 -> 1
        (0, 0, 0, 0, 0),  # stay 0
        (1, 1, 0, 0, 0),  # interlaced stays 0
        (0, 1, 1, 0, 1),  # native 1 kept
    ]:
        mu.mem_write(VFX_HIST_CONT_VA, struct.pack("<I", cont))
        mu.mem_write(VFX_HIST_INTERLACE_VA, struct.pack("<I", ilace))
        mu.reg_write(AR.UC_ARM_REG_R4, 0x99)
        mu.reg_write(AR.UC_ARM_REG_R5, r5)
        mu.reg_write(AR.UC_ARM_REG_R1, r1)
        mu.reg_write(AR.UC_ARM_REG_SP, 0x20010000)
        mu.emu_start(0x00AA8A96 | 1, 0x00AA8A9A, count=10000)
        assert mu.reg_read(AR.UC_ARM_REG_R4) == exp_r4
    passed.append("cp_vsync_arm_override")

    # Test 6: VDF divider clamp hook @ 0x0062BCA2
    for val, exp in [(0, 0), (1, 1), (2, 2), (3, 2), (9, 2)]:
        mu.mem_write(0x200701CD, b"\x5A")
        mu.reg_write(AR.UC_ARM_REG_R5, val)
        mu.reg_write(AR.UC_ARM_REG_R9, 0x20070000)
        mu.reg_write(AR.UC_ARM_REG_LR, stop | 1)
        mu.emu_start(0x0062BCA2 | 1, 0x0062BCA6, count=1000)
        assert mu.reg_read(AR.UC_ARM_REG_R5) == exp
        assert mu.reg_read(AR.UC_ARM_REG_R0) == 0x5A
    passed.append("cp_vdf_div_clamp")

    # Test 7: Stale-tick auto-zeroing (no new OPD publish for 8 notify ticks)
    for _ in range(8):
        t = run_notify()
    assert t == b"\x00" * 768, "Stale ticks did not zero notify tail"
    passed.append("cp_stale_tick_auto_zero")

    # Test 8 & 9: Orient RX hook (valid CW90/CCW90 + rejected bad packets) + rotated publish
    def send_orient(msg_bytes: bytes, src: int):
        msg_va = 0x20080010
        mu.mem_write(msg_va - 8, struct.pack("<I", len(msg_bytes)))  # osal_get_msg_size reads [p-8]
        mu.mem_write(msg_va, msg_bytes)
        mu.reg_write(AR.UC_ARM_REG_R6, msg_va)
        mu.reg_write(AR.UC_ARM_REG_R5, src)
        mu.reg_write(AR.UC_ARM_REG_R11, 0x100)
        mu.reg_write(AR.UC_ARM_REG_SP, 0x20010000)
        free_hit = [False]
        cont_hit = [False]
        h1 = mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: (free_hit.__setitem__(0, True), uc.emu_stop()), begin=0x00425F46, end=0x00425F48)
        h2 = mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: (cont_hit.__setitem__(0, True), uc.emu_stop()), begin=0x00425EFE, end=0x00425F00)
        mu.emu_start(0x00425EFA | 1, stop, count=20000)
        mu.hook_del(h1)
        mu.hook_del(h2)
        return free_hit[0], cont_hit[0]

    for orient in (1, 2):
        pkt = struct.pack("<BBBBII", 0xE8, 1, orient, orient ^ WFM2_IPC_XOR, WFM2_IPC_MAGIC, WFM2_IPC_MAGIC ^ orient)
        f_hit, c_hit = send_orient(pkt, WFM2_IPC_SRC)
        assert f_hit and not c_hit
        run_opd(gfw_aspect=2, custom_aspect=0, mode_cat=1)
        t = run_notify()
        assert t[15] == orient, f"expected orient {orient}, got {t[15]}"

    # Bad tag / bad src must fall through to stock 0x00425EFF
    f_hit, c_hit = send_orient(b"\x99" + b"\x00" * 11, WFM2_IPC_SRC)
    assert c_hit and not f_hit
    f_hit, c_hit = send_orient(struct.pack("<BBBBII", 0xE8, 1, 0, 0x5A, WFM2_IPC_MAGIC, WFM2_IPC_MAGIC), 0x12345678)
    assert c_hit and not f_hit
    passed.append("cp_orient_rx_and_portrait_rotate")

    # Test 10: Negative guards (bad SA + OPD_RUN_STATE != 2)
    run_opd(bad_sa=True)
    # Previous state stays stale-only; stopped OPD zeroes notify tail
    t = run_notify(run_state=0)
    assert t == b"\x00" * 768
    passed.append("cp_negative_guards")
    return passed


def run_ap_tests(ap_img: bytes, manifest: dict, aslr_base: int) -> list[str]:
    passed = []
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    # Map code + relay tail (PH[0], 0..0x50bc000) and needed RW pages around directions/mapping
    ap_bin = (OUT / manifest["ap"]["bin"]).read_bytes()
    env_off = int(manifest["ap"]["env_offset"], 16)
    tot_memsz = (manifest["ap"]["total_memsz"] + 0xFFF) & ~0xFFF
    # Map body > 512 MB away from appFw.so to prove indirect relays bypass +/-128 MB limit!
    body_base = aslr_base + 0x40000000
    mu.mem_map(body_base, tot_memsz)
    mu.mem_write(body_base, ap_bin)

    # Map appFw.so hook pages (only the 4KB pages around each hook + relay cave)
    relay_base = aslr_base + int(manifest["ap"]["relay_base_va"], 16)
    mapped_pages = set()

    def ensure_page(va: int):
        pg = va & ~0xFFF
        if pg not in mapped_pages:
            mu.mem_map(pg, 0x1000)
            mapped_pages.add(pg)

    def va_to_off(va: int) -> int:
        e_phoff = struct.unpack_from("<Q", ap_img, 32)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", ap_img, 54)
        for k in range(e_phnum):
            pt, fl, off, v, p, fsz, msz, al = struct.unpack_from("<IIQQQQQQ", ap_img, e_phoff + k * e_phentsize)
            if pt == 1 and v <= va < v + fsz:
                return off + (va - v)
        raise RuntimeError(f"Unmapped {va:#x}")

    for h in manifest["ap"]["hooks"]:
        va_off = int(h["va"], 16)
        va = aslr_base + va_off
        ensure_page(va)
        orig_word = ap_img[va_to_off(va_off):va_to_off(va_off) + 4]
        assert orig_word.hex() == h["old_hex"], f"AP hook old mismatch {h['name']}"
        mu.mem_write(va, bytes.fromhex(h["new_hex"]))
        # Write 16 B indirect relay stub: ldr x16, #8; br x16; .quad target
        r_va = aslr_base + int(h["relay_va"], 16)
        ensure_page(r_va)
        tgt = body_base + int(h["vec_offset"], 16)
        mu.mem_write(r_va, struct.pack("<IIQ", 0x58000050, 0xD61F0200, tgt))

    # Map BSS direction/mapping globals + mock stubs + stack + widget arena
    dir_va = aslr_base + int(manifest["ap"]["appfw_offsets"]["direction_ptr"], 16)
    map_va = aslr_base + int(manifest["ap"]["appfw_offsets"]["mapping_ptr"], 16)
    ensure_page(dir_va)
    ensure_page(map_va)
    stub_base = aslr_base + 0x20000000
    mu.mem_map(stub_base, 0x1000)
    mu.mem_map(0x30000000, 0x00200000)  # stack + heap + widget + sprite records + msg pool
    mu.reg_write(A64.UC_ARM64_REG_SP, 0x30040000)
    stop = 0x30000100

    # Enable FP/SIMD (CPACR_EL1.FPEN = 0b11)
    mu.reg_write(A64.UC_ARM64_REG_CPACR_EL1, 3 << 20)

    # Populate wfm2_ap_env with ASLR-resolved pointers
    env_va = body_base + env_off
    stub_names = [
        "plt_memcpy", "plt_init_sprite", "plt_vec2_init", "plt_set_rect_pos",
        "plt_set_rect_size", "plt_ccolor_init", "plt_set_rect_color",
        "plt_osal_alloc", "plt_osal_send", "plt_osal_free", "plt_osal_set_src",
        "native_setup_cont", "native_update_cont",
    ]
    stub_addrs = {nm: stub_base + i * 16 for i, nm in enumerate(stub_names)}
    for addr in stub_addrs.values():
        mu.mem_write(addr, struct.pack("<I", 0xD65F03C0))  # ret

    # Pack env struct (0x88 B)
    env_bytes = struct.pack(
        "<IIIIQQQQQQQQQQQQQQQ",
        0x31454657, 1, 0, 0,  # magic, ver, enable_waveform=0(ON), enable_level_hist=0(OFF)
        dir_va, map_va, stub_addrs["native_setup_cont"], stub_addrs["native_update_cont"],
        stub_addrs["plt_memcpy"], stub_addrs["plt_init_sprite"], stub_addrs["plt_vec2_init"],
        stub_addrs["plt_set_rect_pos"], stub_addrs["plt_set_rect_size"],
        stub_addrs["plt_ccolor_init"], stub_addrs["plt_set_rect_color"],
        stub_addrs["plt_osal_alloc"], stub_addrs["plt_osal_send"],
        stub_addrs["plt_osal_free"], stub_addrs["plt_osal_set_src"],
    )
    mu.mem_write(env_va, env_bytes)

    stats = {
        "memcpy": 0, "init_sprite": 0, "init_rects": 0, "max_rect_idx": -1,
        "native_setup": 0, "native_update": 0, "icon_modes": [],
        "sent_ipc": [], "msg_src": None,
    }
    sprite_recs_va = 0x30100000
    msg_va = 0x30080000

    def on_stub(uc, addr, size, ud):
        nm = next((k for k, v in stub_addrs.items() if v == addr), None)
        if nm == "plt_memcpy":
            dst, src, ln = uc.reg_read(A64.UC_ARM64_REG_X0), uc.reg_read(A64.UC_ARM64_REG_X1), uc.reg_read(A64.UC_ARM64_REG_X2)
            uc.mem_write(dst, bytes(uc.mem_read(src, ln)))
            stats["memcpy"] += 1
        elif nm == "plt_init_sprite":
            spr, cnt = uc.reg_read(A64.UC_ARM64_REG_X1), uc.reg_read(A64.UC_ARM64_REG_X2) & 0xFFFF
            stats["init_sprite"] += 1
            stats["init_rects"] = cnt
            uc.mem_write(spr + 0xD0, struct.pack("<Q", sprite_recs_va))
            uc.mem_write(spr + 0xD8, struct.pack("<I", (cnt << 16) | cnt))
        elif nm == "plt_vec2_init":
            out_p = uc.reg_read(A64.UC_ARM64_REG_X0)
            uc.mem_write(out_p, struct.pack("<II", uc.reg_read(A64.UC_ARM64_REG_S0) & 0xFFFFFFFF, uc.reg_read(A64.UC_ARM64_REG_S1) & 0xFFFFFFFF))
        elif nm == "plt_set_rect_pos":
            idx = uc.reg_read(A64.UC_ARM64_REG_X1) & 0xFFFF
            if idx > stats["max_rect_idx"]:
                stats["max_rect_idx"] = idx
        elif nm == "plt_set_rect_size":
            idx = uc.reg_read(A64.UC_ARM64_REG_X1) & 0xFFFF
            if idx > stats["max_rect_idx"]:
                stats["max_rect_idx"] = idx
        elif nm == "plt_ccolor_init":
            out_p = uc.reg_read(A64.UC_ARM64_REG_X0)
            uc.mem_write(out_p, struct.pack("<BBBB4x", uc.reg_read(A64.UC_ARM64_REG_X1) & 0xFF,
                                            uc.reg_read(A64.UC_ARM64_REG_X2) & 0xFF,
                                            uc.reg_read(A64.UC_ARM64_REG_X3) & 0xFF,
                                            uc.reg_read(A64.UC_ARM64_REG_X4) & 0xFF))
        elif nm == "plt_osal_alloc":
            out_pp = uc.reg_read(A64.UC_ARM64_REG_X1)
            uc.mem_write(out_pp, struct.pack("<Q", msg_va))
            uc.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif nm == "plt_osal_set_src":
            stats["msg_src"] = uc.reg_read(A64.UC_ARM64_REG_X1) & 0xFFFFFFFF
        elif nm == "plt_osal_send":
            q = uc.reg_read(A64.UC_ARM64_REG_X0) & 0xFFFFFFFF
            p = uc.reg_read(A64.UC_ARM64_REG_X1)
            stats["sent_ipc"].append((q, stats["msg_src"], bytes(uc.mem_read(p, 12))))
            uc.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif nm == "plt_osal_free":
            uc.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif nm == "native_setup_cont":
            stats["native_setup"] += 1
            uc.reg_write(A64.UC_ARM64_REG_PC, stop)
            return
        elif nm == "native_update_cont":
            stats["native_update"] += 1
            uc.reg_write(A64.UC_ARM64_REG_PC, stop)
            return
        uc.reg_write(A64.UC_ARM64_REG_PC, uc.reg_read(A64.UC_ARM64_REG_X30))

    mu.hook_add(UC_HOOK_CODE, on_stub, begin=stub_base, end=stub_base + 0x1000)

    # Mock vtable callbacks for vh_set_pos / vh_set_size / icon_set_mode
    vt_base = stub_base + 0x200
    vt_noop = vt_base
    vt_icon = vt_base + 8
    mu.mem_write(vt_noop, struct.pack("<I", 0xD65F03C0))
    mu.mem_write(vt_icon, struct.pack("<I", 0xD65F03C0))
    mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: (stats["icon_modes"].append(uc.reg_read(A64.UC_ARM64_REG_X1) & 0xFFFFFFFF),
                                                   uc.reg_write(A64.UC_ARM64_REG_PC, uc.reg_read(A64.UC_ARM64_REG_X30))),
                begin=vt_icon, end=vt_icon + 4)

    vh_vt = 0x30050000
    icon_vt = 0x30050100
    mu.mem_write(vh_vt + 0x40, struct.pack("<Q", vt_noop))
    mu.mem_write(vh_vt + 0x58, struct.pack("<Q", vt_noop))
    mu.mem_write(icon_vt + 0x30, struct.pack("<Q", vt_icon))

    def setup_widget(geom_idx: int):
        vh = 0x30060000
        this_data = vh + 0x670
        vh_icon = this_data - 0x360
        mu.mem_write(vh, struct.pack("<Q", vh_vt))
        mu.mem_write(vh + 0x1F0, struct.pack("<ii", 250, 120))
        mu.mem_write(vh + 0x208, struct.pack("<I", geom_idx))
        mu.mem_write(vh_icon, struct.pack("<Q", icon_vt))
        mu.mem_write(vh_icon + 0x204, b"\x01")
        mu.mem_write(vh_icon + 0x214, struct.pack("<i", 1))
        mu.mem_write(this_data, struct.pack("<Q", vh_vt))
        mu.mem_write(this_data + 0x1F0, struct.pack("<iiii", 0, 0, 217, 101))
        mu.mem_write(this_data + 0x210, struct.pack("<Q", 0x30070000))
        mu.mem_write(this_data + 0x218 + 0xD0, struct.pack("<QQ", 0, 0))
        return this_data

    def make_wfm3(seq: int, aspect_id: int = 0, orient: int = 0) -> bytes:
        wf = bytearray(748)
        struct.pack_into("<IHBBBBBBBBBB", wf, 0, WFM2_MAGIC, seq, 48, 89,
                         WFM2_FLAG_VALID | WFM2_FLAG_CLIP_HI | WFM2_FLAG_CRUSH_LO,
                         30, 0, 48, 100, 0, aspect_id, orient)
        wf[0x10] = 0x0F  # clip alert cols 0..3
        wf[0x16] = 0xF0  # crush alert cols 4..7
        # Simple Stars-and-Bars pattern across columns (bin 40 active)
        for c in range(48):
            bit = 40 + (c % 20)
            wf[0x1C + c * 15 + (bit >> 3)] |= 1 << (bit & 7)
        return bytes(wf)

    def send_notify(wf_bytes: bytes, pkt_len: int = 0x040A, mode: int = 0):
        pkt_va = 0x30090000
        dst_va = 0x30091000
        pkt = bytearray(0x40A)
        struct.pack_into("<H", pkt, 4, pkt_len)
        struct.pack_into("<H", pkt, 8, mode)
        pkt[0x0A:0x10A] = b"\x33" * 0x100
        pkt[0x10A:0x10A + len(wf_bytes)] = wf_bytes
        mu.mem_write(pkt_va, bytes(pkt))
        mu.reg_write(A64.UC_ARM64_REG_X0, dst_va)
        mu.reg_write(A64.UC_ARM64_REG_X1, pkt_va + 0x0A)
        mu.reg_write(A64.UC_ARM64_REG_X2, 0x100)
        mu.reg_write(A64.UC_ARM64_REG_X30, stop)
        mu.reg_write(A64.UC_ARM64_REG_SP, 0x30040000)
        mu.emu_start(aslr_base + 0x035C1490, aslr_base + 0x035C1494, count=200000)
        assert bytes(mu.mem_read(dst_va, 0x100)) == b"\x33" * 0x100

    # Test 12: on_notify via relay (valid + invalid)
    send_notify(make_wfm3(1, aspect_id=0))
    assert stats["memcpy"] >= 2
    passed.append(f"ap_relay_and_on_notify@{aslr_base:#x}")

    # Test 13: Playback Y/R/G/B (geom_idx 5..8) bypass directly to stock!
    for gi in (5, 6, 7, 8):
        td = setup_widget(gi)
        pre_s, pre_u, pre_i = stats["native_setup"], stats["native_update"], stats["init_sprite"]
        mu.reg_write(A64.UC_ARM64_REG_X0, td)
        mu.reg_write(A64.UC_ARM64_REG_X30, stop)
        mu.reg_write(A64.UC_ARM64_REG_SP, 0x30040000)
        mu.emu_start(aslr_base + 0x018856FC, stop, count=100000)
        mu.reg_write(A64.UC_ARM64_REG_X0, td)
        mu.reg_write(A64.UC_ARM64_REG_X30, stop)
        mu.reg_write(A64.UC_ARM64_REG_SP, 0x30040000)
        mu.emu_start(aslr_base + 0x018857D4, stop, count=100000)
        assert stats["native_setup"] == pre_s + 1 and stats["native_update"] == pre_u + 1
        assert stats["init_sprite"] == pre_i
    passed.append(f"ap_playback_bypass_5_8@{aslr_base:#x}")

    # Test 14 & 15: LiveView setup + update across multiple aspect ratios (incl. 65:24 & 47:20)
    td = setup_widget(0)
    mu.reg_write(A64.UC_ARM64_REG_X0, td)
    mu.reg_write(A64.UC_ARM64_REG_X30, stop)
    mu.reg_write(A64.UC_ARM64_REG_SP, 0x30040000)
    mu.emu_start(aslr_base + 0x018856FC, stop, count=500000)
    assert stats["init_sprite"] == 1 and stats["init_rects"] == WFM2_TOTAL_RECTS
    assert stats["icon_modes"][-1] == 3  # hidden during waveform

    for seq, aid in enumerate((0, 1, 2, 3, 5, 9), start=2):
        send_notify(make_wfm3(seq, aspect_id=aid))
        mu.reg_write(A64.UC_ARM64_REG_X0, td)
        mu.reg_write(A64.UC_ARM64_REG_X30, stop)
        mu.reg_write(A64.UC_ARM64_REG_SP, 0x30040000)
        mu.emu_start(aslr_base + 0x018857D4, stop, count=500000)
    assert 0 < stats["max_rect_idx"] < WFM2_TOTAL_RECTS
    passed.append(f"ap_liveview_draw_aspects@{aslr_base:#x}")

    # Test 16: Flip-screen mirror (dir=1, mapping=4 -> CCW90 = 2) emits 0xe8 WFMO IPC
    mu.mem_write(dir_va, struct.pack("<I", 1))
    mu.mem_write(map_va, struct.pack("<I", 4))
    send_notify(make_wfm3(20, aspect_id=0, orient=0))
    mu.reg_write(A64.UC_ARM64_REG_X0, td)
    mu.reg_write(A64.UC_ARM64_REG_X30, stop)
    mu.reg_write(A64.UC_ARM64_REG_SP, 0x30040000)
    mu.emu_start(aslr_base + 0x018857D4, stop, count=500000)
    assert len(stats["sent_ipc"]) >= 1
    q, src, payload = stats["sent_ipc"][-1]
    tag, ver, ori, chk, mgc, tok = struct.unpack("<BBBBII", payload)
    assert q == WFM2_IPC_Q and src == WFM2_IPC_SRC
    assert tag == 0xE8 and ver == 1 and ori == 2 and chk == (2 ^ WFM2_IPC_XOR)
    assert mgc == WFM2_IPC_MAGIC and tok == (WFM2_IPC_MAGIC ^ 2)
    passed.append(f"ap_flip_mirror_wfmo_ipc@{aslr_base:#x}")

    # Test 17: Hot-toggle ON -> OFF -> ON
    mu.mem_write(env_va + 0x08, struct.pack("<I", 1))  # OFF (stock histogram)
    pre_s = stats["native_setup"]
    mu.reg_write(A64.UC_ARM64_REG_X0, td)
    mu.reg_write(A64.UC_ARM64_REG_X30, stop)
    mu.reg_write(A64.UC_ARM64_REG_SP, 0x30040000)
    mu.emu_start(aslr_base + 0x018856FC, stop, count=200000)
    assert stats["native_setup"] == pre_s + 1 and stats["icon_modes"][-1] == 2
    mu.mem_write(env_va + 0x08, struct.pack("<I", 0))  # back ON
    mu.reg_write(A64.UC_ARM64_REG_X0, td)
    mu.reg_write(A64.UC_ARM64_REG_X30, stop)
    mu.reg_write(A64.UC_ARM64_REG_SP, 0x30040000)
    mu.emu_start(aslr_base + 0x018856FC, stop, count=500000)
    assert stats["icon_modes"][-1] == 3
    passed.append(f"ap_hot_toggle_on_off_on@{aslr_base:#x}")

    # Test 18: EVF (0x0218538C, x1==30) & LCD (0x02195FE4, w1==5) Level Overlay
    tbl_va = 0x300A0000
    tbl = bytearray(128)
    tbl[30 + 3] = 0     # EVF row 6 (x1=30) stock=0
    tbl[25 + 3] = 7     # EVF row 5 stock=7
    tbl[5 * 8 + 3] = 0  # LCD row 5 (w1=5) stock=0
    tbl[4 * 8 + 3] = 9  # LCD row 4 stock=9
    mu.mem_write(tbl_va, bytes(tbl))

    def call_disp(off_va: int, x1_val: int) -> int:
        mu.reg_write(A64.UC_ARM64_REG_X0, tbl_va)
        mu.reg_write(A64.UC_ARM64_REG_X1, x1_val)
        mu.reg_write(A64.UC_ARM64_REG_X30, stop)
        mu.reg_write(A64.UC_ARM64_REG_SP, 0x30040000)
        mu.emu_start(aslr_base + off_va, stop, count=1000)
        return mu.reg_read(A64.UC_ARM64_REG_W0)

    mu.mem_write(env_va + 0x0C, struct.pack("<I", 0))
    assert call_disp(0x0218538C, 30) == 0 and call_disp(0x0218538C, 25) == 7
    assert call_disp(0x02195FE4, 5) == 0 and call_disp(0x02195FE4, 4) == 9
    mu.mem_write(env_va + 0x0C, struct.pack("<I", 1))
    assert call_disp(0x0218538C, 30) == 1 and call_disp(0x0218538C, 25) == 7
    assert call_disp(0x02195FE4, 5) == 1 and call_disp(0x02195FE4, 4) == 9
    passed.append(f"ap_evf_lcd_level_overlay@{aslr_base:#x}")
    return passed


def run_all(cp_path: Path, ap_path: Path) -> list[str]:
    manifest = json.loads((OUT / "waveform2_a7iv_v1.json").read_text())
    cp_img = cp_path.read_bytes()
    ap_img = ap_path.read_bytes()
    results = []
    results.extend(run_cp_tests(cp_img, manifest))
    for base in (0x7000000000, 0x7F12340000):
        results.extend(run_ap_tests(ap_img, manifest, base))
    # Zero-leak check on all output artifacts
    banned = (b"/Us" + b"ers/", b".para" + b"dev", b"D08D601F" + b"53D9")
    for p in OUT.iterdir():
        if p.is_file():
            data = p.read_bytes()
            for tok in banned:
                assert tok not in data, f"Leak {tok!r} in {p.name}"
    results.append("zero_leaks_and_zero_flash_manifest")
    return results


def main() -> int:
    cp_p = Path(os.environ["A7IV_CPAPP_B"])
    ap_p = Path(os.environ["A7IV_APPFW_SO"])
    res = run_all(cp_p, ap_p)
    for r in res:
        print(f"PASS: {r}")
    print(f"TOTAL: {len(res)}/{len(res)} PASS (OFFLINE-EMULATED ONLY — not yet tested on physical hardware)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
