# Sony A7 IV (ILCE-7M4) 6.02 HDMI 3:2 Monitoring (`hdmi32_a7iv_v1` + `hdmi32_pro_a7iv_v1`)

> **Status: OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.**
> All behaviour described here is proven by AArch64 + ARM32 Thumb-2 Unicorn emulation against real Sony A7 IV 6.02 `cpapp-b.bin` and `libsencore.so`. It has **not** yet been tested on a physical camera.
> **100% volatile RAM-only:** zero flash, NVRAM, or Backup writes. A cold boot (battery out for 10 seconds) or running the level-17 putback restores stock.

Reference ports: `fx3#32`, `a7siii#25`, `zve1#53`.

## Overview

In stock A7 IV 6.02 `cpapp-b.bin`, `picture_ratio` (`0x1e4da0`) stretches a 3:2 live-view image horizontally to fill a 16:9 HDMI monitor (`fit=0`) and the OSD/chunk `0x17` paths (`VDF_set_layout` @ `0x1e4e90` and `VDF_chunk17_layout` @ `0x628004`) draw 16:9 rectangles whenever `HDMI Info. Display = On` introduces display margins.

1. **`hdmi32_a7iv_v1`** (5 unique aligned 32-bit words / 20 bytes at `0x1e4e04..0x1e4e18` inside `picture_ratio`, written via 6 `WORDS_ORDERED` two-phase writes around `0x1e4e0c`):
   - Phase 1 installs `lsrs r0, r1, #0x10; b #0x1e4e4c` (`080c1de0`) at `0x1e4e0c` (clean full-frame `(0, 0, w, h)` path), isolating `0x1e4e04`, `0x1e4e08`, `0x1e4e14`, `0x1e4e10` while they are written (preventing any torn `strh.w` or uninitialized `rect`), then Phase 2 commits `cmp r2, #2; bne #0x1e4e04` (`022af9d1`) at `0x1e4e0c` last.
   - When `panel_type == 2` (16:9 HDMI) and `fit == 0` (fill), sets `lr = 2, r0 = 3` and branches to `0x1e4de6` to compute a centered 3:2 pillarboxed rectangle (`(150, 0, 1620, 1080)` on 1920x1080; `(300, 0, 3240, 2160)` on 3840x2160).
   - Rear 3:2 LCD (`panel_type == 1`), 4:3 EVF (`panel_type == 0`), and `fit != 0` pass through untouched.
   - Pure 16-bit Thumb instructions (zero 32-bit instructions, zero straddling across 4-byte word boundaries), bracketed by 16-byte guards at `0x1e4df4` and `0x1e4e18`.
   - Sets sentinel byte `*(u8 *)0x1e4e0c = 0x02` (`cmp r2, #2`, stock `0x00` `movs r0, #0`) only in Phase 2 (`0x08` in Phase 1).
   - Note: A7 IV 6.02 `cpapp-b.bin` has no stock `SetDeSqueeze` / `hdmi_desqueeze_ratio` feature (0 string hits for `SetDeSqueeze` / `DeSqueeze`), so unlike ZV-E1 / A7S III / FX3 no `1.3x` / `2.0x` / `4:3 crop` sites exist or are needed.

2. **`hdmi32_pro_a7iv_v1`** (atomic 2-step: `hdmi32_pro_a7iv_cave_v1` + `hdmi32_pro_a7iv_commit_v1`, both `WORDS_ORDERED 1`):
   - **Step 1 (`hdmi32_pro_a7iv_cave_v1`):** writes 48 Thumb-2 words (192 bytes) into the dead-zero executable `.text` tail `0x00b10e60..0x00b10f20` (bracketed by 16-byte guards `0x00b10e4c` and `0x00b10f20`, completely disjoint from `ddxbase_a7iv_v1` at `0x00b10f30..0x00b10fec`), completely unreachable until step 2 commits.
   - **Step 2 (`hdmi32_pro_a7iv_commit_v1`):** commits 3 aligned 4-byte `bl` hook words (`0x001e4fac`, `0x00628070`, `0x0062818c` — with `WORDS_ORDERED 1` ensuring putback unhooks `0x0062818c` before `0x00628070`):
     - `0x001e4fac` (`VDF_set_layout` OSD-margin path): calls `get_panel_type(sb, sl)` (`0x006279c0`); if `panel_type == 2` and `maybe_pillarbox_3x2` triggers (`*(u8 *)0x1e4e0c == 2` OR active drive mode `*(u32 *)0x012b9ce0 -> +0x530 & 0x1fff` in `{0x08c0, 0x0880}`), pillarboxes `[sp, #0x28]` to 3:2.
     - `0x00628070` (`VDF_chunk17_layout`): saves `get_panel_type` return value into unused 4-byte stack padding slot `[sp, #0x28]` (from `sub sp, #0x2c`).
     - `0x0062818c` (`VDF_chunk17_layout`): when `[sp, #0x28] == 2` and `maybe_pillarbox_3x2` triggers, pillarboxes `[sp, #0x20]` to 3:2 before `vtable + 0x404`.
   - Putback restores the 3 commit words first (`level 17`), then zeroes the 48 cave words (`level 17`), then restores `picture_ratio` (`level 17`).

## Startup MMU Page-Table Proof (`cpapp-b.bin`, load base `0x108000`)

Emulating A7 IV 6.02 `cpapp-b.bin` startup MMU builder (`0x108398..0x108758`, section descriptor table `0x128000..0x12817c`) proves the exact L1/L2 page attributes on the coprocessor:

| VA Range | Segment | L1/L2 Descriptor (`flags`) | Execute (`XN`) | Cache (`C,B`) | Notes |
|---|---|---|---|---|---|
| `0x00108000..0x00109000` | Boot stub | `SMALL` `0x412` (`flags=0x2`) | `XN=0` | `C=0,B=0` | Strongly-Ordered RWX boot stub (`0x108000..0x108d8c`; copies table to `0x108da0..0x108f1c`) |
| `0x00109000..0x00128000` | Boot stack / gap | `SMALL` `0x433` | **`XN=1`** | `C=0,B=0` | Execute-Never (covers `0x108d91..0x128000`, `SP=0x109f20`) |
| `0x00128000..0x00b11000` | `.text` (`0x128000..0xb10f08`) | `SMALL` `0x63e` (`flags=0xf`) | **`XN=0`** | `C=1,B=1` | **Executable** `.text`; dead zeros `0x00b10e5c..0x00b10f30` (212 B before `ddxbase`) |
| `0x00b11000..0x00f32000` | `.rodata` (`0xb11000..0xf31e40`) | `SMALL` `0x63f` (`flags=0xd`) | **`XN=1`** | `C=1,B=1` | **Execute-Never** (`0xba321f..0xba66eb` zero cave is inside `.rodata` -> NOT executable!) |
| `0x00f32000..0x015643fc` | `.data` / `.bss` | `flags=0xc` | **`XN=1`** | — | Data / BSS RW (`XN=1`) |

Therefore `.rodata` (`0xba321f..0xba66eb`) and `0x109000..0x128000` cannot execute instructions (`XN=1` prefetch abort); `hdmi32_pro_a7iv_cave_v1` uses only `0x00b10e60..0x00b10f20` inside the `.text` tail (`XN=0`).

## Usage

- Standalone apply: `macos/hdmi32_apply.command` or `windows/hdmi32_apply.cmd` (or `open_gate_apply.py --hdmi32-only`)
- Standalone putback: `macos/hdmi32_putback.command` or `windows/hdmi32_putback.cmd` (or `open_gate_apply.py --hdmi32-putback`)
- Combined with open gate: pass `--hdmi32` to `open_gate_apply.py` (or check "HDMI 3:2 monitoring" in desktop kit)
- Offline verification:
  - `open_gate_apply.py --hdmi32-only --selftest`
  - `open_gate_apply.py --hdmi32-putback --selftest`
  - `A7IV_CPAPP_B=/path/to/cpapp-b.bin pytest tests/test_hdmi32_a7iv.py`
