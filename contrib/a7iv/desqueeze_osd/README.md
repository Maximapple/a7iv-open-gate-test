# Sony A7 IV (ILCE-7M4) 6.02 De-Squeeze AF & Tracking (`desqueeze_af_a7iv_v1`)

> **Status: OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.**
> All behaviour described here is proven by AArch64 + ARM32 Thumb-2/VFP Unicorn emulation against real Sony A7 IV 6.02 `cpapp-b.bin` and `libsencore.so`. It has **not** yet been tested on a physical camera.
> **100% volatile RAM-only:** zero flash, NVRAM, or Backup writes. A cold boot (battery out for 10 seconds) or running the level-17 putback restores stock.

Reference ports: `fx3#35`, `a7siii#26`, `zve1#54`.

## Firmware Findings on A7 IV 6.02

1. **`SetDeSqueeze` absent (`anamorphic_17_18x` N/A):**
   - Searching `cpapp-b.bin` (SHA-256 `7b9b137d696e5972d20db7f9119076172ed8e0730805d7f0b4c31b87689e2c2b`) yields **0** occurrences of `SetDeSqueeze` and `DeSqueeze`, and 0 `movw #0x6895` Cinema OSD squeeze instructions. On A7 IV 6.02, de-squeeze preview selection is handled in main-processor `appFw.so` by `dsqmenu_v7` (`9` ratios: `3:2`, `2:1`, `2.25:1`, `2.39:1`, `2.55:1`, `1.33V`, `1.5V`, `1.6V`, `1.7V`) driving `VDF` / `lcdfill_v2` / `lcdcycle_v7`, so `anamorphic_17_18x` is N/A.
2. **`cpActAfWindow` (`0x128438`) and `cpActTrackingFrame` (`0x1297e8`):**
   - Both functions validate live-view display rectangles against static lookup tables (`0x00d7b560` for AF, `0x00d7b650` for Tracking, indexed by `panel_idx in {0=EVF, 1=LCD, 2=HDMI}` and `0x00b7c380 = [2, 1, 0, 3, 0, 3, 0, 4]`), rejecting mismatched rects (`return 0` -> AF/Tracking boxes disabled!).
   - In stock `cpapp-b.bin`, `cpActAfWindow` scales `(left, top, right, bottom)` by `(640.0 / scr_w, 480.0 / scr_h)`, while `cpActTrackingFrame` receives normalized `(t_480, b_480, l_640, r_640)` from `0x005b06f6` (recovered via `smmla 0x88888889 >> 8` = `/480` and `smmul 0x66666667 >> 8` = `/640`), then rescales identically against `480.0` / `640.0`.
   - Under `hdmi32_a7iv_v1` / `hdmi32_pro_a7iv_v1` (`(150, 0, 1620, 1080)` clean HDMI 3:2 or `(354, 135, 1212, 810)` OSD-inset HDMI) or `lcdfill_v2` / `lcdcycle_v7` / `dsqmenu_v7` stretched/cropped de-squeeze previews, stock checks fail and suppress focus/tracking boxes.
   - `desqueeze_af_a7iv_v1` updates the two validation tails identically to `fx3#35` / `a7siii#26` / `zve1#54`:
     - `panel_idx == 2` (HDMI): accepts any valid rect inside `[-5..645, -5..485]` with `w >= 160`, `h >= 160`, `x+w <= 645`, `y+h <= 485`.
     - `panel_idx in {0, 1}` (EVF/LCD): accepts any matching `x, w` within `+-5 px` with `y >= -5`, `h >= 160`, `y+h <= 485` (`3:2..2.55:1`), plus `check_2b` centered pillarbox fallback (`60 <= x <= 120`, `430 <= w <= 500`, `|2x+w-640| <= 8`, `y >= 100`, `h >= 200`, `y+h <= 380`).
     - Bogus / tiny / out-of-bounds rects are rejected (`return 0`).

## Startup MMU Page-Table Proof & Zero `.text`-Tail Architecture

Emulating A7 IV 6.02 `cpapp-b.bin` startup MMU builder (`0x108398..0x108758`, table `0x128000..0x12817c`) proves:

| VA Range | Segment | L1/L2 Descriptor (`flags`) | Execute (`XN`) | Notes |
|---|---|---|---|---|
| `0x00108000..0x00109000` | Boot stub | `SMALL` `0x412` (`flags=0x2`) | `XN=0` | Strongly-Ordered RWX boot stub (`0x108000..0x108d8c`) |
| `0x00109000..0x00128000` | Boot stack / gap | `SMALL` `0x433` | **`XN=1`** | Execute-Never (covers `0x108d91..0x128000`, `SP=0x109f20`) |
| `0x00128000..0x00b11000` | `.text` | `SMALL` `0x63e` (`flags=0xf`) | **`XN=0`** | Executable `.text`; `.text` tail `0xb10e60..0xb10f20` reserved for `hdmi32_pro`, `0xb10f30..` for `ddxbase` |
| `0x00b11000..0x00f32000` | `.rodata` | `SMALL` `0x63f` (`flags=0xd`) | **`XN=1`** | **Execute-Never** (`0xba321f..0xba66eb` zero cave is non-executable!) |
| `0x00f32000..0x015643fc` | `.data` / `.bss` | `flags=0xc` | **`XN=1`** | Data / BSS RW (`XN=1`) |

Because `.rodata` is `XN=1` and the `.text` tail is shared by `ddxbase_a7iv_v1` (`0xb10f30..`) and `hdmi32_pro_a7iv_v1` (`0xb10e4c..0xb10f2f`), **`desqueeze_af_a7iv_v1` uses zero `.text`-tail bytes**. Instead, it patches the two comparison tails **in-place** inside executable `.text` via 3 atomic `LEVEL=16/17` steps:

1. **`desqueeze_af_a7iv_gate_v1`** (2 words): `0x12853c -> b.w 0x128614` (`movs r0, #1`) and `0x129934 -> b.w 0x129a06` (`movs r5, #1`), making both bodies unreachable dead code while keeping AF/Tracking enabled.
2. **`desqueeze_af_a7iv_body_v1`** (84 words): writes `d_hook_af + d_check_common_m1` (`188 B` at `0x128540..0x1285fc`, limit `0x128614`) and `d_hook_trk + check_hdmi + check_2b` (`148 B` at `0x129938..0x1299cc`, limit `0x129a04`) while gated off, with 4 invariant stock guards (`0x12852c`, `0x1285fc`, `0x129924`, `0x1299cc`).
3. **`desqueeze_af_a7iv_commit_v1`** (2 words): switches `0x12853c -> b.w 0x128540` and `0x129934 -> b.w 0x129938`.

Putback reverses atomically: `commit` (`level 17` -> restores gate) -> `body` (`level 17` -> restores stock while gated) -> `gate` (`level 17` -> restores `0x12853c` & `0x129934` to stock). Zero byte overlap with `hdmi32_a7iv_v1`, `hdmi32_pro_a7iv_v1`, `ddxbase_a7iv_v1`, `lcdfill_v2`, `lcdcycle_v7`, or `dsqmenu_v7`.

## Usage

- Standalone apply: `macos/desqueeze_af_apply.command` or `windows/desqueeze_af_apply.cmd` (or `open_gate_apply.py --desqueeze-af-only`)
- Standalone putback: `macos/desqueeze_af_putback.command` or `windows/desqueeze_af_putback.cmd` (or `open_gate_apply.py --desqueeze-af-putback`)
- Combined with open gate: pass `--desqueeze-af` to `open_gate_apply.py` (or check "De-Squeeze AF/Tracking box support" in desktop kit)
- Offline verification:
  - `open_gate_apply.py --desqueeze-af-only --selftest`
  - `open_gate_apply.py --desqueeze-af-putback --selftest`
  - `A7IV_CPAPP_B=/path/to/cpapp-b.bin pytest tests/test_desqueeze_osd_a7iv.py`
