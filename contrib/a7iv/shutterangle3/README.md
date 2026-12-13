# True Shutter Angle 3.0 (`shutterangle3_a7iv_v1`, A7 IV 6.02)

**Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware.**
100% volatile RAM-only (zero flash, NVRAM, EEPROM, or `Backup.bin` writes; a 10-second cold boot returns the camera to stock).

Port of True Shutter Angle 3.0 (`zve1#39`, `a7siii#24`) to Sony A7 IV (`ILCE-7M4`) firmware 6.02 (`appFw.so`, SHA-256 `1e1b9202eaa69198f20df03dbfdab2f103b206cc4ebcd2e7bd817e6a710018a2`).

## What it does

- **19 shutter angles** (`360°`, `300°`, `270°`, `240°`, `216°`, `210°`, `180°` [default], `172.8°`, `150°`, `144°`, `120°`, `90°`, `86.4°`, `72°`, `45°`, `30°`, `22.5°`, `11.25°`, `5.6°`), dynamically computed against the live recording frame rate and quantized to A7 IV's valid 1/3 EV shutter table via stock `build_valid_shutter_list` (`0x02e2cea0`).
- **Mode gating (lock-free)**: active in Movie `S` / `M`, S&Q `S` / `M`, and Flexible Exposure Movie/S&Q when Tv is manual (`0x028f70b8 == 1`). Still modes and auto-Tv modes stay stock.
- **Automatic FPS sync**: recalculates shutter speed automatically on File Format (`0x02c252d0`), Movie Record Frame Rate (`0x02daebfc` & bulk sync tail `0x02ed59cc`), and S&Q Frame Rate (`0x02ca3858`) changes across all Movie formats (`ff = 5..12`) and S&Q rates (`240..1 fps`).
- **C1 button toggle**: pre-remap hook at `0x01f06690` (before `bl 0x0183aaa4` custom-key remapper) toggles Shutter Angle lock ON <-> OFF (`Time`) in active video manual-Tv modes (suppressing both `buf_key` and `out_key` to `KEY_NONE`); passes C1 through untouched to the remapper in Still / auto-Tv modes.
- **Dial stepping & internal bypasses**: `hook_set_shut_seq` (`0x027b4fa4`) steps shutter angle on both `w2=0` and `w2=1` wrap-flag dial callers while preserving the 3 internal `LR` bypass checks (`0x01cdcc80`, `0x01ba5a1c`, `0x01ba5adc`).
- **Dual-plane OSD & FooterTouch**: renders `180°` etc. in LiveView (`0x0220e46c`, `0x02213ce0`, `0x0221a9b4`), Monitor Preview (`0x018b9e88` with `OSD_HALIGN_CENTER`), and touch shutter bar (`0x0244480c`), while suppressing invalid descriptor badges (`0x018ba9c4`, `0x018bab3c`).

## Memory layout (appFw.so RAM-only)

- **RX Cave**: `0x016d3000..0x016d3a34` (2612 B inside `.rela.dyn` `R_AARCH64_ABS64` dead tail, where `ABS64` records begin at `0x016d27a8`)
- **RW State**: `0x08f50000` (`.bss` zero-padded scratch window before stock `.bss` references at `0x08f53000`, `0x40` bytes)
- **Sites**: 179 written sites (164 cave chunks + 15 single-instruction hooks) + 1 header guard = 180 `pb_s0` entries (`PB_MAX = 256`)

## Levels & CLI

- `level 36`: read-only check (`libJit_level36_shutterangle3_a7iv_v1.so`)
- `level 37`: apply (`--shutter-angle-only`, or append to open-gate with `--shutter-angle`)
- `level 38`: put back (`--shutter-angle-putback`)
- Launchers: `windows/shutter_angle_apply.cmd`, `windows/shutter_angle_putback.cmd`, `macos/shutter_angle_apply.command`, `macos/shutter_angle_putback.command`
