# A7 IV (ILCE-7M4 `6.02`) — 3.2K 100p PAL CMOS Timing Prototype

> **OFFLINE-EMULATED ONLY — not yet tested on physical hardware.**
> Strictly RAM-only calculator, 129-row IMX710 register matrix builder, and encoder
> stride/alignment guard. **Zero flash writes, zero `/setting`, zero `Backup.bin`,
> zero live ROM hook commits, zero syscalls.**

Reference: `nanguoopxiao/a7c2-spectraforge` `docs/notes/cmos-timing.md` (Dec 18, 2026) and `docs/notes/100p.md`.

## Body Status

A7 IV 6.02 shares identical 0x5002/0x5004/0x0AE0 tables and all 129 IMX710 col2/col10 register rows with A7C II 2.01 (note f17 stride is 18 B vs 20 B on A7C II/FX2, and 0x0880/0x0821 differ). Never tested on physical A7 IV hardware.

- Pinned `cpapp-b.bin` SHA-256: `7b9b137d696e5972d20db7f9119076172ed8e0730805d7f0b4c31b87689e2c2b`
- Catalog modes: `30` (`0x5002`, `0x5004`, `0x5000`/`0x5200`, `0x5001`/`0x5201`, `0x0AE0` verified directly from ROM)
- `f17` table stride: `18` bytes (`20` B on A7C II / FX2, `18` B on A7 IV)
- `readout_units`: `u16` at `f7 + 10` (`0x5000`/`0x5001` = `1`, `0x5200`/`0x5201` = `2`)
- `col2` (`0x5002`) & `col10` (`0x5004`) 129-row IMX710 staging tables: **0 diffs** across `A7C II 2.01`, `A7 IV 6.02`, `FX2 1.01`.

## Verified Timing Parameters (`0x5002` PAL → 100p)

| Parameter | Value | Notes |
|---|---|---|
| Source mode / program | `0x5002` PAL, `R0001 = 08h` | 2×2 main sampling, preserves ZAF/ZPD AF assist view |
| `f_ref` | `72,000,000` Hz | Verified across stock `5002` NTSC/PAL, `5200`, `0AE0` |
| `H̄` | `356 + 44/101 = 36000/101` | Must use PAL `H̄` (NTSC `356 + 4/241` gives `100.1177 fps`, `+1177 ppm`!) |
| `V` | `2020` | Half of stock PAL `4040` (`20 × 101`, cycle-aligned) |
| `M` | `1` | Source frame multiplier (do not confuse with `readout_units = 2`!) |
| `T_line` | `4.950495 µs` (`500/101 µs`) | Preserves stock `0x5002` line speed |
| `T_frame` | `10.000 ms` (`100.000 fps`) | `SHR` total counts: `2020 → 1010` (`2H` step) |
| SGC words | `016307E3` / `01640001` / `002C0065` | Matches SpectraForge fixed hardware records |
| Main input / 16:9 crop | `3360 × 1782` → `3168 × 1782` | Center crop `96` cols each side |
| ZAF/ZPD aux geometry | `3516 × 97`, V-sum = `124` | Must be counted in IIF RX vertical budget! |
| IIF RX count (`1782`) | `1980` (`0x01C107BC`) | `1782 + 76 + 124 − 2`; leaves **`+40` lines (`+198.02 µs`)** |
| IIF RX count (`1890`) | `2088` (`0x01C10828`) | Leaves **`−68` lines (`−336.63 µs`)** → PRE overflow! |
| IIF RX count (`1792`) | `1990` (`0x01C107C6`) | 16-aligned candidate; leaves **`+30` lines (`+148.51 µs`)**, **UNTESTED** |
| `R0006/R0007` (start) | `499` (`0x01F3`) | 2427 carried from A7C II 2.01; 0x5002/0x5004 129-row tables match byte-for-byte, but live color/phase on A7 IV 6.02 is UNTESTED |
| `R0008/R0009` (half-span) | `910` (`0x038E`) for `1782` | `915` (`0x0393`) for `1792` |
| RX/correction V-origin | `212` | 212 carried from A7C II 2.01; A7 IV 6.02 live color/phase origin is UNTESTED |

## Critical Warnings & Hardware-Only Unknowns

1. **`1782` vs `1792` encoder height alignment:** `1782 % 16 == 6` (not 16- or 8-pixel aligned). Padding/extending readout to `1792` (`1792 % 16 == 0`) shrinks vertical margin from `+40` lines (`198.02 µs`) to `+30` lines (`148.51 µs`) and is **NOT hardware-tested**. Cropping `1782` down to `1776` or encoding `1792` with SPS/PPS `crop_bottom = 10` must be validated on physical hardware.
2. **Writer vs encoder row-stride drift (SpectraForge C0144 warning):** On Dec 4, 2026, `C0144` (`3168 × 1782 @ 100p`) decoded all 624 frames at 10 ms intervals with zero errors, yet every frame was striped because the writer used stride `3168` (`3960 B/row` at 10-bit 4:2:2 packed) while the encoder read stride `3200` (`4000 B/row` → `40 B/row` cumulative drift, `4000 B` by row 101). `k32_check_encoder_guard()` enforces exact stride equality.
3. **Control-packet arrival timing:** No oscilloscope or live packet timestamps exist on `A7 IV` `6.02`; net `tail-to-next-Start` margin must be measured on real silicon across standby, REC start, sustained REC, and stop.
4. **First-frame PRE/IIF FIFO overflow margin:** `1890` overflowed PRE on A7C II; `1782` ran without overflow there, but exact FIFO thresholds on `A7 IV` `6.02` are unverified.
5. **Color/phase alignment:** `center_ref = 2427`, `R0006/0007 = 499`, and V-origin `212` were tuned on A7C II 2.01. Must be verified on `A7 IV` `6.02` under fixed WB.
6. **Sustained-motion encoder continuity:** SpectraForge reported brief stutter at 3–5 s in `C0146` and on an H.264 clip (Dec 8); 280 Mbps H.265 4:2:2 10-bit played cleanly in-camera. Real moving-subject verification is required.
7. **No live ROM hook installation:** This branch intentionally ships a pure RAM-only dry-run calculator/guard (`libJit_a7iv_3k2_100p_dryrun_v1.so` + `k32_100p_calc_a7iv.bin`). Live `av-cam.bin`/CP hooks must NOT be enabled blind until hardware telemetry confirms items 1–6.

## Rebuild & Emulate

```sh
python3 contrib/a7iv/3k2_100p/build_3k2_100p_a7iv.py
CPAPP_A7IV_BIN=/path/to/cpapp-b.bin python3 contrib/a7iv/3k2_100p/emu_3k2_100p_a7iv.py
CPAPP_A7IV_BIN=/path/to/cpapp-b.bin pytest tests/test_3k2_100p_a7iv.py
```
