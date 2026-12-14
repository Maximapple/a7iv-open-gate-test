# A7 IV 6.02 ARRI LogC4 + AWG4 and RED Log3G10 + RWG (RAM-only USB kit)

**Status:** **OFFLINE-EMULATED ONLY — not yet tested on physical hardware.**

Ported from `@zayday2255`'s camera-verified RAM-only steps in `ArcaneLantern/fx2-open-gate-test#34`:

| Look | Design / Levels | Target in A7 IV `6.02` coprocessor RAM |
|---|---|---|
| ARRI LogC4 (gamma) | `logc4_a7iv_v1` (16 / 17) | 7 S-Log3 records (`0xcb3f88`, stride `0x23c`, 903 words, `-DLINE_BATCH`, 62 DMA writes) |
| ARRI Wide Gamut 4 (gamut) | `awg4_a7iv_v1` (16 / 17) | Table A in backup block `0x02a4000d` (`0x1232fb8`, 39 words / 13 WB matrices) |
| RED Log3G10 v3 (gamma) | `log3g10_a7iv_v1` (16 / 17) | 7 S-Log3 records (`0xcb3f88`, stride `0x23c`, 903 words, `-DLINE_BATCH`, 62 DMA writes) |
| REDWideGamutRGB (gamut) | `rwg_a7iv_v1` (16 / 17) | Table A in backup block `0x02a4000d` (`0x1232fb8`, 39 words / 13 WB matrices) |

## Usage

Set Picture Profile **Gamma = S-Log3** and **Color Mode = S-Gamut3.Cine**.

```bash
python open_gate_apply.py --arri-look-only
python open_gate_apply.py --arri-look-putback
python open_gate_apply.py --red-look-only
python open_gate_apply.py --red-look-putback
```

Individual gamma/gamut flags (`--logc4-only`, `--awg4-only`, `--log3g10-only`, `--rwg-only` and `*-putback`) are also available.

### Notes
- **Mutual exclusion:** `logc4_a7iv_v1` and `log3g10_a7iv_v1` refuse each other's bytes; `awg4_a7iv_v1` and `rwg_a7iv_v1` refuse each other's bytes. Always run putback before switching looks.
- **Backup block `0x02a4000d`:** Table A lives inside coprocessor backup block `0x02a4000d`. Run putback before power-off if the camera flushes backup RAM.
- **IMX710 Gamut matrices:** Derived per-WB from A7 IV's own stock `0110_backup` IMX710 `S-Gamut3.Cine` Table A (`[-91, 59, 147, -53, -16, 246, ...]` in Q10 off-diagonal format) via `inv(M_target) @ M_sg3cine`.

## Rebuild / Offline Verification

```bash
python contrib/a7iv/arri_red_curves/build_arri_red_curves_a7iv.py --verify-only
pytest tests/test_arri_red_curves_a7iv.py
```
