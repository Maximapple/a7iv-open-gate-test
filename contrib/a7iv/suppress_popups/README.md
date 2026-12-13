# suppress_popups (A7 IV 6.02 — Erlla Method 13)

**Status:** OFFLINE-EMULATED ONLY — not yet tested on physical hardware.

Two independent 100% volatile RAM-only `appFw.so` step modules (zero flash, NAND, `Backup.bin`, or `sdboot-loader` writes):

1. **`hs10bit_a7iv_v1`** (31 sites, 124 bytes, levels 36/37/38):
   Suppresses *"Playback of movies recorded in XAVC HS 4:2:2 10bit requires an appropriate environment."* (`0x45c` → `0x4cf` `CAUTION_ID_NO_CAUTION_DISPLAY`) across Rec Setting (`0x01b491d4`), File Format `0xe8` (`0x01b4c160`), 11 menu/Fn/S&Q/Timelapse caution getters (`0x01cdd8d0..0x01cddd78`), and 18 Recording Setting `.rodata` option-row `caution_id` fields (`0x04066588..0x04079f08`).
   - **Behavior:** `hs10bit` takes effect **immediately in RAM**; a cold boot (battery out 10 s) or level-38 putback restores stock.

2. **`ntscpal_a7iv_v1`** (2 sites, 8 bytes, levels 36/37/38):
   Patches both conditional branches (`0x02108ad0`, `0x02108fdc`) in `rep_boot_controller::init` to skip `"Running on NTSC."` (`0x379`) / `"Running on PAL."` (`0x381`) modal popups.
   - **Behavior:** `ntsc-pal` applies to **warm standby/resume cycles only** (not cold boot, because a cold boot reloads `appFw.so` from flash).

## CLI Usage

```sh
# Check both (read-only, level 36)
python windows/tools/camera_tests/CT6_memory_read_check/open_gate_apply.py --suppress-popups-check

# Apply individually or together (RAM-only, level 37)
python windows/tools/camera_tests/CT6_memory_read_check/open_gate_apply.py --suppress-hs10bit-only
python windows/tools/camera_tests/CT6_memory_read_check/open_gate_apply.py --suppress-ntsc-pal-only
python windows/tools/camera_tests/CT6_memory_read_check/open_gate_apply.py --suppress-popups-only --popup-mode both

# Put back (level 38)
python windows/tools/camera_tests/CT6_memory_read_check/open_gate_apply.py --suppress-popups-putback
```
