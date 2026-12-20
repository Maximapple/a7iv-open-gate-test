# ILCE-7M4 6.02 One-Button Dual Base ISO Toggle (`dualbaseiso_a7iv_v1`)

> **Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware. ILCE-7M4 `6.02` only.**

Volatile RAM-only patch for Sony ILCE-7M4 firmware `6.02` (`appFw.so`, SHA-256 `1e1b9202eaa69198f20df03dbfdab2f103b206cc4ebcd2e7bd817e6a710018a2`). No flash, NAND, `Backup.bin`, or bootloader files are modified; a 10-second battery pull (cold boot) or putback (`q38`) restores stock behavior bit-for-bit.

## Behavior

- **Active mode**: Movie mode (`*appfw_system_mode() == 3`) when Cine EI is **not** active (`*get_log_shooting() not in (2, 3)`).
- **Triggers**:
  - Physical **Trash / Delete** button (`0x02030000` ON / OFF / REPEAT), or
  - Any Custom Key remapped to **Switch Base ISO** (`EVENT_FUNC_CUSTOM_BASE_ISO_SELECT_ON` `0x021A005C` / `_OFF` `0x021A005D`).
- **Toggle rule**: Reads current Movie/shared ISO property (`get_is_separate_movie_iso() ? *get_movie_iso_prop() : *get_iso_prop()`). If at Low Base ISO (`800`, enum `0x0E`), switches to High Base ISO (`3200`, enum `0x14`); otherwise switches to `800` (`0x0E`). Swallows trigger events with `KEY_NONE` (`0x20000001`).
  - **Base ISO provenance**: S-Log3 dual base ISO 800/3200 (0x0E/0x14). Note: cineei2_a7iv used 0x13 (2500) and appFw.so play_string_list.cpp shares FX2's string table (ISO 4000/12800/2500/800); 800/3200 matches ILCE-7M4 sensor S-Log3 dual-gain spec.
- **Pass-through**: Stills (`mode == 2`), Playback (`mode == 4`), and active Cine EI (`log_shooting in (2, 3)`) pass straight through untouched.
- **Zero-NVRAM guarantee**:
  - Skips `write_backup_shadow` (`0x01CABF78` at `0x0266F5F8` and `0x0266F640`) while `state.in_toggle == 1`.
  - Chains into `Backup_write@PLT` at `0x01716A48` (`add x16, x16, #0xe60` -> `PLT+12`) to return `0` without writing `BKID_ISO` (`0x02CF02D3`) or `BKID_MOVIE_ISO` (`0x02CF138A`) once toggled (`state.active == 1`).
- **Disjoint cave / RW state / PLT chain**:
  - RX cave: `0x0170B010..0x0170B810` (dead `.rela.dyn` `R_AARCH64_RELATIVE` `0x101` 0-addend records).
  - RW state: `0x08F5F700..0x08F5F740` (64 B inside `PT_LOAD[1]` zero-BSS).
  - Sibling chain: PLT+8 (`0x01716a48`), non-overlapping write from cine-ei (`PLT+0`, `0x01716a40`) and camid (`PLT+4`); cave disjoint from camid (`0x016d2820`), cine-ei (`0x016eb3c0`/`0x016ec020`), aspect-markers (`0x016f1018`).
  - **Strict LIFO ordering with `bkclamp3` (`cineei`):** `bkclamp3` carries a read-only `kind=0` guard over `0x01716a44..0x01716a50` (expecting stock bytes), whereas `dualbaseiso` does not guard `0x01716a40`. Apply **`cineei` (`bkclamp3`) first, then `dualbaseiso` (`q37`)**; put back **`dualbaseiso` (`q38`) first, then `cineei-putback` (`bkclamp3`)**.
- **Pinned steps**: `libJit_a7iv_q36.so` (check), `libJit_a7iv_q37.so` (apply), `libJit_a7iv_q38.so` (putback).

## Verify

```sh
A7IV_APPFW=/path/to/appFw.so pytest tests/test_dualbaseiso_a7iv.py -q
A7IV_APPFW=/path/to/appFw.so python3 contrib/a7iv/dualbaseiso/build_dualbaseiso.py
```
