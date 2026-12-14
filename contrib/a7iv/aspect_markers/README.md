# A7 IV Full 16-Option Movie Aspect Markers (`aspect16_a7iv_v1` + `aspect_bkclamp_a7iv_v1`)

**OFFLINE-EMULATED ONLY — not yet tested on physical hardware.**

100% volatile RAM-only `appFw.so` step modules (zero flash, NAND, `Backup.bin`, or `sdboot-loader` writes; a 10-second cold boot / battery pull restores 100% stock).

## Stock Parity Audit (ILCE-7M4 / A7 IV firmware 6.02)

- **Variable Shutter (`HIGH_RES_SS`, `sid=0x614`, `BKID 0x02CF0285` / `0x02CF0286`):** **ALREADY 100% ENABLED IN STOCK A7 IV 6.02** (`0x3FE7270` options `[1, 1]` + `HAITA[0x614] = [1, 1]` + `cpapp-b.bin` `HighRes`). No Variable Shutter modification is needed or applied.
- **Movie Aspect Markers (`sid=0x64A`, `BKID_APP_SETTING_CENTER = 0x02CF02C4`, `BKID_APP_MR_SETTING_CENTER = 0x02CF02C5`):** A7 IV 6.02 defines all **16 options (`val = 0..15`)** (`0x4011070`, column `19` = A7 IV; `row[8]` holds `val = 15` `16:9`, `row[9..15]` hold `val = 8..14`), with 8/16 enabled stock (`0, 4, 5, 6, 7, 9, 10, 13`) and **8 gated (`1, 2, 3, 8, 11, 12, 14, 15`)** (`row[1,2,3,8,9,12,13,15]` via `col19=0` + `inh`; `row[8]` `16:9` also via `cond_idx=0x162` and `0x02715690`). OSD functions `0x02EDE90C` & `0x02EE0B9C` natively support `val = 0..15`.

## Steps

| Step | Design | Sites | Notes |
|---|---|---|---|
| `level 36/37/38` | `aspect_bkclamp_a7iv_v1` | Cave `0x016F1018..0x016F1150` (dead `.rela.dyn` ABS64) + `0x0364BDE4` (`THREAD_PRE`) & `0x0364BE28` (`WRAPPER`), RW `.bss` slots `0x08F5E100` / `0x08F5E108` | Applied FIRST (`37`), put back LAST (`38`). Disjoint from `camid`, `bkclamp3`, `lutclamp`, `cineei2`, `shutterangle3`, `ff4k60`, and chains cleanly into `STUB+0`/`STUB+8`. Clamps `0x02CF02C4`/`0x02CF02C5` mask `0xD90E` (`{1,2,3,8,11,12,14,15}`) and `>= 16` to `0` (`Off`) before `Backup.bin`. |
| `level 36/37/38` | `aspect16_a7iv_v1` | `8` `col19` flags (`0 -> 1`) + `8` `inh` (`-> [ASP_obj + #0x19]`) + `row[8].cond` (`0x162 -> 0`) + `0x02715690` (`81030054 -> 1c000014`) | Unlocks all 8 gated Aspect Marker ratios (16/16 total options) while preserving `4:3` live inhibit gating. |
