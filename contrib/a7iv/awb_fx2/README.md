# awb_fx2_a7iv_v1 (A7 IV 6.02 FX2-style AWB Priority Tuning)

**Status:** OFFLINE-EMULATED ONLY — not yet tested on physical hardware.

Volatile RAM-only patch to `cpapp-b.bin` (load base `0x108000`, SHA-256 `7b9b137d696e5972d20db7f9119076172ed8e0730805d7f0b4c31b87689e2c2b`):

- Consumer at `0x23a92c..0x23a956`:
  - `fp = 0` (Standard): untouched (`r1 = 0`, `r3 = 0`)
  - `fp = 1` (Ambience Priority): `0x23a948` (`ldrb.w r1, [r6, #0x931]` -> `mov.w r1, #0xff`, `-1` via `sxtab`)
  - `fp = 2` (White Priority): `0x23a940` then `0x23a93c` (`ldrb.w r1, [r6, #0x930]` -> `mov.w r1, #0x61`, `+97` via `sxtab`)
- Apply write order: `0x23a940` -> `0x23a93c` -> `0x23a948` (intermediate word leaves `0x23a93e` as `ldrb.w r0, [r6, #0x161]`; `r0` is dead until `0x23a966`/`0x23a9c4`).
- Putback reverses write order: `0x23a948` -> `0x23a93c` -> `0x23a940`.
- Zero cave bytes, zero flash/NVRAM/Backup writes. A 10-second battery pull restores stock.
