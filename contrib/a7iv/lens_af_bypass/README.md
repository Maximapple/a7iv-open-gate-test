# lens_af_bypass_a7iv_v1 (A7 IV 6.02 Erlla Method 05 Lens AF Bypass)

**Status:** OFFLINE-EMULATED ONLY — not yet tested on physical hardware.

Direct disassembly of A7 IV 6.02 `cpapp-b.bin` (load base `0x108000`, SHA-256 `7b9b137d696e5972d20db7f9119076172ed8e0730805d7f0b4c31b87689e2c2b`) confirms A7 IV **is stock-filtered** by Erlla Method 05 (unlike FX3 7.02 and A7S III 5.01):

- Classifier at `0x9975d6`: computes `((lens_id >> 14) > 2) && ((lens_id & 0xfff) != 0xfff)` and stores the flag at `0x14f3774`.
- Getter at `0x997618`: loads `0x14f3774` (`43f27470 c0f24f10 0078 7047`).
- `info7` (`0x3b3c88`) and 10 other capability sites call `0x997618` and invoke `0x997624` to mask capability flags when `r0 == 1`.
- Patch at `0x997618`: `43f27470` (`movw r0, #0x3774`) -> `00207047` (`movs r0, #0; bx lr`), returning `0` unconditionally.
- Zero cave bytes, zero flash/NVRAM/Backup writes. A 10-second battery pull restores stock.
