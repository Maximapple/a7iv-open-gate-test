# lensaf_a7iv_v1 — Third-Party E-Mount Lens Filter Bypass (ILCE-7M4 6.02)

> **Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware.**

Optional, strictly RAM-only coprocessor patch (`readcheck.c` LEVEL 16 apply / LEVEL 17 put back) that makes `cp_Mount_IsModelIdFiltered` always return `0` in volatile DMA RAM. Zero flash writes; cleared on battery pull / cold boot.

Reference: `xcsilent/a7iv-video-extensions` commit `ad4f4d63` (`feature=lens-af`).
Background: `Erlla/sony-a7m4-custom-firmware` (`methods/05-third-party-lens-af/`).

## Verified site (`cpapp-b.bin`, load base `0x108000`)

| Field | Value |
|---|---|
| Firmware | `ILCE-7M4` `6.02` |
| `cpapp-b.bin` SHA-256 | `7b9b137d696e5972d20db7f9119076172ed8e0730805d7f0b4c31b87689e2c2b` |
| Classifier VA (`UpdateModelIdFilter`) | `0x9975d6` (2 callers) |
| Getter VA (`IsModelIdFiltered`) | `0x997618` (12 callers) |
| Filter flag VA | `0x14f3774` |
| Config byte VA | `0x104c747` |
| Aligned 4-byte DMA site | `0x997618` (file offset `0x88f618`, mode `entry`) |
| Stock / Patched hex | `43f27470` -> `00207047` |

## Built helpers

| Level | File | Size | SHA-256 |
|---|---|---:|---|
| 16 (apply) | `windows/tools/camera_tests/CT6_memory_read_check/helper/libJit_level16_lensaf_a7iv_v1.so` | 16304 | `d9723a8d8caf3f37129ddceef85e91d2d76551e781f791b0bcb9e66c1c883078` |
| 17 (put back) | `windows/tools/camera_tests/CT6_memory_read_check/helper/libJit_level17_lensaf_a7iv_v1.so` | 16320 | `3488080e03359a7f245630ec87259457f65139917d92d2931b4a36dea657b2dd` |

## Scope and safety

- Single atomic 4-byte aligned DMA write, strictly within one 64-byte cache line.
- Non-overlapping bracketing guards verify exact firmware bytes before any write.
- Classifier (`UpdateModelIdFilter`) is untouched and continues recording the raw `model_id >= 0xC000 && (model_id & 0xFFF) != 0xFFF` classification in RAM.
- This bypasses Mechanism 1 (the numeric lens-ID compatibility filter) only. It does not remove separate category/capability/profile-based AF range gates.
- No physical AF speed, tracking, or burst claims are made until tested on real hardware.
