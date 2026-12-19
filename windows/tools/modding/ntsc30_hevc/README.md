# ntsc30_hevc_a7iv_v1 — Full-Frame H.265 (HEVC) 4K 29.97p (RAM-Only)

> **Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware.**

RAM-only apply/putback step libraries for **ILCE-7M4 (6.02)** that switch the XAVC S 4K `VideoParamComb` (VPC) selectors inside `appFw.so` `PT_LOAD[0]`:

- **4:2:0 path:** `VPC 0` (AVC 4:2:0 8-bit) → `VPC 5` (HEVC 4:2:0 10-bit)
- **4:2:2 path:** `VPC 2` (AVC 4:2:2 10-bit) → `VPC 7` (HEVC 4:2:2 10-bit)

Both `mpr_SetMovieRecParam` (record path) and `convert2MovieMainParams` (status / remaining-time path) are updated together, preserving `w23 = w27` at the join label with zero code caves.

## Artifacts

- Apply: `windows/tools/camera_tests/CT6_memory_read_check/helper/libJit_a7iv_ntsc30hevc_apply.so`
- Putback: `windows/tools/camera_tests/CT6_memory_read_check/helper/libJit_a7iv_ntsc30hevc_putback.so`
- Design: `windows/tools/modding/designs/ntsc30_hevc_a7iv_v1.json`

## `libmpr.so` Rate-Check Note (`RateCheck::Normal_HEVC_Long_4K`)

Identical to `pal25_hevc_422` on ZV-E1/FX3/A7S III, `libmpr.so`'s `getMediaTransferRateCheckType_Normal_HEVC_Long_4K` table contains rows only for `fps_cls` `0` (50/60p), `3` (24p), and `4` (100/120p). NTSC 29.97p (`fps_code=4` / `6` → `fps_cls=1`) returns `rate_class=0` unless card-speed check is disabled or `norm_fps` maps `4,6 -> 3`.

## Safety

- Strictly **RAM-only** (COW `mprotect` on `appFw.so` code pages + `dc cvau`/`ic ivau`).
- Zero flash writes, zero `/setting` edits, zero mounts.
- Full SHA-256 guards on both functions + exact old-value guard on all 6 words + rollback on partial write failure.
- Cold boot (battery out 10 s) or running `libJit_a7iv_ntsc30hevc_putback.so` restores stock firmware.
