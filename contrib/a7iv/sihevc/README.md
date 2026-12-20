# HEVC All-Intra XAVC S-I 4K (`ogfilesih2560_a7iv_v1`, steps `s29` / `s30`) — A7 IV 6.02

> **Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware.**

RAM-only, data-only step (**30 data sites: 2 `libmpr.so` + 28 `av-cam.bin`, 0 code sites**):
- `libmpr.so`: `g_videoParamComb` row 9 AVC -> HEVC `3840x2560`, MP4 track jump table (2B entry) row 9 -> row 7 (`hvc1` 4:2:2 10-bit).
- `av-cam.bin`: 4 XAVC S-I 4K descriptors (`105205`, `105206`, `105208`, `105209`) repointed to dormant `5760x3240` HEVC 4:2:2 10-bit profiles (`100901`, `101000`) rewritten to `3840x2560` (`+0x4c=5760`, `+0x56=1280`, `M=1, N=1, Nd=1`).
