# ILCE-7M4 (6.02) — Erlla M12/M15 RAM-Only Gap Companions

**Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware.**

Additive, 100% volatile RAM-only companion helpers leaving existing `ff4k60_58k50` pinned libraries untouched:

- **`m15_gaps_mp_a7iv_v1`** (`DT_NEEDED=[]`, `libmpr.so` + `av-cam.bin`):
  - `libmpr.so` `M1..M8`: unlock `g_videoParamComb[8]` (`HEVC 1920x1080 4:2:2 10-bit LongGOP`)
  - `libmpr.so` `H13..H16`: pure branch hooks in dead `_ZN3mpr3dbg5agingEiPPc` tail (`0x9ca10`, 396/692 B)
  - `av-cam.bin` `SRC0` `0x487` proxy pool hooks (4/4 sites) in dead skipped-log cave (`0x213fa4`, 240/256 B)
- **`m15_t47_cp_a7iv_v1`** (`DT_NEEDED=[libsencore.so]`, `cpapp-b.bin`):
  - `0x5002` `23.98p` (`47.952 fps`) anti-dark-band timing override at `0xc98cf0` (`H=375, V=4004, en=0`, exact `48000/1001 fps`; `V=4004 < 4096`)
  - Secondary identical `t47` row(s) left untouched pending hardware telemetry: 0xc98d38

## Remaining Gap (Documented Honestly)

- **`XAVC S 4K 60/50p FF` (H.264 `fmt=7` + 140M/50M)** and **`XAVC HS 3.5K HD` UI selector (`comb 1->6 / 3->8`)** still require `appFw.so` `extfmt` menu/state expansion plus `R357`/`H17..H20` validation trampolines, which exceed stock `extfmt` dead-cave space without rewriting the menu layout. Not implemented blindly here.
- **Zero flash / NAND / NVRAM / `Backup.bin` / `sdboot-loader` writes.** Cold boot restores stock.
