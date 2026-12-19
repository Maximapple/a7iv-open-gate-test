# lut3d_a7iv_v1 — A7 IV Native 17³ 3D-LUT / Log Shooting / PPLUT1–4 (RAM-Only)

> **Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware.**

RAM-only port audit and step libraries for **ILCE-7M4 6.02**, derived from `xcsilent/a7iv-video-extensions` (Apache-2.0) and audited against `Erlla/sony-a7m4-custom-firmware` (`methods/16-native-3d-lut`).

## RAM-Only Audit Result

| Subsystem | Patches | Bytes | Status |
|---|---|---|---|
| `appFw.so` `PT_LOAD[0]` (`menu_col=19` rows, Custom Key/Dial Set, `PPLUT1–4`, `0x50bba58` HAITA wrappers, `ap_lut_uipc` dead slots, 4 IPC stubs, ISP/ISO/`0x4063` hooks) | 215 | 2345 | **INCLUDED (RAM-only)** |
| `appFw.so` `PT_LOAD[1]` menu descriptors (`col=19`) | 9 | 9 | **INCLUDED (RAM-only)** |
| `appFw.so` `PT_LOAD[1]` live `R_AARCH64_RELATIVE` HAITA ptrs | 11 | 88 | **INCLUDED (ASLR-adjusted in RAM)** |
| `appFw.so` `.rela.dyn` (`0x929268..0x967260`) | 11 | 44 | **SKIPPED (superseded by live `PT_LOAD[1]` ptr patch)** |
| `appFw.so` `MountLut` `/cert/lut` (`0x313a8ea..0x313a93d`) + `nflasha15` symlink `data/lut -> /cert/lut` | 8 | 76 | **SKIPPED (FLASH-ONLY — forbidden in RAM-only / AGENTS.md §2)** |
| `cpapp-b.bin` `vfx_mlut.c` + bridges (`0x01044200`, zero `.data`/`.bss`) | 1 blob | 5244 | **INCLUDED (`lut3d_a7iv_cp_mlut.bin`)** |
| `cpapp-b.bin` factory disable byte (`0x0143c9f5`) | 1 | 1 | **INCLUDED (`0xFF -> 0x00`)** |
| `cpapp-b.bin` 9 runtime hooks (`0xa64aca`, `0xa94a0c..0xa97ea0`) | 9 | 36 | **INCLUDED (caveat: verify CP I-cache coherency on HW)** |
| `cpapp-b.bin` boot hook (`0x00150a66` -> `k60_mlut_boot_init`) | 1 | 4 | **ISOLATED (boot-time only; Task 160 / DMAC-5 init does not auto-fire from live RAM patch after CP boot)** |

## Artifacts

- AP Apply: `windows/tools/camera_tests/CT6_memory_read_check/helper/libJit_a7iv_lut3d_apply.so`
- AP Putback: `windows/tools/camera_tests/CT6_memory_read_check/helper/libJit_a7iv_lut3d_putback.so`
- AP Design: `windows/tools/modding/designs/lut3d_a7iv_v1.json`
- CP Standalone Payload: `windows/tools/modding/lut3d_a7iv/lut3d_a7iv_cp_mlut.bin` (SHA-256: `4ed964b49f53dc13...`)
- CP Design: `windows/tools/modding/designs/lut3d_a7iv_cp_v1.json`

## Safety & Honest Boundaries

- Zero flash writes, zero `/cert`, zero `/log`, zero `/setting`, zero `nflasha15` symlink edits.
- Built-in LUTs (`s709`, `709(800%)`), Log Shooting (Flexible ISO), Base ISO 800 sync, `Display LUT` toggle, and `PPLUT1–4` slots are included in RAM-only scope.
- Persistent `.cube` import (`User1–User16`) requires `/cert/lut` (or `/log/lut`) flash storage and is intentionally **skipped**.
- Live CP boot-hook execution (`0x00150a66`, Task 160 + DMAC-5 init) is **isolated** and requires either boot-time loading or an explicit live CP trigger.
- Cold boot (battery out 10 s) or running putback restores stock memory.
