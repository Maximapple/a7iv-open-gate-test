# A7 IV (Firmware 6.02) — Uncropped FF 4K 60p/50p, 3.5K OG/HD & 5.8K PAL 50p

**Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware.**

100% volatile RAM-only implementation for the Sony A7 IV (`ILCE-7M4`, firmware `6.02`):
- **Uncropped Full-Frame 4K 60p / 50p (`0x5002`, plan `0xA8`)**: full-sensor readout for 60p/50p 4K (3840x2160) with Erlla SplitEE (`hs4k_splitee.c`) and full DDX defect-pixel projection (`hs4k_ddx.c`).
- **3.5K Open Gate 60p / 50p (`0x5002`, plan `0xA6`)**: 3456x2304 (3:2) active readout, 3456px `libmpr.so` container width rewrite, and tracking LCD 3:2 gate (`0x129930`).
- **3.5K High-Definition 60p / 50p (`0x5002`, plan `0xA7`)**: 1920x1080 (16:9) oversampled output from 3504x1972 full-width readout (`0x04380780` in `cpapp-b.bin`).
- **5.8K PAL 50p (`0x0882`, plan `0xA9`) & 5.8K PAL C60 50p (`0x0882`, plan `0xAA`)**: catalog attachment (`hs58k_catalog.c`), `ZafSgcTable`, and SLVS-EC policy hook (`0x3459BC`).

## Safety & RAM-Only Guarantees

- **Zero persistent writes:** zero flash, NAND, `Backup.bin`, `sdboot-loader`, or `/log/ext_fmt.bin` sidecar writes.
- **Zero `BKID 0x00030072` (`CamShadow + 0x10`) NVRAM writes:** any high-speed `HsTypeToIndex` branch remains volatile in `.text`.
- **Cold boot restores stock:** powering off with battery removal (~10 s) clears every RAM edit.
- **Standalone / reversible in reverse order:** `--ff4k60-58k50-only` applies steps 1->4; `--ff4k60-58k50-putback` restores steps 4->1 (`appFw.so` -> `av-cam/libmpr` -> `cpapp-b` commit -> `cpapp-b` cave).

## Four Atomic Steps & Pinned Libraries

| Step | Design | Level | Apply SHA-256 / Size | Putback Level & SHA-256 / Size | Target |
|---:|---|---|---:|---:|---|
| 1 | `ff4k60_58k50_a7iv_cave_v1` | 16 | `66c5b73d...569` (54816 B) | 17 `66098ea3...446` (54816 B) | `cpapp-b.bin`: 15 dead UART shell RX caves + 16 B `.bss.bound` (`0x1044110..0x1044120`) |
| 2 | `ff4k60_58k50_a7iv_commit_v1` | 16 | `b2aa71d8...8fb` (13440 B) | 17 `8483e878...aeb` (13424 B) | `cpapp-b.bin`: 61 Thumb-2 hook/branch words (`0xBF27FC`, `0xBF28B0`, `0xC98314`, `0x7d9e96..0x7d9ea6`, etc.) |
| 3 | `og35k_mpr_av_a7iv_v1` | 19 | `8d6d56d8...f41` (22968 B) | 20 `48afaa67...152` (22992 B) | `av-cam.bin` (17 sites) + `libmpr.so` (37 sites incl. mapped `LOAD[0]` `0x9c7c0`/`0x2e9e50` reloc) |
| 4 | `extfmt_a7iv_v1` | 37 (36 check) | `3a8a8410...5db` (28712 B) | 38 `6b0edd11...7ae` (28792 B) | `appFw.so` Extended Format UI (`Menu > Shooting > Image Quality > File Format`, lazy `mmap` state via `0x8F5FFE0`) |

## Build & Offline Verification

```bash
python3 contrib/a7iv/ff4k60_58k50/build_cp_a7iv.py --cp /path/to/cpapp-b.bin --out out
python3 contrib/a7iv/ff4k60_58k50/emu_cp_a7iv.py /path/to/cpapp-b.bin
python3 contrib/a7iv/ff4k60_58k50/build_og35k_mpr_av_a7iv.py --av /path/to/av-cam.bin --mpr /path/to/libmpr.so --out out
python3 contrib/a7iv/ff4k60_58k50/build_extfmt_a7iv.py --ap /path/to/appFw.so --out out
python3 windows/tools/camera_tests/CT6_memory_read_check/open_gate_apply.py --ff4k60-58k50-only --selftest
python3 windows/tools/camera_tests/CT6_memory_read_check/open_gate_apply.py --ff4k60-58k50-putback --selftest
pytest tests/
```
