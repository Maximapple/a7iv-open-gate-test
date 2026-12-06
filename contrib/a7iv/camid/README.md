# Cam ID + Reel# (`camid_a7iv_v1` + `camid_bkclamp_a7iv_v1`) for Sony A7 IV (`ILCE-7M4`, firmware `6.02`)

**Status: OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.**

100% volatile RAM-only (zero flash, NVRAM, or `Backup.bin` writes). A cold boot (battery out for 10 seconds) restores stock.

## Components

1. **`camid_bkclamp_a7iv_v1`** (`expected_pb_camid_bkclamp_a7iv_v1.h`, levels `36/37/38`):
   - Applied **before** `camid_a7iv_v1` and put back **last**.
   - Hooks `appFw.so`'s `Backup_write` PLT stub (`0x1716a40`, GOT `0x5a57e60`) via 12 dead `.rela.dyn` `R_AARCH64_ABS64` records in `.rela.dyn` (`0x016d2820..0x016d2940`, 236/288 bytes), strictly disjoint from `shutterangle3_a7iv_v1` (`0x016d3000..0x016d3c00`).
   - Uses private 8-byte `.bss` slots `0x08f51000` (5 daemon wrapper callers `0x30b7f4c`, `0x308be94`, `0x30a27a4`, `0x30a3358`, `0x30b7bd8`) and `0x08f51008` (`THREAD_RET` `0x364bdec`), disjoint from `shutterangle3` (`0x08f50000`).
   - Clamps `BKID_APP_UPDATE_REQUIRED_XAVCS_FILE_NAME_REEL_NUMBER` (`0x02cf1be3`: `0/1 -> 2` OFF) and `BKID_APP_SETTING_XAVCS_AUTO_NAMING` (`0x02cf0240`: `!= 0 -> 0` STANDARD) in transit to `Backup_write` without modifying live RAM buffers, so `Backup.bin` never persists `UNSETTLED` or non-stock auto-naming across power cycles.

2. **`camid_a7iv_v1`** (`expected_mp_camid_a7iv_v1.h`, levels `18/19/20`, 38 sites):
   - **2 `.text` guarded skip branches**: `0x3456638` (`01010054 -> 08000014`, `b.ne -> b #0x3456658`) and `0x345c3c0` (`61010054 -> 0b000014`, `b.ne -> b #0x345c3ec`), skipping both paths that write `0` (`UNSETTLED`) to property `0x35dd` (`BKID 0x02cf1be3`), preventing Movie REC lockout across all 28 `0x2930044 -> 0x1b8bc04` callers.
   - **1 `.rodata` support byte**: property `0x5c7` entry (`PRED_TABLE 0x562f900 + 24*0x5c7 = 0x56383a8`), array `0x4ac2218`, byte `0x4ac2219`: `00 -> 01`.
   - **30 `.rodata` choice records** (`0x80` stride, col `19` at `+0x6a`, `0000 -> 0100`): File Name Format (`0xd9`) rec `1` (opt `709`), Camera ID (`0xdb`) rec `0..25` (opts `713..738`), Camera Position (`0xdd`) rec `0..2` (opts `739..741`).
   - **4 `.data.rel.ro` menu items** (Leaf `0x59543d8`, col `19` at `+0x52`, `0000 -> 0100`): `0xda` (`Cam ID + Reel# Settings`), `0xdb` (`Camera ID`), `0xdc` (`Reel Number`), `0xdd` (`Camera Position`).
   - **1 anonymous `.bss` inhibit byte**: `0x7feaba6` (`01 -> 00`, read via `0x1c855bc -> 0x28f3b88` `[0x7feab90 + 0x16]`).

## Pinned Helper Libraries (`windows/tools/camera_tests/CT6_memory_read_check/helper/`)

| File | SHA-256 | Size | Role |
|---|---|---:|---|
| `libJit_level36_camid_bkclamp_a7iv_v1.so` | `f2f3449fc5160a6ce7fb733847e69450b3b1857e807687dcdf08f2287111b6b0` | 13080 | Read-only check (`camid_bkclamp_a7iv_v1`) |
| `libJit_level37_camid_bkclamp_a7iv_v1.so` | `dd3ee26bfe9df2b08b0cda073de7a1474e95943e8e1ae21be3d96c9352de3021` | 14608 | Apply clamp (`camid_bkclamp_a7iv_v1`, runs **first**) |
| `libJit_level38_camid_bkclamp_a7iv_v1.so` | `7156319ef3fedc55bc7b268ec50a8886e6ef79830b42820f123a1bc5a94ea251` | 14616 | Put back clamp (`camid_bkclamp_a7iv_v1`, runs **last**) |
| `libJit_level18_camid_a7iv_v1.so` | `833431ea44a299f56f19cc97dc7bfe0dc729bc36f9ab42d99fdaec2938b3876c` | 21624 | Read-only check (`camid_a7iv_v1`) |
| `libJit_level19_camid_a7iv_v1.so` | `53e811c46391662ed4fc02769ab1392b270a130710c504c146bcebc616e846bd` | 22224 | Apply 38 sites (`camid_a7iv_v1`, runs **second**) |
| `libJit_level20_camid_a7iv_v1.so` | `6dc8dfd285e4c09522c8ea5cd6b908b0d65eb1a03ff8acbae2386e98abe7c15f` | 22224 | Put back 38 sites (`camid_a7iv_v1`, runs **first**) |

## Commands

```bash
python -B windows/tools/camera_tests/CT6_memory_read_check/open_gate_apply.py --camid-check
python -B windows/tools/camera_tests/CT6_memory_read_check/open_gate_apply.py --camid-only
python -B windows/tools/camera_tests/CT6_memory_read_check/open_gate_apply.py --camid-putback
python -B windows/tools/camera_tests/CT6_memory_read_check/open_gate_apply.py --camid
```
