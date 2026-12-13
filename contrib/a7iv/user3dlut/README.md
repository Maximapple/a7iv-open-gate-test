# Sony A7 IV (ILCE-7M4, firmware 6.02) — Native 17³ User 3D-LUT (`PPLUT1–4` + Log Shooting Display LUT + `User1–16` `.cube`)

> **Status: `OFFLINE-EMULATED ONLY — not yet tested on physical hardware`**
>
> All four steps are **100% volatile RAM-only**. Zero flash partitions, NAND files, `Backup.bin`, or boot loaders are modified. A cold boot (battery out for 10 seconds) restores stock completely.

## Method Comparison (`Erlla Method 08` vs Native 17³ VFX MLUT)

| Aspect | `Erlla Method 08` (Creative Look JSON) | Native 17³ VFX MLUT (this port, `.cube`) |
|---|---|---|
| LUT / Look format | 9-parameter Creative Look JSON (`PRIVATE/M4ROOT/GENERAL/LUT/*.json`) compiled from `.cube` offline | Sony native `.cube` files read directly from SD card `/PRIVATE/SONY/PRO/LUT/*.cube` |
| Hardware block | Creative Look / ST tone curve + saturation + detail parameters | Real hardware 17×17×17 (`17³`) VFX MLUT block (`cpapp-b.bin` Task 160 + DMAC ch5 + 124 B grid config) |
| Storage & persistence | Persistent flash cache + `Backup.bin` slot flags | **100% volatile RAM-only**: cache redirected to `tmpfs` `/tmp_wbshd/l` + `/tmp_wbshd/l/AAA`, all Backup writes clamped |
| Camera menu targets | Custom Creative Look slots | Native `Log Shooting` (`Display LUT`, `Select LUT` `s709`/`709(800%)`/`User1–16`, `Embed LUT`), `Picture Profile` `PPLUT1–4` (`PP12–PP15`), `Manage User LUTs` |

## 100% Volatile RAM-Only Architecture

* **Storage redirect (`tmpfs` RAM disk):** Sony's `appFw.so` LUT strings `/usr/data/lut` and `/usr/data/lut/AAA` (`0x04B95C6B`, `0x04B95C59`) are redirected to `/tmp_wbshd/l` and `/tmp_wbshd/l/AAA` (`mount -t tmpfs none /tmp_wbshd` verified in `init2` — never `/tmp` or `/setting/lut`, which are flash VFAT!). `mount_lut` (`0x0313A8E8`) creates those `tmpfs` directories and returns `0`; `umount_lut` (`0x0313A938`) returns `0` without unmounting `/tmp_wbshd`. Because `/tmp_wbshd` lives only in RAM, imported `.cube` caches disappear automatically on power-off; keep `.cube` files on SD `/PRIVATE/SONY/PRO/LUT/`.
* **`Backup_write@PLT + 8` clamp (`lutclamp_a7iv_v1`):** Applied **first** before any User LUT UI is exposed. Intercepts `0x01716A48` (`STUB+8`, chaining cleanly after `bkclamp3` / `camid` at `STUB+0`) for verified callers (`THREAD_RET 0x0364BDEC` and 5 `WRAPPER_RETS`) and redirects non-stock values into private `.bss` scratch slots (`0x08F58010..0x08F58028`), leaving caller RAM untouched:
  * `PictureProfile` (`0x02CF0053`, `0x02CF0054`): `0..11` pass through untouched; `> 11` (`PPLUT1–4`) clamps low byte to `0`.
  * `LogShooting` (`0x02CF1443..4`), `ColorGamut` (`0x02CF1445..6`, `0x02CF1C9D..E`), `EmbedLut` (`0x02CF1447..8`), `ApplyLut` (`0x02CF1C9B..C`), `SelectLUT` (`0x02CF1453..4`), `DisplayLUT` (`0x02CF1456`), `BaseSensitivity` (`0x02CF158C..D`), `PPLUT1–4` links (`0x02CF153B..0x02CF1542`), `UserLUT 1..12` exist/gamut (`0x02CF10F7..0x02CF111A`, `0x02CF134A..D`, `0x02CF1350..3`, `0x02CF1356..9`): `0` passes untouched; non-zero clamps low byte to `0`.

## Step Order & Non-Collision

* **Apply (`--user-3dlut-only` / `--user-3dlut`):**
  1. `lutclamp_a7iv_v1` (level 37) — `appFw.so` `Backup_write@PLT + 8` clamp (`0x016ED010..0x016ED170`, `.bss 0x08F58010..0x08F58028`)
  2. `user3dlut_cp_cave_a7iv_v1` (level 16) — `cpapp-b.bin` VFX MLUT engine + lazy one-shot `Task 160` / DMAC ch5 / `MLUT_DBG_OVERRIDE` (`0x0143C9F5 = 0`) initializer (`922` words = `3,688 B` across `44` verified isolated `XN=0` dead functions in `[0x128000..0xb11000)`, `.bss 0x01567FC8..0x01567FF4`)
  3. `user3dlut_cp_hooks_a7iv_v1` (level 16) — `9` single-word 4-byte-aligned CP ROM hooks (`0x0A94A0C`, `0x0A94A34`, `0x0A94A58`, `0x0A94A80`, `0x0A94AA4`, `0x0A95200`, `0x0A97E74`, `0x0A97EA0`, `0x0A64B04`)
  4. `user3dlut_ap_a7iv_v1` (level 37) — `appFw.so` stubs (`0x016ED1F0..0x016ED234`), UIPC bridge (`0x016ED280..0x016EDC90`), `.bss g_lut_isp_state` (`0x08F58000`), `/tmp_wbshd/l` redirect, `9` menus, `33` menu options, `PP_TABLE[12..15]`, `11` relocated `HAITA` predicates, and `12` UIPC / S-Log3 ISP / PP-clamp hooks
* **Put back (`--user-3dlut-putback`):** Exact reverse (`user3dlut_ap` -> `user3dlut_cp_hooks` -> `user3dlut_cp_cave` -> `lutclamp`).

| Existing A7 IV Mod | RX / Text / Cave | RW / BSS | Overlap with `user3dlut` |
|---|---|---|---|
| `camid`, `shutterangle3`, `cineei2`, `bkclamp3` (`appFw.so`) | `0x016D2820..0x016EC140`, `STUB+0` | `0x08F50000..0x08F55100`, `0x08F5FFD0` | **Zero** (`user3dlut` uses `0x016ED010..0x016EDC90`, `STUB+8`, `0x08F58000..28`) |
| `ddxbase`, `hdmi32`, `ibisroll` (`cpapp-b.bin`) | `0x007D9EA4`, `0x009B5400+`, `0x00B10E60..0x00B10FDC` | `0x015643FC` | **Zero** (all 44 CP slots explicitly exclude `ddxbase`, `hdmi32`, `ibisroll`, and use `0x01567FC8..F4`) |
