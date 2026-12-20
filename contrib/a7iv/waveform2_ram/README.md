# Sony A7 IV (ILCE-7M4) 6.02 — RAM-Only Live Exposure Waveform V2 (`waveform2_a7iv_v1`)

> **Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware.**
> All results are verified solely by ARM32/Thumb-2 and dual-ASLR AArch64 Unicorn emulation against stock Sony ILCE-7M4 6.02 `cpapp-b.bin` and `appFw.so`.
> **100% volatile RAM-only:** zero flash writes, zero `/setting`, zero `Backup.bin`, zero UXC string edits.

## Attribution

Core `"WFM3"` 748 B wire protocol, Stars-and-Bars OPD metering waveform renderer, orientation sync (`0xe8 "WFMO"`), and EVF/LCD Histogram electronic level overlay are ported/adapted from:
- `Erlla/sony-a7m4-custom-firmware` (`methods/20-exposure-waveform-v2/`, `native/exposure-waveform-v2/`)
- Upstream: `Hearts-Ace/sony-a7r5-custom-firmware` (`waveform-display-v2`)

Upstream LensWB (`0xe7 LWBC`) is excluded.

## What Is Kept (RAM-Only Runtime) vs. Skipped (Flash-Only)

- **Kept (RAM-only):**
  - **CP (`wfm2_cp_ram.bin`, `2,968 B`, Thumb-2 @ `0x00BA4000`, RW @ `0x001178C0..0x00117EB4`):** 5 direct Thumb-2 hooks (`0x002B402A` OPD publish, `0x00AA8A96` VSYNC arm, `0x0062BCA2` VDF div clamp, `0x001A8CE6` notify WFM3 pack + stale zeroing, `0x00425EFA` `0xe8 "WFMO"` orient RX).
  - **CP MMU stub (`wfm2_cp_mmu_stub.bin`, `96 B`, ARM @ `0x00108F40..0x00108FA0`):** One-shot call to stock `mmu_map(0x0147A2A8, 0x00BA4000, 0x1000, 0x00BA4000, 0x0F, 1, -1)` + `ICIALLU`/`BPIALL`/`dsb`/`isb`. Placed in the unused zero tail of the early boot page `0x00108000..0x00109000` (`attr=0x02`: `XN=0`, `AP=RW/NO`, uncached), bracketed by 32 B leading (`0x00108F20..0x00108F40`) and 96 B trailing (`0x00108FA0..0x00109000`) zero guards. Zero overlap with `hdmi32`/`hdmi32_pro` (`0x00B10E60..0x00B10F20`), `ddxbase` (`0x00B10F40..0x00B10FDC`), `desqueeze_af`, `ibisroll`, `lensaf`, or `lut3d_a7iv_cp_v1`.
  - **AP (`wfm2_ap_ram.bin`, `12,424 B` + `2,752 B` BSS, position-independent AArch64):** Zero GOT, zero `.rela.dyn`, zero LSE atomics, zero undefined symbols. Uses runtime `wfm2_ap_env` pointer table (offset `0x3000`) filled with `appFw_base + offset`. Mapped W^X inside the unmapped 64 KB ELF alignment gap `[0x050BC000..0x050CC000)` between `appFw.so` `PH[0]` and `PH[1]`: 5×16 B indirect relays (`80 B`, RX @ `0x050BC000..0x050BC050`), `.text`+`.rodata` (RX @ `0x050BD000..0x050C0000`), `.data`+`.bss` (RW @ `0x050C0000..0x050C1000`). Zero overlap with `PH[0]` file bytes (`lut3d_a7iv_v1`, `lcdcycle_v7`, `cineei`, `shutterangle3`, `camid`, `aspect-markers`, `ntsc30-hevc`).
  - **Live USB `libJit` sender wrappers:** `libJit_a7iv_wfm2_apply.so` & `libJit_a7iv_wfm2_putback.so` (freestanding AArch64 `ziglang` `aarch64-linux-gnu.2.17`, `<= 65,520 B`, raw `svc #0`, zero LSE, full `libsencore.so` prologue + AP/CP old-value guards, atomic check-before-write, COW `mprotect` + `dc cvau`/`ic ivau` for AP, `dmm_alloc`/`sen_dma_transfer` bounce buffer for CP, reverse rollback, 15/15 CT6 safety refusals verified in Unicorn).
  - Playback Y/R/G/B histograms (`geom_idx 5..8`) bypass completely to stock code.
- **Skipped (flash-only — NOT present in this build):**
  - All 34-language `string_*.uxc` string bank edits (`0x0204E8C0..0x0204E8C7`).
  - `appFw.so` flash rebuild (`PH[28..29]`) and `.rela.dyn` menu-table / validator edits.
  - `cpapp-b.bin` cold-boot `.stream` rebuild (`cp_ext_boot.S`, `0x02AF8000`, heap shrink).
  - `/setting` persistence and `Backup.bin` writes.

## Honest Hardware & UX Caveats

1. **No camera menu label / toggle UI:** Because flash UXC strings (`0x0204E8C0..0x0204E8C7`) and menu `.rela.dyn` swaps are skipped, there is **no** `Setup → Display Option → Waveform Display` or `Level on Histogram` menu row. Control is exposed via two volatile RAM words inside `g_wfm2_ap_env` (offset `0x3000`):
   - `enable_waveform` (`+0x08`, default `0` = Waveform V2 ON when loaded; `1` = restore stock histogram)
   - `enable_level_hist` (`+0x0C`, default `0` = OFF; `1` = dual-axis electronic level overlay on EVF & LCD DISP Histogram)
2. **Physical hardware testing pending:** Both `libJit_a7iv_wfm2_apply.so` and `libJit_a7iv_wfm2_putback.so` are offline-emulated only in Unicorn and have **not** yet been executed on a physical A7 IV 6.02.
3. **CP runtime `XN=1 → XN=0` transition untested on physical hardware:** Although stock `mmu_map` (`0x005821C8`) updates all 4 secondary TTBs and broadcasts `TLBIMVAIS`, executing `wfm2_cp_mmu_stub` @ `0x00108F40` live at runtime on Cortex-A9 MPCore (and verifying `0x00108000..0x00109000` remains `XN=0` post-boot) has not yet been tested on a physical camera.
4. **Custom aspect ratios / OpenGate 3:2 Movie:** `0x0011D000` and `0x00117100` are pure zero on stock A7 IV 6.02; when absent, CP safely defaults to native `3:2` (still) / `16:9` (movie).

## Build & Offline Verification

```bash
python3 contrib/a7iv/waveform2_ram/build_waveform2_ram_a7iv.py \
  --cpapp-b /path/to/a7iv_602/cpapp-b.bin \
  --appfw-so /path/to/a7iv_602/appFw.so

A7IV_CPAPP_B=/path/to/a7iv_602/cpapp-b.bin \
A7IV_APPFW_SO=/path/to/a7iv_602/appFw.so \
pytest tests/test_waveform2_ram_a7iv.py -v
```
