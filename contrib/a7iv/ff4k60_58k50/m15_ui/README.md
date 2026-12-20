# ILCE-7M4 (6.02) — Additive M12/M15 UI Expansion Companion

**Status: `OFFLINE-EMULATED ONLY` — not yet tested on physical hardware.**

Additive, 100% volatile RAM-only companion stacked cleanly on top of `extfmt_a7iv_v1` (leaves all existing pinned `ff4k60_58k50` and `m15_gaps` libraries byte-for-byte untouched). Uses disjoint post-`dlopen` `.rela.dyn` slack (`0x16F0000..0x16F4000`, zero overlaps vs `extfmt_a7iv_v1` or any other design).

- **`m15_ui_ap_a7iv_v1`** (`DT_NEEDED=[]`, `appFw.so`, apply order: `extfmt_a7iv_v1` -> `m15_ui_ap_a7iv_v1` before opening the menu):
  - **`n=6` (item `5599`, `0x0200FFF7`): `XAVC HS 3.5K HD`** — `fmt=8` (`XAVC S HD`), wire `0xA8` (`3504x1972 -> 1920x1080` oversampled `0x5002`), blocks `100/120p` (`131..135`), intercepts `SetMovieRecParam` on a `0x1D5`-byte stack copy to rewrite only main-stream `VideoParamComb` (`+0x178`: `1->6`, `3->8` via `m15_gaps`), keeping proxy fields (`+0x1A6/+0x1A8/+0x1AC`) strictly untouched.
  - **`n=7` (item `5600`, `0x0200FFF8`): `XAVC S 4K Full`** — `fmt=7` (`XAVC S 4K`), wire `0xA6` (`3504x1971 -> 3840x2160` uncropped FF `0x5002`), PRM `0x530` (`ext_native_s4k_rate` `0x1C36158`, `ext_stage_s4k_rate` `0x1CCB638`, `ext_s4k_rate_value` `0x7FEAF70`), item restriction `ext_native_s4k_item_restr` (`0x1C83754`). H.264 `comb=0/2` passed through unchanged.
- **Putback order:** `m15_ui_ap_a7iv_v1` putback restores the exact `extfmt_a7iv_v1` hook words and original `.rela.dyn` cave bytes; `extfmt_a7iv_v1` level 38 putback then restores stock `appFw.so`.
- **`cpapp-b.bin` untouched:** zero changes to `k60_full_format_copy` (`0x07D50FA`), zero `Erlla d141543` SP-shift exposure.
- **Honest scope notes:**
  - Erlla's `R357`/`H17..H20` (`mpr_r357.S` @ `0x514730`/`0x56984C`/`0x4912A0`/`0x601150`) belong to Erlla's private R326 `PHDR[15]/[16]` layout, which does not exist in stock `libmpr.so` (`LOAD[0]` ends `0x2E9E44`). Stock `libmpr.so` + `og35k_mpr_av_a7iv_v1` uses stock 4K validation (`comb=0/2`).
  - `XAVC S 4K` `140M`/`50M` (`0x53A`) `60p/50p` restriction menu rows are not blindly unlocked here; stock `VQuality` enum cases (`0x0F`, `0x08`) already exist in `appFw.so`, while `200M 4:2:2 10-bit` and `150M 4:2:0 8-bit` work via stock `fmt=7`.
