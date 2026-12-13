# Sony A7 IV (ILCE-7M4, firmware 6.02) — Cine EI / Cine EI Quick / Base ISO (800 / 2500) / Exposure Index

> **Status: `OFFLINE-EMULATED ONLY — not yet tested on physical hardware`**
>
> All three components are 100% volatile RAM-only patches applied via `/proc/self/mem` (`LEVEL 36` check, `LEVEL 37` apply, `LEVEL 38` put back). No flash partition, NAND, `Backup.bin`, or `sdboot-loader` is modified. A cold boot (battery out for 10 seconds) restores stock completely.

## Firmware findings (`appFw.so` SHA-256 `1e1b9202eaa69198f20df03dbfdab2f103b206cc4ebcd2e7bd817e6a710018a2`)

* **`MenuUtility` column mapping:** `[0x05A59788] = 26` maps via `0x01C0BFF4` / `0x01C16460` to **column `19` (`SL`, `ILCE-7M4`)**.
* **Dual Base ISO architecture:** In `Base ISO` (`0x664`, `0x03FCFC70`), Sony's A7 IV 6.02 menu/validator (`0x02F86444` / `0x02F86320` / `0x025A038C`) supports **column `18` (`DOC`: `800 / 2500`)** rows `0` (`800`) and `1` (`2500`). Column `18` (`0x59e` Log Shooting includes Cine EI Quick & Cine EI, `0x664` Base ISO `800/2500`, `0x665` Switch EI, `0x666..0x668` EI Auto/Low/High) is copied into column `19` (`SL`).
* **Apply order (`--cineei-only` / `--cineei`):**
  1. `bkclamp3_a7iv_v1` (level 37) — installs the `Backup_write@PLT` clamp **first** so flash backup is protected before any Cine EI option is exposed.
  2. `ceiiso_a7iv_v1` (level 37) — enables Sony's native Cine EI base-ISO lock rule for column `19`.
  3. `cineei2_a7iv_v1` (level 37) — unlocks predicates, UI visibility, HAITA inhibit counters & cells, and sequence/BK4 hooks.
* **Putback order (`--cineei-putback`):** Reverse order (`cineei2_a7iv_v1` -> `ceiiso_a7iv_v1` -> `bkclamp3_a7iv_v1`), clamping live `RAM_LOG_VA` `<= 1`, persistent unit `<= 1`, and `RAM_BASE_ISO_VA -> 0` first.

## Component Summary & Verified Addresses

| Component | Target | Cave / RAM Allocations | Function & Verification |
|---|---|---|---|
| `bkclamp3_a7iv_v1` | `Backup_write@PLT` (`0x01716A40`), GOT `0x05A57E60` | RX cave `0x016EC020..0x016EC140` (`288`B, 60 insns = `240`B); `.bss` slots `0x08F54000, +8, +0x10, +0x18` | Intercepts verified callers (`THREAD_RET 0x0364BDEC` and 5 `WRAPPER_RETS`: `0x0308BE94`, `0x030A27A4`, `0x030A3358`, `0x030B7BD8`, `0x030B7F4C`). Clamps Log Shooting BKIDs `0x02CF1443`/`4` (`> 1 -> 1`) and Base ISO BKIDs `0x02CF1449`/`A` (`!= 0 -> 0`) into private `.bss` slots; upper 7 bytes & caller buffer untouched. |
| `ceiiso_a7iv_v1` | `0x05B28C70` (`tbl[19]`) := live `*(0x05B28C68)` (`lo + 0x051FD750`) | Data-only (1 pointer, zero code pages modified) | Copies DOC col-18 (`800/2500`) ISO rule object (`RULE_OBJ = 0x051AA170`, `TABLE_VA = 0x05B28BD8`, `tag = 0x00000077000003AA`) to SL col-19 with 11 relocation/data guards. |
| `cineei2_a7iv_v1` | 4 hooks, 6 predicates, 62 UI bytes, 76 counters, 7 cell spans (113 bits) | RX cave `0x016EB3C0..0x016EB480` (`192`B); undo record `0x08F55000..0x08F55100` (`256`B) | Hooks: `bk4_clamp_1` (`0x0270ACA8`), `bk4_clamp_2` (`0x0270B944`), `step8_seq_1` (`0x03222804`, ISO enum `0x0E`/`0x13` via `RAM_LOG_VA 0x07FEC770` & `RAM_BASE_ISO_VA 0x07FEE3C0`), `step8_seq_2` (`0x0322305C`). Support predicates `SUPPORT 0x0560C110` (`0x59E, 0x664..0x668`) -> `ALWAYS_YES 0x0294FF04`. Counters `0x07F90128` (`< 28751`), cells `0x055676C0`. |

## Non-Collision with Other A7 IV Mods

| Mod | Binary | RX / Text / Cave Range | RW / Data / BSS Range |
|---|---|---|---|
| `pr-xml3x2` | `appFw.so` | `0x0006E1C0..0x0006E220` | — |
| `camid` | `appFw.so` | `0x016D2820..0x016D2940` | — |
| `shutterangle3` | `appFw.so` | `0x016D3000..0x016D3C00` | — |
| `cineei2_a7iv_v1` | `appFw.so` | `0x016EB3C0..0x016EB480` | `0x08F55000..0x08F55100` (undo) |
| `bkclamp3_a7iv_v1` | `appFw.so` | `0x016EC020..0x016EC140` | `0x08F54000..0x08F54020` (4 x 8B slots) |
| `ddxbase_a7iv_v1` | `cpapp-b.bin` (COP) | `0x00B10F40..0x00B10FDC`, `0x007D9EA4` | COP DMA only |
| `ibisroll_a7iv_v1` | `cpapp-b.bin` (COP) | 5 Roll words in COP RAM | COP DMA only |

## Pinned Helper Libraries (`.so <= 65520` bytes)

* `libJit_level36_bkclamp3_a7iv_v1.so`: `13192` B — SHA-256 `58f1a048cc6cd54fef8b699901c8e3fdd933c35dda26fc871c9e119586635d93`
* `libJit_level37_bkclamp3_a7iv_v1.so`: `14816` B — SHA-256 `6f3d87b43cca9c9aa26706aa26e0757a437661e1fc6cbe9b03439df47a7c4997`
* `libJit_level38_bkclamp3_a7iv_v1.so`: `14832` B — SHA-256 `ea969d330180bac4be67dc5554e68346660fd95b89d4dcdc82cc036c41f44d5e`
* `libJit_level36_ceiiso_a7iv_v1.so`: `6760` B — SHA-256 `9108f317daadfddb28ddd1ebfeb16a1d966dac42dfea1a85be531bc39ab41084`
* `libJit_level37_ceiiso_a7iv_v1.so`: `8064` B — SHA-256 `a00b2c07bc90d2dc2fb701a040b6200d0eab1f57312f500f5d929065a0de28f5`
* `libJit_level38_ceiiso_a7iv_v1.so`: `8080` B — SHA-256 `077657204b2d77390dd1542e5cf78d1bebb4d811a679a51e413937ca2fc185de`
* `libJit_level36_cineei2_a7iv_v1.so`: `11552` B — SHA-256 `fe8a32713e4a065c8f277048d89d26973796bf689fe96fc17e3c31a247cc0754`
* `libJit_level37_cineei2_a7iv_v1.so`: `15712` B — SHA-256 `b223a18499fbbc4a43e24dbd8471ebfc94bb3444758cc54bf00e492f0671fd24`
* `libJit_level38_cineei2_a7iv_v1.so`: `15416` B — SHA-256 `06fe3c999f88ec8459863003e55ef7c736a07122f9381b486670e5cbf8b3fdd9`

## Offline Unicorn Emulation Proof

Run against extracted A7 IV 6.02 `appFw.so`:
* `contrib/a7iv/cineei/ceiiso/emu_ceiiso_a7iv.py`: **37/37 passed, 0 failed** (levels 36/37/38, `ct6_level1_run.check_result`, 88 single-byte guard corruptions, bad slot refusals, rollback, `UNDO INCOMPLETE`).
* `contrib/a7iv/cineei/bkclamp3/emu_bkw3_a7iv.py`: **21/21 passed, 0 failed** (levels 36/37/38 ordering, guard refusal, rollback, real-binary Unicorn tests of `Backup_write@PLT` across all 5 `WRAPPER_RETS` + `THREAD_RET`, `0x02CF1443/4` & `0x02CF1449/A` clamps, passthroughs).
* `contrib/a7iv/cineei/cineei2/emu_cineei2_a7iv.py`: **53/53 passed, 0 failed** (levels 36/37/38, `ct6_level1_run.check_result`, selective undo & live `RAM_LOG_VA` / `RAM_BASE_ISO_VA` putback clamping, refusals, rollback, real-binary `is_param_supported` / `is_choice_supported`, `step8_seq_1/2`, `bk4_clamp_1/2`).
