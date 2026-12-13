# A7 IV (ILCE-7M4) 6.02 — Volatile Movie-Only `HsTypeToIndex` & Drop-In Volatile `og57cp`

> **Status:** **OFFLINE-EMULATED ONLY — not yet tested on physical hardware.** Verified via Capstone disassembly and Unicorn ARM32 Thumb-2 + ARM64 emulation on A7 IV 6.02 `cpapp-b.bin`. Cold boot / battery pull restores stock `.text` and RAM tables.

Offline-designed and Unicorn-verified 100% volatile coprocessor `.text` RAM patch (`cpapp-b.bin`) that returns `idx = 4` (4 scaler units for 5.76K) in Movie 4K (`r0 == 1`, `r5 in {2, 3}`), while keeping **Still AND S&Q (`r0 != 1`) 100% stock** with **ZERO writes to `0x0143c9b8` (`CamShadow` NVRAM `BKID 0x00030072`)**.

Ported from `@jeromykovatana`'s FX30 6.01 (`fx30#48`) and ZV-E10 II 1.02 (`zve10ii#15`) volatile Movie-only `HsTypeToIndex` pattern and A6700 2.00 (`feat/volatile-hstype-a6700`).

## Why not write `0x0143c9b8`?

In A7 IV 6.02 `cpapp-b.bin`, the BKID table at `0x00fc2eb4` maps `BKID 0x00030072` to the `0x100`-byte `CamShadow` block at `0x0143c9a8` (`0x00fc2e6c`). Legacy `og57cp_v3` wrote `0x03000000` to `0x0143c9b8` (`0x0143c9a8 + 0x10`), which:
1. Persists in NVRAM (`BKID 0x00030072`) across battery pulls and crashes.
2. Unconditionally overrides `r1 = 4` at `0x00430da2..0x00430dba` in `HsTypeToIndex` (`0x00430d5c..0x00430e08`), including when `r0 != 1` (Still AND S&Q modes `0x0ae0/0x0ae1/0x0b20/0x0bc0`), hitting `0x00430dde` (`FATAL`, line `0x47f`).

## Patch (`0x00430da2..0x00430db2`)

In A7 IV 6.02 `HsTypeToIndex` (`0x00430d5c`), `hs_type` (`arg1`) is held in `r5` (`0x00430d62: mov r5, r1`). The 16 bytes at `0x00430da2..0x00430db2` replace the `0x0143c9b8` CamShadow read directly:

```text
0x00430da2: 0128       cmp   r0, #1          ; Movie (1) vs Still / S&Q (0)
0x00430da4: 0ad1       bne   #0x430dbc       ; r0 != 1 -> leave stock r1 untouched
0x00430da6: aa1e       subs  r2, r5, #2
0x00430da8: 012a       cmp   r2, #1          ; r5 in {2, 3} (Movie 4K)?
0x00430daa: 98bf       it    ls
0x00430dac: 0421       movls r1, #4          ; Movie 4K -> 4 scaler units (idx = 4)
0x00430dae: 00f005b8   b.w   #0x430dbc       ; jump over dead CamShadow lookup
```

- **Movie 4K (`r0 == 1`, `r5 in {2, 3}`):** `r1 = 4` -> returns `idx = 4` (4 scaler units for 5.76K).
- **Movie HD (`r0 == 1`, `r5 not in {1, 2, 3}`):** keeps stock `r1` -> returns stock `idx = 3`.
- **Still & S&Q (`r0 != 1`):** branches straight to `0x00430dbc` -> 100% stock (`idx = 0`/`1`), never hits `0x00430dde` FATAL.
- **NVRAM (`0x0143c9b8`):** zero writes; guarded to verify `0x0143c9b8 == 0x00000000` before applying.

## Files

| File | Purpose |
|---|---|
| `volatile_hstype_a7iv_602.json` | Standalone `.text` patch JSON (4 sites / 16B at `0x00430da2..0x00430db2`, 4x 16B code anchors, `0x0143c9b8 == 0` guard) |
| `og57cp_volatile_a7iv_v1.json` | Drop-in volatile replacement for `og57cp_v3` omitting `0x0143c9b8` (4 `.text` + 4 RAM table sites, zero `0x0143c9b8` writes) |
| `expected_sites_vol_hstype_a7iv.h` | C header matching both JSONs |
| `src/a7iv_vol_hstype.c` | Freestanding AArch64 helper (`LEVEL=16/17` standalone `.text` & `-DWITH_OG57CP_RAM=1` `og57cp_volatile_a7iv_v1`) |
| `build.sh` | Reproducible Zig (`clang`) AArch64 `.so` builder |
| `libJit_level16_volatile_hstype_a7iv_602.so` | Standalone `.text` apply helper (`9,272` B) |
| `libJit_level17_volatile_hstype_a7iv_602.so` | Standalone `.text` putback helper (`9,304` B) |
| `libJit_level16_og57cp_volatile_a7iv_v1.so` | Drop-in volatile `og57cp` apply helper (`11,752` B) |
| `libJit_level17_og57cp_volatile_a7iv_v1.so` | Drop-in volatile `og57cp` putback helper (`11,784` B) |
| `verify_volatile_hstype_a7iv.py` | Offline Capstone + Unicorn ARM32 (Movie/Still/S&Q) + ARM64 + 2-build reproducibility verifier |
| `SHA256SUMS` | SHA-256 manifest for all committed artifacts |

## Offline Verification

```bash
A7IV_CPAPP_B=/path/to/a7iv/cpapp-b.bin python3 verify_volatile_hstype_a7iv.py
shasum -a 256 -c SHA256SUMS
```
