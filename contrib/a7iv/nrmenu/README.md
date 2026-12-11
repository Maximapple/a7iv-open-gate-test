# nrmenu_a7iv_v1 (A7 IV 6.02 Video NR Native Menu + Custom Key + 2560p Playback)

**Status:** OFFLINE-EMULATED ONLY — not yet tested on physical hardware.

Volatile RAM-only `PB_BLOCK` (`appFw.so` SHA-256 `1e1b9202eaa69198f20df03dbfdab2f103b206cc4ebcd2e7bd817e6a710018a2`) exposing a 5-state Video NR menu / Custom Key item (`leaf 0x43f` / `1087` at `0x5928450`, options `3357..3361` / aliases `0xcce..0xcd2` at `0x4017f70..0x40181f0`, Custom Key Tab 7 group 7 `gid=0x3c` slot 3 at `0x3fa03bc`) and 2560p in-camera playback classifiers (`0x24d30f4..0x24d3103`, `0x2e297f4..0x2e297ff`).

- **v2 async architecture**: `nr_avail()` and `nr_get()` perform zero `dmm_alloc`, zero DMA, and zero `/dev/mem` calls (`nr_get()` reads cached `d->staged` / `d->active`).
- **Coprocessor DMA writes (`nr_commit`)**: modifies only the two verified 64-byte coprocessor NR cache lines via `dlsym` (`_Z9dmm_allocjPj`, `_Z8dmm_freej`, `sen_dma_transfer`):
  - `CamNrv` 3DNR (`0x143ca54`, line `0x0143ca40` word `+5`, adjacent words `+4`/`+6` guarded `== 0`)
  - `CamNrs` Spatial NR + `S_LIM28_ONOFF` (`0x1a39188`, line `0x01a39180` word `+2`, adjacent word `+3` guarded `== 0`)
- **Custom Key disjointness**: Tab 7 group 7 (`gid=0x3c`, `0x3fa005c`, slot 3 at `0x3fa03bc`) is completely disjoint from `big6_v1` (group 0 slot 7) and `dsqmenu_v7` (group 6 slot 5).
- **Zero flash/NVRAM/Backup writes**: `PB_BLOCK` lives in anonymous `mmap` pages (`PROT_READ|PROT_EXEC` and `PROT_READ|PROT_WRITE`); a 10-second battery pull restores stock.
