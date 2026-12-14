<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>; Copyright (C) 2026 Maximapple (contributor; see NOTICE) -->
# Sony A7 IV (`ILCE-7M4` 6.02) Start-Up Loader (`a7ivboot`)

> **WARNING: OFFLINE-EMULATED ONLY — NOT RUN RAM-ONLY OR ON CAMERA HARDWARE.**
>
> All verification of this loader has been performed exclusively offline inside Unicorn AArch64 + Linux VFS emulation (`emu/emu_a7ivboot.py`, `emu/emu_a7ivcp_diff.py`, `emu/emu_a7ivread_out.py`) and host `/bin/dash` flow checks (`tests/test_sdboot_rules_a7iv.py`). It has **NOT** been run RAM-only on a physical A7 IV and has **NOT** been installed on flash. Never install on flash without first reviewing `AGENTS.md` Section 5 and completing RAM-only verification on hardware.

## Summary

- **Firmware gate (fail-closed):** Strictly requires `/version.txt == 30181_18.2026041801` (Sony A7 IV `6.02`). Any mismatch refuses cleanly before any write.
- **Dual-slot SD selection (`A7IVBOOT/SETTINGS.TXT` or `A7IVBOOT.TXT`, raw read-only `O_RDONLY`, `<= 256 B`, no mount):**
  - Checks non-char block nodes `/dev/mmcb1`, `/dev/mmcb`, `/dev/mmcc1`, `/dev/mmcc` (excluding `*-char`), supporting MBR and superfloppy across FAT16, FAT32, and exFAT.
  - Card absent on two consecutive cold boots (`nosd` x2) -> self-removes (`/etc/ld.so.preload` unlinked first, then `/etc/a7ivboot/` removed).
  - Card present without `SETTINGS.TXT` / `A7IVBOOT.TXT` -> clears `nosd`, applies nothing, runs stock, stays installed.
  - Unrecognized or `> 256 B` settings file -> behaves as absent (runs stock, stays installed).
  - Valid settings file (`plan=<name>` or `gate=4k|57k|69k|65k|squeeze|off`, `family=ntsc|pal`, `ddx=on|off`, `ibis=on|off`) -> executes the compiled-in allowlisted RAM-only step sequence using SHA-256-pinned step libraries.
- **Rule B (`try1`, `try2` 0-byte files):** Created atomically before the first step; cleared **only** after the same `im.elf` PID remains alive 60 s after the last step. Two uncleared attempts trigger immediate self-removal before any step runs.
- **Rule C / D / E compliance:** Counters are strictly 0-byte regular files; any non-empty, symlink, directory, unreadable, or unwritable counter removes the loader. `a7ivboot_hook.so` only performs the atomic RAM claim (`O_CREAT|O_EXCL`) and spawns the static freestanding binary `a7ivboot_helper` (no `PT_INTERP`, unaffected by `/etc/ld.so.preload`).
