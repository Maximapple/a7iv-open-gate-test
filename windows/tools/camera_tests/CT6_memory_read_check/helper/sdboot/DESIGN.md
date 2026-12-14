<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>; Copyright (C) 2026 Maximapple (contributor; see NOTICE) -->
# Design & Compliance Notes (`a7ivboot`, `AGENTS.md` Sections 1–6)

**Status:** OFFLINE-EMULATED ONLY — NOT RUN RAM-ONLY OR ON CAMERA HARDWARE.

## Compliance Mapping

1. **Section 1 (Allowed operations):**
   - Reads firmware identity, `/sys/kernel/debug/suspend_stats`, SD block nodes (`O_RDONLY`, `/dev/mmcb1`, `/dev/mmcb`, `/dev/mmcc1`, `/dev/mmcc`), and `/proc/<im.elf>/maps` + `/proc/<im.elf>/mem`.
   - Writes ephemeral runtime files (`a7ivboot.log`, `a7ivboot.g*`, `a7ivboot.lock.*`, `a7ivboot.busy`, `a7ivboot.last_plan`, `a7ivboot.kitresult`, `a7ivboot_<step>.txt`) only under `/tmp_wbshd/`.
   - Writes camera memory exclusively through SHA-256-pinned step libraries (`L13`, `H5`, `P5`, `K5`, `J5`, `M5`, `N5`, `B5`, `L16`, `K16`, `M16`, `B16`, `S16`, `D16`, `C16`, `I16`, and outside encoder steps `X18..X27`).
   - Creates and deletes only 0-byte empty counter files (`nosd`, `try1`, `try2`) inside `/etc/a7ivboot/`.
   - Self-removal always unlinks `/etc/ld.so.preload` + `fsync("/etc")` **first**, then deletes `/etc/a7ivboot/*` and removes `/etc/a7ivboot/`.

2. **Section 2 (Unreachable operations):**
   - No `mount`/`umount`, no format tools, no `/setting/*` or `Backup.bin` access, no raw block writes, no kernel module / reboot / kill / sysrq calls, no execution of anything read from SD card.

3. **Section 3 (Rules A–E):**
   - **Rule A:** Two consecutive cold boots (`suspend_stats == 0`) with no SD card in either slot self-removes via 0-byte `nosd`. Any boot with a card clears `nosd`. Card present without `SETTINGS.TXT` / `A7IVBOOT.TXT` runs stock and keeps loader installed.
   - **Rule B:** `try1` / `try2` created (`O_CREAT|O_EXCL`) before first step; cleared only if `im.elf` preserves the exact same PID for 60 s (`12 x 5 s`) after the last step.
   - **Rule C:** Damaged, non-empty, symlink, directory, orphaned `try2`, unexpected counter names, or unreadable/unwritable counters/folder trigger immediate self-removal.
   - **Rule D & E:** `a7ivboot_hook.so` claims `/tmp_wbshd/a7ivboot.g<n>` (`O_CREAT|O_EXCL`), double-forks, checks manifest, and execs static `a7ivboot_helper`. `a7ivboot_helper` acquires `/tmp_wbshd/a7ivboot.lock.<n>` (`O_CREAT|O_EXCL`); a second helper in the same boot triggers self-removal.

4. **Section 4 (SD card is data, never command):**
   - `SD_FILE_CAP = 256` bytes. Matched strictly against `a7ivboot_plans[]`. Unrecognized or oversized settings behave as absent (stock, no removal).

5. **Section 5 (Offline emulation gates):**
   - Verified via `tests/test_sdboot_rules_a7iv.py` -> `emu/emu_a7ivboot.py` (Gates 5.1–5.5), `emu/emu_a7ivcp_diff.py`, and `emu/emu_a7ivread_out.py`.
