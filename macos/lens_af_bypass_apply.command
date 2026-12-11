#!/bin/bash
# Sony A7 IV (firmware 6.02): Erlla Method 05 non-Sony lens AF capability bypass (lens_af_bypass_a7iv_v1).
# OFFLINE-EMULATED ONLY - NOT YET RUN ON PHYSICAL HARDWARE.
# Writes TEMPORARY bytes into coprocessor RAM via DMA (1 word at 0x997618 in cpapp-b.bin).
# Put back with lens_af_bypass_putback.command or a 10-second cold boot (battery out).
VERSION="2.3"
printf '\033]0;%s\007' "A7 IV Non-Sony Lens AF Bypass - kit $VERSION"
echo "==== A7 IV Non-Sony Lens AF Bypass (lens_af_bypass_a7iv_v1), kit $VERSION ===="
echo "A7 IV open gate test kit $VERSION (build 6c646ec3c117a5174a824716284af453) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern"
echo "GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk."
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" --lens-af-bypass-only "$@"
