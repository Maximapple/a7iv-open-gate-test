#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only. Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
# Sony A7 IV (firmware 6.02): apply camid_bkclamp_a7iv_v1 (level 37) then camid_a7iv_v1 (level 19) in RAM only.
# Put back with camid_putback.command or a 10-second cold boot (battery out).
# OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
VERSION="2.3"
printf '\033]0;%s\007' "A7 IV Cam ID + Reel# (RAM-only) - kit $VERSION"
echo "==== A7 IV Cam ID + Reel# (RAM-only), kit $VERSION ===="
echo "A7 IV open gate test kit $VERSION (build 6c646ec3c117a5174a824716284af453) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern"
echo "GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk."
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" --camid-only "$@"
