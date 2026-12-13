#!/bin/bash
# Sony A7 IV (firmware 6.02): Cine EI / Cine EI Quick / Base ISO (800/2500) / Exposure Index.
# OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
# 100% volatile RAM-only (bkclamp3_a7iv_v1 -> ceiiso_a7iv_v1 -> cineei2_a7iv_v1). Cold boot returns to stock.
VERSION="2.3"
printf '\033]0;%s\007' "A7 IV Cine EI / Base ISO 800-2500 - kit $VERSION"
echo "==== A7 IV Cine EI bundle (bkclamp3 -> ceiiso -> cineei2), kit $VERSION ===="
echo "A7 IV open gate test kit $VERSION (build 6c646ec3c117a5174a824716284af453) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern"
echo "GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk."
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" --cineei-only "$@"
