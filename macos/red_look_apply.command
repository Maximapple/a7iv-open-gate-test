#!/bin/bash
# Sony A7 IV (firmware 6.02): RED Log3G10 + RWG (log3g10_a7iv_v1 + rwg_a7iv_v1).
# OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
# Set Picture Profile Gamma=S-Log3 and Color Mode=S-Gamut3.Cine. Mutually exclusive with ARRI LogC4/AWG4.
VERSION="2.3"
printf '\033]0;%s\007' "A7 IV RED Log3G10 + RWG - kit $VERSION"
echo "==== A7 IV RED Log3G10 + RWG, kit $VERSION ===="
echo "A7 IV open gate test kit $VERSION (build 6c646ec3c117a5174a824716284af453) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern"
echo "GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk."
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" --red-look-only "$@"
