#!/bin/bash
# Sony A7 IV (firmware 6.02): apply FF 4K 60p/50p, 3.5K OG & 5.8K PAL 50p (RAM-only, 4 atomic steps).
# OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
VERSION="2.3"
printf '\033]0;%s\007' "A7 IV FF 4K 60p & 5.8K 50p - kit $VERSION"
echo "==== A7 IV FF 4K 60p/50p, 3.5K OG & 5.8K PAL 50p, kit $VERSION ===="
echo "A7 IV open gate test kit $VERSION (build 6c646ec3c117a5174a824716284af453) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern"
echo "GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk."
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" --ff4k60-58k50-only "$@"
