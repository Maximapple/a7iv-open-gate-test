#!/bin/bash
# Sony A7 IV (firmware 6.02): put back Cine EI bundle (cineei2 -> ceiiso -> bkclamp3).
# OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
# Clamps live RAM Log Shooting <= 1 & Base ISO -> 0 first, then restores appFw.so sites. Cold boot does the same.
VERSION="2.3"
printf '\033]0;%s\007' "A7 IV Put Back Cine EI - kit $VERSION"
echo "==== A7 IV put back Cine EI bundle (cineei2 -> ceiiso -> bkclamp3), kit $VERSION ===="
echo "A7 IV open gate test kit $VERSION (build 6c646ec3c117a5174a824716284af453) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern"
echo "GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk."
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" --cineei-putback "$@"
