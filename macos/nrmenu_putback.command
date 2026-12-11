#!/bin/bash
# Sony A7 IV (firmware 6.02): put back NR Custom Key menu + 2560p PB classifiers (nrmenu_a7iv_v1, level 38).
VERSION="2.3"
printf '\033]0;%s\007' "A7 IV Put Back NR Custom Key Menu - kit $VERSION"
echo "==== A7 IV Put Back NR Custom Key Menu (nrmenu_a7iv_v1), kit $VERSION ===="
echo "A7 IV open gate test kit $VERSION (build 6c646ec3c117a5174a824716284af453) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern"
echo "GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk."
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" --nr-menu-putback "$@"
