#!/bin/bash
# Sony A7 IV (firmware 6.02): Put back Native 17^3 User 3D-LUT (reverse order: ap -> cp_hooks -> cp_cave -> lutclamp).
# OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
VERSION="2.3"
printf '\033]0;%s\007' "A7 IV Put back Native 17^3 User 3D-LUT - kit $VERSION"
echo "==== A7 IV Put back Native 17^3 User 3D-LUT, kit $VERSION ===="
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" --user-3dlut-putback "$@"
