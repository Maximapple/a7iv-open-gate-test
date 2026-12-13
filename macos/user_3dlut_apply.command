#!/bin/bash
# Sony A7 IV (firmware 6.02): Native 17^3 User 3D-LUT (PPLUT1-4, Display LUT, User1-16 .cube).
# OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
# 100% volatile RAM-only: redirects LUT cache to tmpfs /tmp_wbshd/l and clamps Backup writes.
# Put back with user_3dlut_putback.command or a 10-second cold boot (battery out).
VERSION="2.3"
printf '\033]0;%s\007' "A7 IV Native 17^3 User 3D-LUT - kit $VERSION"
echo "==== A7 IV Native 17^3 User 3D-LUT (RAM-only), kit $VERSION ===="
echo "A7 IV open gate test kit $VERSION - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern"
echo "GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk."
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" --user-3dlut-only "$@"
