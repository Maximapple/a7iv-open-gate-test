#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only. Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
# Sony A7 IV (firmware 6.02): put back spatial CamNrs + high-ISO limiter LIM28 (nrslim28off_v1) and temporal 3DNR (nrvoff_v1) via level-17 helpers.
# Then do the saving sequence it prints: the camera saved the temporal switch, a cold boot alone does not restore it.
VERSION="2.4"
printf '\033]0;%s\007' "A7 IV put back noise reduction + LIM28 - kit $VERSION"
echo "==== A7 IV put back noise reduction + LIM28, kit $VERSION ===="
echo "A7 IV open gate test kit $VERSION (build 6c646ec3c117a5174a824716284af453) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern"
echo "GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk."
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" --nr-putback --nr-off --lim28-off "$@"
