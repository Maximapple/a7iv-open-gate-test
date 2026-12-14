#!/bin/bash
# Sony A7 IV (firmware 6.02): read-only check for Backup_write clamp and 16-ratio Aspect Markers.
# Variable Shutter (HIGH_RES_SS) is already 100% enabled in stock A7 IV 6.02 firmware.
# OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
VERSION="2.3"
printf '\033]0;%s\007' "A7 IV Aspect Markers Check (read-only) - kit $VERSION"
echo "==== A7 IV Aspect Markers Check (read-only, zero writes), kit $VERSION ===="
echo "OFFLINE-EMULATED ONLY — not yet tested on physical hardware."
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" --aspect-markers-check "$@"
