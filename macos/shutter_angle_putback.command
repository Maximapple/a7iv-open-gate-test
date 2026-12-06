#!/bin/bash
# Sony A7 IV (firmware 6.02): put back shutterangle3_a7iv_v1 (True Shutter Angle 3.0).
# OFFLINE-EMULATED ONLY - NOT YET RUN ON PHYSICAL HARDWARE.
VERSION="2.1"
printf '\033]0;%s\007' "A7 IV put back True Shutter Angle 3.0 - kit $VERSION"
echo "==== A7 IV put back True Shutter Angle 3.0 (shutterangle3_a7iv_v1), kit $VERSION ===="
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" --shutter-angle-putback "$@"
