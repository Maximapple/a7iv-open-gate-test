#!/bin/bash
# Sony A7 IV (firmware 6.02): True Shutter Angle 3.0 (shutterangle3_a7iv_v1).
# OFFLINE-EMULATED ONLY - NOT YET RUN ON PHYSICAL HARDWARE.
# Writes TEMPORARY hooks/cave into appFw.so in camera RAM (zero flash/NVRAM writes).
# Put back with shutter_angle_putback.command or a 10-second cold boot (battery out).
VERSION="2.1"
printf '\033]0;%s\007' "A7 IV True Shutter Angle 3.0 - kit $VERSION"
echo "==== A7 IV True Shutter Angle 3.0 (shutterangle3_a7iv_v1), kit $VERSION ===="
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" --shutter-angle-only "$@"
