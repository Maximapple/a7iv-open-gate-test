#!/bin/bash
# Sony A7 IV (firmware 6.02): HDMI 3:2 monitoring (hdmi32_a7iv_v1 + hdmi32_pro_a7iv_v1).
# OFFLINE-EMULATED ONLY - NOT YET RUN ON PHYSICAL HARDWARE.
# Writes TEMPORARY bytes into coprocessor RAM (3 steps: picture_ratio, cave at 0xb10e60, commit hooks).
# Put back with hdmi32_putback.command or a 10-second cold boot (battery out).
VERSION="2.1"
printf '\033]0;%s\007' "A7 IV HDMI 3:2 monitoring - kit $VERSION"
echo "==== A7 IV HDMI 3:2 monitoring (hdmi32_a7iv_v1 + hdmi32_pro_a7iv_v1), kit $VERSION ===="
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" --hdmi32-only "$@"
