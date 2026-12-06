#!/bin/bash
# Sony A7 IV (firmware 6.02): put back HDMI 3:2 monitoring (hdmi32_a7iv_v1 + hdmi32_pro_a7iv_v1).
# OFFLINE-EMULATED ONLY - NOT YET RUN ON PHYSICAL HARDWARE.
VERSION="2.1"
printf '\033]0;%s\007' "A7 IV HDMI 3:2 monitoring putback - kit $VERSION"
echo "==== A7 IV HDMI 3:2 monitoring putback, kit $VERSION ===="
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" --hdmi32-putback "$@"
