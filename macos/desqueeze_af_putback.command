#!/bin/bash
# Sony A7 IV (firmware 6.02): put back desqueeze_af_a7iv_v1.
# OFFLINE-EMULATED ONLY - NOT YET RUN ON PHYSICAL HARDWARE.
VERSION="2.1"
printf '\033]0;%s\007' "A7 IV de-squeeze AF/Tracking putback - kit $VERSION"
echo "==== A7 IV de-squeeze AF/Tracking frames putback, kit $VERSION ===="
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" --desqueeze-af-putback "$@"
