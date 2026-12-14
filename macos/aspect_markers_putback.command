#!/bin/bash
# Sony A7 IV (firmware 6.02): put Aspect Markers and Backup_write clamp back to stock (RAM-only).
# OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
VERSION="2.3"
printf '\033]0;%s\007' "A7 IV Aspect Markers Put Back - kit $VERSION"
echo "==== A7 IV Aspect Markers Put Back (RAM-only), kit $VERSION ===="
echo "OFFLINE-EMULATED ONLY — not yet tested on physical hardware."
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" --aspect-markers-putback "$@"
