#!/bin/bash
# Sony A7 IV (firmware 6.02): desqueeze_af_a7iv_v1 AF/Tracking focus-frame rect gate.
# OFFLINE-EMULATED ONLY - NOT YET RUN ON PHYSICAL HARDWARE.
# Writes TEMPORARY bytes into coprocessor RAM (3 atomic steps: gate -> body -> commit).
# Put back with desqueeze_af_putback.command or a 10-second cold boot (battery out).
VERSION="2.1"
printf '\033]0;%s\007' "A7 IV de-squeeze AF/Tracking frames - kit $VERSION"
echo "==== A7 IV de-squeeze AF/Tracking frames (desqueeze_af_a7iv_v1), kit $VERSION ===="
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" --desqueeze-af-only "$@"
