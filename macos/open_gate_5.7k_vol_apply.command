#!/bin/bash
# Sony A7 IV (firmware 6.02): 5.7K Open Gate Volatile (offline-emulated).
# OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
VERSION="2.3"
printf '\033]0;%s\007' "A7 IV 5.7K Open Gate Volatile (offline-emulated) - kit $VERSION"
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" --real57-vol "$@"
