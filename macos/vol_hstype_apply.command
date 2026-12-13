#!/bin/bash
# Sony A7 IV (firmware 6.02): Volatile Movie-only HsTypeToIndex (offline-emulated).
# OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
VERSION="2.3"
printf '\033]0;%s\007' "A7 IV Volatile Movie-only HsTypeToIndex (offline-emulated) - kit $VERSION"
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" --vol-hstype "$@"
