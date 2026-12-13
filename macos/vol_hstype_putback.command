#!/bin/bash
# Sony A7 IV (firmware 6.02): Put back Volatile Movie-only HsTypeToIndex.
# OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
VERSION="2.3"
printf '\033]0;%s\007' "A7 IV Put back Volatile Movie-only HsTypeToIndex - kit $VERSION"
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" --vol-hstype-putback "$@"
