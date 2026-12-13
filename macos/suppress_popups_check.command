#!/bin/bash
# Sony A7 IV (firmware 6.02): Read-only check for suppress_popups (hs10bit_a7iv_v1 + ntscpal_a7iv_v1, level 36).
# OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
VERSION="2.3"
printf '\033]0;%s\007' "A7 IV Suppress Popups Check - kit $VERSION"
echo "==== A7 IV Suppress Popups Check (hs10bit_a7iv_v1 + ntscpal_a7iv_v1), kit $VERSION ===="
echo "OFFLINE-EMULATED ONLY — not yet tested on physical hardware."
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" --suppress-popups-check "$@"
