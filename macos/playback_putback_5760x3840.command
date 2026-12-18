#!/bin/bash
# Sony A7 IV (firmware 6.02): put back PL30 then PL20 (5.7K in-camera playback).
# Ported from @yanispap's ArcaneLantern/fx2-open-gate-test#37.
# OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
# Take the battery out for 10 seconds afterwards to restore ogfile57r300m1_v4 to stock.
VERSION="2.3"
printf '\033]0;%s\007' "A7 IV 5.7K playback put back - kit $VERSION"
echo "==== A7 IV 5.7K playback put back (PL30 -> PL20), kit $VERSION ===="
echo "OFFLINE-EMULATED ONLY - not yet tested on physical hardware."
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" --play57-putback "$@"
