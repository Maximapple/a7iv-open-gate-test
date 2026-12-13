#!/bin/bash
# Sony A7 IV (firmware 6.02): Erlla Method 13 popup suppression (hs10bit_a7iv_v1 + ntscpal_a7iv_v1, level 37).
# OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
# 100% volatile RAM-only appFw.so patches (zero flash, NAND, Backup.bin, or sdboot-loader writes).
# hs10bit takes effect immediately in RAM; ntsc-pal applies to warm standby/resume cycles only (not cold boot).
VERSION="2.3"
printf '\033]0;%s\007' "A7 IV Suppress Popups Apply - kit $VERSION"
echo "==== A7 IV Suppress Popups Apply (hs10bit_a7iv_v1 + ntscpal_a7iv_v1), kit $VERSION ===="
echo "OFFLINE-EMULATED ONLY — not yet tested on physical hardware."
echo "hs10bit takes effect immediately in RAM; ntsc-pal applies to warm standby/resume cycles only (not cold boot)."
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" --suppress-popups-only "$@"
