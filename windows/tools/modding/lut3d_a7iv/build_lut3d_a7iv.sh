#!/bin/bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT_DIR="$HERE/../../camera_tests/CT6_memory_read_check/helper"
ZIG_PY="${ZIG_PY:-python3}"
CC=("$ZIG_PY" -m ziglang cc -target aarch64-linux-gnu -std=gnu11 -O1 -Wall -Wextra -Werror
    -fPIC -shared -nostdlib -ffreestanding -fno-stack-protector -fno-builtin
    -fno-asynchronous-unwind-tables -Wl,-soname,libJit.so -Wl,--no-undefined -Wl,-z,now
    -g0 -s -Wl,-z,max-page-size=4096)

mkdir -p "$OUT_DIR"
"${CC[@]}" -DHS_MODE=1 -I"$HERE" "$HERE/lut3d_a7iv_ap.c" -o "$OUT_DIR/libJit_a7iv_lut3d_apply.so"
"${CC[@]}" -DHS_MODE=0 -I"$HERE" "$HERE/lut3d_a7iv_ap.c" -o "$OUT_DIR/libJit_a7iv_lut3d_putback.so"
shasum -a 256 "$OUT_DIR/libJit_a7iv_lut3d_apply.so" "$OUT_DIR/libJit_a7iv_lut3d_putback.so" "$HERE/lut3d_a7iv_cp_mlut.bin"
ls -l "$OUT_DIR/libJit_a7iv_lut3d_apply.so" "$OUT_DIR/libJit_a7iv_lut3d_putback.so" "$HERE/lut3d_a7iv_cp_mlut.bin"
