"""Compile libJit_level{18,19,20}_camid_a7iv_v1.so and libJit_level{36,37,38}_camid_bkclamp_a7iv_v1.so.

  python -B contrib/a7iv/camid/build_camid_a7iv.py [OUTPUT_DIR]
"""
import hashlib
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
HELPER = ROOT / "windows/tools/camera_tests/CT6_memory_read_check/helper"


def main():
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else HELPER
    out.mkdir(parents=True, exist_ok=True)
    common = [
        sys.executable, "-m", "ziglang", "cc",
        "-target", "aarch64-linux-gnu", "-std=gnu11", "-O1",
        "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
        "-nostdlib", "-ffreestanding", "-fno-stack-protector",
        "-fno-builtin", "-fno-asynchronous-unwind-tables",
        "-Wl,-soname,libJit.so", "-Wl,--no-undefined", "-Wl,-z,now",
        "-g0", "-s", "-Wl,-z,max-page-size=4096",
    ]
    builds = [
        (
            out / ("libJit_level%d_camid_a7iv_v1.so" % lv),
            ["-DLEVEL=%d" % lv, '-DMP_H="expected_mp_camid_a7iv_v1.h"', "-DAVCAM_PHYS=0x401000000UL", "-I", str(HELPER), str(HERE / "a7iv_camid.c")],
        )
        for lv in (18, 19, 20)
    ] + [
        (
            out / ("libJit_level%d_camid_bkclamp_a7iv_v1.so" % lv),
            ["-DLEVEL=%d" % lv, '-DPB_H="expected_pb_camid_bkclamp_a7iv_v1.h"', "-I", str(HELPER), str(HERE / "camid_bkclamp_pb.c")],
        )
        for lv in (36, 37, 38)
    ]
    for so, extra in builds:
        subprocess.run(common + extra + ["-o", str(so)], check=True, capture_output=True)
        print("%s  %d  %s" % (hashlib.sha256(so.read_bytes()).hexdigest(), so.stat().st_size, so.name))


if __name__ == "__main__":
    main()
