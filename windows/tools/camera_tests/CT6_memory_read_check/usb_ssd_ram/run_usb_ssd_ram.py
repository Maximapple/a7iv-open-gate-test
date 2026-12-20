#!/usr/bin/env python3
"""Guarded zero-flash RAM-only USB launcher for ILCE-7M4 (Ver. 6.02)
USB-C 3.0 SSD Slot-2 Redirection.

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

import argparse
import hashlib
import platform
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
CT6 = HERE.parent
KIT = CT6.parent
sys.path.insert(0, str(KIT / "CT1_usb_first_contact"))
sys.path.insert(0, str(CT6))
sys.path.insert(0, str(CT6 / "helper"))


import ct1_common as c  # noqa: E402
import ct6_level1_run as R  # noqa: E402


FIRMWARE = "6.02"
MODEL = "ILCE-7M4"
LIB_PATH = HERE / "libJit_a7iv_usb_ssd_ram.so"
LIB_SHA256 = "b63c8bf69358e7ecb89c9b88e27b9afef78d3ca2156ef86590c1786ed9831fe5"
DEVINFO = HERE / "DeviceInfo.xml"
OUT_ROOT = HERE / "out"

_orig_make_sim = R.make_sim


def check_result(data: bytes):
    text = data.decode("utf8", "replace")
    lines = text.split("\n")
    problems = [ln for ln in lines if ln.startswith("!!")]
    return {
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "header_ok": lines[0].startswith("readcheck 1 level 95"),
        "euid": "0",
        "sections": [ln for ln in lines if ln.startswith("== ")],
        "problems": len(problems),
        "complete": any(ln.startswith("== done") for ln in lines[-3:]),
        "done": ("OUTCOME: USB_SSD_RAM_ARMED" in text) or ("OUTCOME: USB_SSD_LOG_FETCHED" in text),
    }


def canned_helper(_data: bytes):
    text = (
        "readcheck 1 level 95\n"
        "euid 0\n"
        "== A7 IV 6.02: RAM-Only USB-C 3.0 SSD (0 flash writes) ==\n"
        "OUTCOME: USB_SSD_RAM_ARMED\n"
        "== done, bytes written before this line: 100\n"
    )
    return text.encode(), "canned"


def make_sim(lib, files=None, fault=None):
    sim = _orig_make_sim(lib, files, fault)
    if "/usr/share/pmbp/DeviceInfo.xml" not in (files or {}):
        sim.fs["/usr/share/pmbp/DeviceInfo.xml"] = DEVINFO.read_bytes()
    return sim


class SlowReadInner:
    def __init__(self, inner, timeout_ms=20000):
        self._inner = inner
        self._timeout_ms = timeout_ms

    def read(self, length, ep=0, timeout=None):
        return self._inner.read(length, ep, self._timeout_ms if timeout is None else timeout)

    def __getattr__(self, name):
        return getattr(self._inner, name)


def configure() -> bytes:
    R.LEVEL = 195
    R.DESIGN = "a7iv_usb_ssd_ram"
    R.LIB = LIB_PATH
    R.LIB_SHA256 = LIB_SHA256
    R.KNOWN_LIBS = {LIB_SHA256: "a7iv_usb_ssd_ram"}
    R.check_result = check_result

    R.run_helper = canned_helper
    R.make_sim = make_sim
    c.EXPECTED_FIRMWARE = FIRMWARE
    c.EXTRACTED = HERE
    R.KNOWN_FILE = "DeviceInfo.xml"
    OUT_ROOT.mkdir(parents=True, exist_ok=True)
    c.PRIVATE_ROOT = OUT_ROOT
    return R.library()


def selftest(lib: bytes) -> None:
    w_cmd, d_cmd = "SET_FILE2", "FILE_DELETE2"
    s, sim, stopped = R.simulate(lib, R.body_run)
    assert not stopped and not sim.unexpected
    assert R.sent(s).count(w_cmd) == 1 and R.sent(s).count(d_cmd) == 1
    assert "/tmp/jiritsu/libJit.so" not in sim.fs and sim.loads == 1
    assert s.results["ct6"]["result"]["header_ok"] and s.results["ct6"]["result"]["done"]
    refusals = R.refusals(lib)
    assert len(refusals) >= 15, f"expected >=15 CT6 refusals, got {len(refusals)}"
    print(f"PASS  {MODEL} {FIRMWARE} RAM-only USB-C SSD launch + {len(refusals)}/{len(refusals)} CT6 safety refusals")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--go", action="store_true")
    a = ap.parse_args()
    lib = configure()
    selftest(lib)
    if a.selftest or not a.go:
        return
    import ct1_stage2_service as service
    tag = "a7iv_usb_ssd_ram"
    with c.Session(tag, test="CT6") as session:
        session.results.update(
            firmware_shown_on_camera=FIRMWARE,
            model=MODEL,
            which=tag,
            status="OFFLINE-EMULATED ONLY — not yet tested on physical hardware",
            library_sha256=R.LIB_SHA256,
            pc={"platform": platform.platform(), "python": sys.version.split()[0]},
        )
        inner = SlowReadInner(service.connect(session), timeout_ms=20000)
        try:
            R.service_session(session, inner, lambda cam: R.body_run(session, cam, lib), lib)
        finally:
            time.sleep(2)
            out = session.results.get("ct6", {})
            print("Done. On camera after:", out.get("library_on_camera_after"))
            print("Saved to:", session.dir)


if __name__ == "__main__":
    main()
