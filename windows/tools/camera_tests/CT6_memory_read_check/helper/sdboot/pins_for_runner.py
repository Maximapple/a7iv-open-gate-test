# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>; Copyright (C) 2026 Maximapple (contributor; see NOTICE)
"""Check that ct6_level1_run.py pins every step of a7ivboot with matching SHA-256."""
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
KIT = HERE.parent.parent
RUNNER = KIT / "ct6_level1_run.py"
PINS = HERE / "a7ivboot_pins.json"


def loader_steps():
    pins = json.loads(PINS.read_text(encoding="utf8"))["steps"]
    out = {}
    for code, info in pins.items():
        if not code.startswith("W"):
            continue
        lvl = 100 + int(code[1:])
        des = "a7ivboot_" + code.lower()
        out[des] = (lvl, "sdboot/" + info["file"], info["sha256"])
    return out


def check_runner():
    sys.path.insert(0, str(KIT.parent / "CT1_usb_first_contact"))
    sys.path.insert(0, str(KIT))
    import ct6_level1_run
    want = loader_steps()
    bad = []
    for des, (lvl, rel, hsh) in want.items():
        if des not in ct6_level1_run.DESIGN_LIBS:
            bad.append("%s missing from DESIGN_LIBS" % des)
            continue
        got = ct6_level1_run.DESIGN_LIBS[des].get(lvl)
        if got != (rel, hsh):
            bad.append("%s mismatch: runner %r vs pins %r" % (des, got, (rel, hsh)))
            continue
        real = (KIT / "helper" / rel).read_bytes()
        if hashlib.sha256(real).hexdigest() != hsh:
            bad.append("%s file %s does not match SHA-256" % (des, rel))
    if bad:
        print("\n".join(bad))
        return 1
    print("ct6_level1_run.py holds %d loader steps of build a7ivboot_v1, all SHA-256s verified" % len(want))
    return 0


if __name__ == "__main__":
    sys.exit(check_runner())
