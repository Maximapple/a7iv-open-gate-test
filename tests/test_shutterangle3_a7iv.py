"""Offline AArch64 ELF & appFw.so Unicorn tests for shutterangle3_a7iv_v1 (A7 IV 6.02).

OFFLINE-EMULATED ONLY -- NOT YET RUN ON PHYSICAL HARDWARE.
"""
from __future__ import annotations

import importlib.util
import json
import os
import struct
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
CONTRIB = ROOT / "contrib/a7iv/shutterangle3"
sys.path.insert(0, str(CT6))
sys.path.insert(0, str(CT6.parent / "CT1_usb_first_contact"))
import ct1_common as c  # noqa: E402
import ct6_level1_run as R  # noqa: E402
import open_gate_apply as app  # noqa: E402

DESIGN = ROOT / "windows/tools/modding/designs/shutterangle3_a7iv_v1.json"
CONTRIB_DESIGN = CONTRIB / "shutterangle3_a7iv_v1.json"
HEADER = CONTRIB / "expected_pb_shutterangle3_a7iv_v1.h"
BUILDER = CONTRIB / "build_shutter3_a7iv.py"
HAS_UNICORN = importlib.util.find_spec("unicorn") is not None

APPFW_MAPPED = 0x050C0000
ELF_HDR_GUARD = bytes.fromhex("7f454c46020101030000000000000000")


def _parse_elf_dynamic(so_path: Path) -> dict:
    elf = so_path.read_bytes()
    assert elf[:4] == b"\x7fELF" and elf[4] == 2  # ELF64
    e_phoff = struct.unpack_from("<Q", elf, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", elf, 0x36)
    phs = [struct.unpack_from("<IIQQQQQQ", elf, e_phoff + i * e_phentsize) for i in range(e_phnum)]
    va2off = lambda va: next(p[2] + va - p[3] for p in phs if p[0] == 1 and p[3] <= va < p[3] + p[5])
    dyn = next(p for p in phs if p[0] == 2)
    needed, soname, init_sz = [], None, 0
    strtab_va = None
    pairs = []
    for o in range(dyn[2], dyn[2] + dyn[5], 16):
        tag, val = struct.unpack_from("<qQ", elf, o)
        if tag == 0:
            break
        pairs.append((tag, val))
        if tag == 5:  # DT_STRTAB
            strtab_va = val
        elif tag == 27:  # DT_INIT_ARRAYSZ
            init_sz = val
    strtab_off = va2off(strtab_va)
    cstr = lambda o: elf[strtab_off + o:elf.index(b"\x00", strtab_off + o)].decode("ascii")
    for tag, val in pairs:
        if tag == 1:  # DT_NEEDED
            needed.append(cstr(val))
        elif tag == 14:  # DT_SONAME
            soname = cstr(val)
    return {"needed": needed, "soname": soname, "init_arraysz": init_sz}


def _load_synthetic_appfw(design: dict) -> bytearray:
    buf = bytearray(APPFW_MAPPED)
    buf[0:16] = ELF_HDR_GUARD
    for p in design["patches"]:
        off = int(p["va"], 16)
        old_b = bytes.fromhex(p["old"])
        buf[off:off + len(old_b)] = old_b
    return buf


def _emulate_elf(so_path: Path, appfw_mem: bytearray, fail_after_write: int | None = None) -> tuple[str, int]:
    from unicorn import UC_ARCH_ARM64, UC_HOOK_INTR, UC_MODE_ARM, Uc
    from unicorn import arm64_const as A

    elf = so_path.read_bytes()
    off, es, num = struct.unpack_from("<Q", elf, 0x20)[0], *struct.unpack_from("<HH", elf, 0x36)
    ph = [struct.unpack_from("<IIQQQQQQ", elf, off + k * es) for k in range(num)]
    SOB, APP_BASE, STACK, STOP = 0x10000000, 0x4000000000, 0x50000000, 0x60000000
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(A.UC_ARM64_REG_CPACR_EL1, mu.reg_read(A.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    mu.mem_map(SOB, 0x100000)
    mu.mem_map(STACK, 0x100000)
    mu.mem_map(STOP, 0x1000)
    mu.mem_map(APP_BASE, APPFW_MAPPED)
    mu.mem_write(APP_BASE, bytes(appfw_mem))

    for p in ph:
        if p[0] == 1:
            mu.mem_write(SOB + p[3], elf[p[2]:p[2] + p[5]])
    dyn = next(p for p in ph if p[0] == 2)
    tags = {}
    for o in range(dyn[2], dyn[2] + dyn[5], 16):
        t, v = struct.unpack_from("<qQ", elf, o)
        if t == 0:
            break
        tags[t] = v
    va2off = lambda va: next(p[2] + va - p[3] for p in ph if p[0] == 1 and p[3] <= va < p[3] + p[5])
    for t, s in ((7, 8), (23, 2)):
        for o in range(va2off(tags[t]), va2off(tags[t]) + tags[s], 24) if t in tags else ():
            where, info, add = struct.unpack_from("<QQq", elf, o)
            assert (info & 0xFFFFFFFF) == 1027
            mu.mem_write(SOB + where, struct.pack("<Q", SOB + add))
    init = [struct.unpack("<Q", mu.mem_read(SOB + tags[25] + o, 8))[0] for o in range(0, tags[27], 8)]

    maps_txt = f"{APP_BASE:012x}-{APP_BASE + APPFW_MAPPED:012x} r-xp 00000000 00:00 1 /usr/lib/appFw.so\n".encode()
    st = {"out": bytearray(), "fds": {}, "writes": 0}
    X = lambda n: getattr(A, f"UC_ARM64_REG_X{n}")

    def hook_svc(uc, _intno, _ud):
        nr, a0, a1, a2, a3 = (uc.reg_read(X(i)) for i in (8, 0, 1, 2, 3))
        if nr == 56:  # openat
            raw = uc.mem_read(a1, 128)
            path = raw[:raw.index(0)].decode()
            if path.endswith("readcheck_result.txt"):
                r = 3
            elif path == "/proc/self/maps":
                r = 4
                st["fds"][4] = [maps_txt, 0]
            elif path == "/proc/self/mem":
                r = 5
            elif path == "/proc/version":
                r = 6
                st["fds"][6] = [b"Linux version 4.14.0-a7iv\n", 0]
            else:
                r = -2
        elif nr == 63:  # read
            if a0 in st["fds"]:
                buf, pos = st["fds"][a0]
                chunk = buf[pos:pos + a2]
                if chunk:
                    uc.mem_write(a1, chunk)
                st["fds"][a0][1] = pos + len(chunk)
                r = len(chunk)
            else:
                r = 0
        elif nr == 64:  # write
            if a0 == 3:
                st["out"].extend(uc.mem_read(a1, a2))
            r = a2
        elif nr == 67:  # pread64
            uc.mem_write(a1, bytes(appfw_mem[a3 - APP_BASE:a3 - APP_BASE + a2]))
            r = a2
        elif nr == 68:  # pwrite64
            st["writes"] += 1
            if fail_after_write is not None and st["writes"] == fail_after_write:
                r = -5
            else:
                appfw_mem[a3 - APP_BASE:a3 - APP_BASE + a2] = bytes(uc.mem_read(a1, a2))
                r = a2
        elif nr == 57:  # close
            st["fds"].pop(a0, None)
            r = 0
        elif nr == 175:  # sync
            r = 0
        else:
            raise AssertionError(f"unexpected syscall {nr}")
        uc.reg_write(X(0), r & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_INTR, hook_svc)
    for fn in init:
        mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0x80000)
        mu.reg_write(A.UC_ARM64_REG_X30, STOP)
        mu.emu_start(fn, STOP)
    return st["out"].decode("utf-8"), st["writes"]


class ShutterAngle3A7IVTests(unittest.TestCase):
    def test_libraries_present_pinned_and_abi(self):
        self.assertIn("shutterangle3_a7iv_v1", R.DESIGN_LIBS)
        pins = R.DESIGN_LIBS["shutterangle3_a7iv_v1"]
        self.assertEqual(set(pins.keys()), {36, 37, 38})
        for lvl, step in ((37, app.SHUTTERANGLE3), (38, app.SHUTTERANGLE3_PB)):
            self.assertEqual(step[0], lvl)
            self.assertEqual(step[1], "shutterangle3_a7iv_v1")
            self.assertEqual(step[2], pins[lvl][1])
        for lvl, (name, sha) in pins.items():
            so_path = CT6 / "helper" / name
            self.assertTrue(so_path.is_file(), so_path)
            self.assertEqual(c.sha256(so_path.read_bytes()), sha, f"level {lvl}")
            abi = _parse_elf_dynamic(so_path)
            self.assertEqual(abi["needed"], [])
            self.assertEqual(abi["soname"], "libJit.so")
            self.assertEqual(abi["init_arraysz"], 8)

    def test_design_json_and_disjoint_from_other_caves(self):
        self.assertEqual(DESIGN.read_text(encoding="utf8"), CONTRIB_DESIGN.read_text(encoding="utf8"))
        d = json.loads(DESIGN.read_text(encoding="utf8"))
        self.assertEqual(d["design"], "shutterangle3_a7iv_v1")
        self.assertEqual(d["build"], "a7iv_602")
        self.assertIs(d["persistent_writes"], False)
        self.assertEqual(d["rx_cave"], "0x16d3000")
        self.assertEqual(d["rw_state"], "0x8f50000")
        self.assertEqual(len(d["patches"]), 179)
        caves = [p for p in d["patches"] if p["kind"] == "S-cave"]
        hooks = [p for p in d["patches"] if p["kind"] == "hook"]
        self.assertEqual(len(caves), 164)
        self.assertEqual(len(hooks), 15)
        for p in d["patches"]:
            va = int(p["va"], 16)
            # Strictly inside appFw.so RX region (< 0x050BBA58), disjoint from lcdcycle_v7 (0x050bba60..0x050bc000)
            self.assertLess(va, 0x050BBA58)
        hdr = HEADER.read_text(encoding="utf8")
        self.assertIn('#define PB_DESIGN "shutterangle3_a7iv_v1"', hdr)
        self.assertIn("#define PB_N_S0   180", hdr)

    def test_launchers_desktop_and_cli_selftest_dry_run(self):
        for name in ("shutter_angle_apply", "shutter_angle_putback"):
            self.assertTrue((ROOT / "macos" / f"{name}.command").is_file())
            self.assertTrue((ROOT / "windows" / f"{name}.cmd").is_file())
        d = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf8"))
        action_args = [tuple(a["args"]) for a in d["actions"]]
        for flag in ("--shutter-angle-only", "--shutter-angle-putback"):
            self.assertIn((flag,), action_args)
        self.assertIn(("--shutter-angle",), [tuple(b["args"]) for b in d["boxes"]])
        self.assertIn("--shutter-angle", d["extra"])
        for args in (["--shutter-angle-only"], ["--shutter-angle-putback"], ["--shutter-angle"]):
            for mode in ("--selftest", "--dry-run"):
                r = subprocess.run(
                    [sys.executable, "-I", "-B", str(CT6 / "open_gate_apply.py"), *args, mode],
                    capture_output=True, text=True, encoding="utf8", errors="replace",
                )
                self.assertEqual(r.returncode, 0, (args, mode, r.stdout[-400:], r.stderr[-400:]))

    @unittest.skipUnless(HAS_UNICORN, "unicorn not installed")
    def test_unicorn_elf_lifecycle_refusal_and_rollback(self):
        design = json.loads(DESIGN.read_text(encoding="utf8"))
        mem = _load_synthetic_appfw(design)
        stock = bytes(mem)
        libs = {lvl: CT6 / "helper" / R.DESIGN_LIBS["shutterangle3_a7iv_v1"][lvl][0] for lvl in (36, 37, 38)}

        out36, w36 = _emulate_elf(libs[36], mem)
        self.assertIn("== level 36 verdict: READY:", out36)
        self.assertEqual(w36, 0)

        out37, w37 = _emulate_elf(libs[37], mem)
        self.assertIn("DONE: every site holds the target bytes (apply)", out37)
        self.assertEqual(w37, 179)

        out36a, w36a = _emulate_elf(libs[36], mem)
        self.assertIn("== level 36 verdict: APPLIED:", out36a)
        self.assertEqual(w36a, 0)

        out37b, w37b = _emulate_elf(libs[37], mem)
        self.assertIn("NOTHING TO DO:", out37b)
        self.assertEqual(w37b, 0)

        out38, w38 = _emulate_elf(libs[38], mem)
        self.assertIn("DONE: every site holds the target bytes (put back)", out38)
        self.assertEqual(w38, 179)
        self.assertEqual(bytes(mem), stock)

        out38b, w38b = _emulate_elf(libs[38], mem)
        self.assertIn("NOTHING TO DO:", out38b)
        self.assertEqual(w38b, 0)

        bad = bytearray(stock)
        bad[0] ^= 0xFF
        out_bad, w_bad = _emulate_elf(libs[37], bad)
        self.assertIn("!! refused:", out_bad)
        self.assertEqual(w_bad, 0)

        rb = bytearray(stock)
        out_rb, _ = _emulate_elf(libs[37], rb, fail_after_write=10)
        self.assertIn("NOT DONE: a step failed; every site this run touched was put back", out_rb)
        self.assertEqual(bytes(rb), stock)

    @unittest.skipUnless(
        HAS_UNICORN and bool(os.environ.get("A7IV_APPFW")) and Path(os.environ.get("A7IV_APPFW", "")).is_file(),
        "A7IV_APPFW not set",
    )
    def test_real_appfw_emulation_with_binary(self):
        r = subprocess.run(
            [sys.executable, str(BUILDER), "--appfw", os.environ["A7IV_APPFW"], "--verify-only"],
            capture_output=True, text=True, encoding="utf8", errors="replace",
        )
        self.assertEqual(r.returncode, 0, (r.stdout[-500:], r.stderr[-500:]))
        self.assertIn("[PASS] real-dispatch C1 key toggle (buf/out cleared), dual-plane OSD", r.stdout)
        self.assertIn("[PASS] sync hooks (A/B/FF/SQ) + w2=0/1 dial stepping + 3 LR bypasses verified", r.stdout)


if __name__ == "__main__":
    unittest.main()
