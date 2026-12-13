# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
"""AArch64 Unicorn real-binary hook + ELF lifecycle verification for bkclamp3_a7iv_v1.

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.

Proves against A7 IV 6.02 appFw.so:
  1. ELF lifecycle of levels 36/37/38 (check/apply/putback + guard refusal + rollback):
     - level 37 writes 16 sites (15 cave chunks + STUB hook word written LAST);
     - level 38 restores STUB hook word FIRST, then 15 cave chunks, leaving stock bit-for-bit;
  2. Real-binary execution of Backup_write@PLT stub hook (0x01716A40 -> cave 0x016EC020):
     - BKID_LOG_APP (0x02CF1443) and BKID_LOG_MR (0x02CF1444) with payload byte > 1 (2, 3, 4)
       from all 5 WRAPPER_RETS workers or THREAD_RET: redirects x2 to private .bss slot
       SLOT_LOG_WRK (0x08F54000) or SLOT_LOG_THR (0x08F54008) with low byte 1, upper 7 bytes
       preserved, caller buffer untouched; values 0 and 1 pass through untouched;
     - BKID_ISO_APP (0x02CF1449) and BKID_ISO_MR (0x02CF144A) with non-zero low byte (1, 4)
       from all 5 WRAPPER_RETS workers or THREAD_RET: redirects x2 to private .bss slot
       SLOT_ISO_WRK (0x08F54010) or SLOT_ISO_THR (0x08F54018) with low byte 0, upper 7 bytes
       preserved, caller buffer untouched; value 0 passes through untouched;
     - NULL pointer, unrelated BKIDs, and unknown caller return addresses pass through untouched.
"""
from __future__ import annotations

import hashlib
import os
import struct
import sys
from pathlib import Path

from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, Uc
from unicorn.arm64_const import *

HERE = Path(__file__).resolve().parent
CEIISO_DIR = HERE.parent / "ceiiso"
sys.path.insert(0, str(CEIISO_DIR))
import emu_ceiiso_a7iv as E  # noqa: E402

A7IV_SHA = "1e1b9202eaa69198f20df03dbfdab2f103b206cc4ebcd2e7bd817e6a710018a2"
REPO = HERE.parents[3]
HELPER = REPO / "windows" / "tools" / "camera_tests" / "CT6_memory_read_check" / "helper"

STUB = 0x01716A40
STUB_GOT = 0x05A57E60
THREAD_CALL = 0x0364BDE8
THREAD_RET = 0x0364BDEC
WRAPPER = 0x0364BE28
WRAPPER_RETS = (
    0x0308BE94,
    0x030A27A4,
    0x030A3358,
    0x030B7BD8,
    0x030B7F4C,
)
BKID_LOG_APP = 0x02CF1443
BKID_LOG_MR = 0x02CF1444
BKID_ISO_APP = 0x02CF1449
BKID_ISO_MR = 0x02CF144A

CAVE = 0x016EC020
CAVE_BYTES = 240  # 15 * 16B sites
SLOT_LOG_WRK = 0x08F54000
SLOT_LOG_THR = 0x08F54008
SLOT_ISO_WRK = 0x08F54010
SLOT_ISO_THR = 0x08F54018
SLOTS = (SLOT_LOG_WRK, SLOT_LOG_THR, SLOT_ISO_WRK, SLOT_ISO_THR)


def run_hook_suite(z: bytes, applied_proc: E.SparseProcess, check):
    """Execute the hooked Backup_write stub / wrapper on real A7 IV 6.02 appFw.so bytes."""
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.mem_map(0x0, 0x08F70000)
    uc.mem_map(0x10000000, 0x40000)
    # PT_LOAD 0 (0..0x50BBA57) and PT_LOAD 1 (off=0x50BC648, va=0x50CC648, fsz=0xCECCE0)
    uc.mem_write(0x0, z[0:0x50BBA57])
    uc.mem_write(0x50CC648, z[0x50BC648:0x50BC648 + 0xCECCE0])
    # Overlay applied cave + STUB hook from SparseProcess
    for va, n in [(CAVE, CAVE_BYTES), (STUB, 4)]:
        uc.mem_write(va, applied_proc.read(E.BASE + va, n))

    FAKE_BK_WRITE = 0x10030000
    uc.mem_write(FAKE_BK_WRITE, b"\xc0\x03\x5f\xd6")  # ret
    uc.mem_write(STUB_GOT, struct.pack("<Q", FAKE_BK_WRITE))

    BUF = 0x10010000
    STACK = 0x10028000
    UPPER = 0x1122334455667700

    def reset_slots():
        for s in SLOTS:
            uc.mem_write(s, b"\x00" * 8)

    def invoke(via: str, bkid: int, payload: int | None, ret_va: int):
        reset_slots()
        if payload is not None:
            uc.mem_write(BUF, struct.pack("<Q", payload))
            x_buf = BUF
        else:
            x_buf = 0
        uc.reg_write(UC_ARM64_REG_SP, STACK)
        if via == "wrapper":
            uc.reg_write(UC_ARM64_REG_X0, bkid)
            uc.reg_write(UC_ARM64_REG_X1, x_buf)
            uc.reg_write(UC_ARM64_REG_X2, 4)
            uc.reg_write(UC_ARM64_REG_LR, ret_va)
            uc.emu_start(WRAPPER, FAKE_BK_WRITE, count=500)
        elif via == "stub":
            uc.reg_write(UC_ARM64_REG_X0, bkid >> 16)
            uc.reg_write(UC_ARM64_REG_X1, bkid)
            uc.reg_write(UC_ARM64_REG_X2, x_buf)
            uc.reg_write(UC_ARM64_REG_LR, ret_va)
            uc.emu_start(STUB, FAKE_BK_WRITE, count=500)
        else:
            raise ValueError(via)
        slot_vals = {s: struct.unpack("<Q", uc.mem_read(s, 8))[0] for s in SLOTS}
        return (
            uc.reg_read(UC_ARM64_REG_W0),
            uc.reg_read(UC_ARM64_REG_W1),
            uc.reg_read(UC_ARM64_REG_X2),
            slot_vals,
            struct.unpack("<Q", uc.mem_read(BUF, 8))[0] if payload is not None else 0,
        )

    # 1. Log Shooting BKIDs (0x02CF1443/4): >1 clamped to 1 across all 5 WRAPPER_RETS + THREAD_RET
    callers = [("wrapper", wret, SLOT_LOG_WRK, SLOT_ISO_WRK) for wret in WRAPPER_RETS]
    callers.append(("stub", THREAD_RET, SLOT_LOG_THR, SLOT_ISO_THR))

    log_ok = True
    for via, ret_va, want_log_slot, _ in callers:
        for bkid in (BKID_LOG_APP, BKID_LOG_MR):
            for val in (2, 3, 4):
                pay = UPPER | val
                w0, w1, x2, sv, orig = invoke(via, bkid, pay, ret_va)
                cond = (
                    w0 == (bkid >> 16)
                    and w1 == bkid
                    and x2 == want_log_slot
                    and sv[want_log_slot] == (UPPER | 1)
                    and all(sv[s] == 0 for s in SLOTS if s != want_log_slot)
                    and orig == pay
                )
                if not cond:
                    log_ok = False
                    check(False, f"log clamp failed {via} {ret_va:#x} bkid={bkid:#x} val={val}")
    check(log_ok, f"Log Shooting clamp (>1 -> 1) verified across {len(callers)} callers x 2 BKIDs x 3 values (36 cases)")

    # 2. Base ISO BKIDs (0x02CF1449/A): !=0 clamped to 0 across all 5 WRAPPER_RETS + THREAD_RET
    iso_ok = True
    for via, ret_va, _, want_iso_slot in callers:
        for bkid in (BKID_ISO_APP, BKID_ISO_MR):
            for val in (1, 4):
                pay = UPPER | val
                w0, w1, x2, sv, orig = invoke(via, bkid, pay, ret_va)
                cond = (
                    w0 == (bkid >> 16)
                    and w1 == bkid
                    and x2 == want_iso_slot
                    and sv[want_iso_slot] == UPPER
                    and all(sv[s] == 0 for s in SLOTS if s != want_iso_slot)
                    and orig == pay
                )
                if not cond:
                    iso_ok = False
                    check(False, f"base iso clamp failed {via} {ret_va:#x} bkid={bkid:#x} val={val}")
    check(iso_ok, f"Base ISO clamp (!=0 -> 0) verified across {len(callers)} callers x 2 BKIDs x 2 values (24 cases)")

    # 3. Pass-through cases: Log {0,1}, Base ISO {0}, NULL pointer, other BKIDs, unknown caller
    for val in (0, 1):
        pay = UPPER | val
        _w0, _w1, x2, sv, orig = invoke("wrapper", BKID_LOG_APP, pay, WRAPPER_RETS[0])
        check(x2 == BUF and all(v == 0 for v in sv.values()) and orig == pay,
              f"passthrough LOG_APP val={val} keeps original x2")

    pay = UPPER | 0
    _w0, _w1, x2, sv, orig = invoke("stub", BKID_ISO_MR, pay, THREAD_RET)
    check(x2 == BUF and all(v == 0 for v in sv.values()) and orig == pay,
          "passthrough ISO_MR val=0 keeps original x2")

    _w0, _w1, x2, sv, _ = invoke("stub", BKID_LOG_APP, None, THREAD_RET)
    check(x2 == 0 and all(v == 0 for v in sv.values()),
          "passthrough NULL buffer does not dereference or clamp")

    for bad_bkid in (0x02CF1445, 0x02CF144B, 0x010704FD):
        pay = UPPER | 3
        _w0, _w1, x2, sv, orig = invoke("wrapper", bad_bkid, pay, WRAPPER_RETS[0])
        check(x2 == BUF and all(v == 0 for v in sv.values()) and orig == pay,
              f"passthrough other BKID {bad_bkid:#x}")

    pay = UPPER | 3
    _w0, _w1, x2, sv, orig = invoke("wrapper", BKID_LOG_APP, pay, 0x02000000)
    check(x2 == BUF and all(v == 0 for v in sv.values()) and orig == pay,
          "passthrough unknown caller return address")


def main():
    appfw_arg = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("A7IV_APPFW", "")
    if not appfw_arg:
        raise SystemExit("pass appFw.so path or set A7IV_APPFW")
    z = Path(appfw_arg).read_bytes()
    assert hashlib.sha256(z).hexdigest() == A7IV_SHA, "not A7 IV 6.02 appFw.so"

    l36 = HELPER / "libJit_level36_bkclamp3_a7iv_v1.so"
    l37 = HELPER / "libJit_level37_bkclamp3_a7iv_v1.so"
    l38 = HELPER / "libJit_level38_bkclamp3_a7iv_v1.so"

    base = E.SparseProcess(z)
    start = base.snap()

    ok_cnt = [0, 0]

    def check(cond: bool, msg: str):
        ok_cnt[0 if cond else 1] += 1
        print(("PASS  " if cond else "FAIL  ") + msg)

    # 1. ELF lifecycle
    p = base.clone()
    r = E.run_elf_ctor(l36, p)
    check(r["mem_flags"] == [E.O_RDONLY] and not r["writes"] and "== level 36 verdict: READY:" in r["text"],
          "level 36 read-only check at stock: READY")

    p = base.clone()
    r = E.run_elf_ctor(l37, p)
    check("DONE: every site holds the target bytes" in r["text"] and len(r["writes"]) == 16,
          f"level 37 apply: 16 sites written and DONE (writes={len(r['writes'])})")
    check(r["writes"][-1][0] == E.BASE + STUB and r["writes"][-1][1] == 4,
          "level 37 write ordering: STUB hook word written LAST")
    applied = p.clone()

    r = E.run_elf_ctor(l36, p)
    check("== level 36 verdict: APPLIED:" in r["text"] and not r["writes"],
          "level 36 after apply: APPLIED")
    r = E.run_elf_ctor(l37, p)
    check("NOTHING TO DO:" in r["text"] and not r["writes"],
          "level 37 re-apply: NOTHING TO DO")

    r = E.run_elf_ctor(l38, p)
    check("DONE: every site holds the target bytes" in r["text"] and len(r["writes"]) == 16,
          "level 38 put back: DONE, 16 sites restored")
    check(r["writes"][0][0] == E.BASE + STUB and r["writes"][0][1] == 4,
          "level 38 write ordering: STUB hook word restored FIRST")
    check(not E.diff_snaps(start, p.snap(), proc=base),
          "level 38 put back: process equals stock bit-for-bit")
    r = E.run_elf_ctor(l38, p)
    check("NOTHING TO DO:" in r["text"] and not r["writes"],
          "level 38 at stock: NOTHING TO DO")

    # Guard refusal + rollback
    q = base.clone()
    q.write(E.BASE + STUB + 4, b"\x00" * 4)
    qb = q.snap()
    rr = E.run_elf_ctor(l37, q)
    check(not rr["writes"] and "!! refused:" in rr["text"] and not E.diff_snaps(qb, q.snap(), proc=q),
          "apply refuses corrupted STUB+4 guard: nothing written")

    q = base.clone()
    rr = E.run_elf_ctor(l37, q, fail_writes={5})
    check("NOT DONE:" in rr["text"] and not E.diff_snaps(start, q.snap(), proc=base),
          "apply fault on write 5 rolls back completely")

    # 2. Real-binary Unicorn hook behavior
    run_hook_suite(z, applied, check)

    print(f"\nSUMMARY: {ok_cnt[0]} passed, {ok_cnt[1]} failed")
    if ok_cnt[1]:
        raise SystemExit(1)
    print("ALL PASS")


if __name__ == "__main__":
    main()
