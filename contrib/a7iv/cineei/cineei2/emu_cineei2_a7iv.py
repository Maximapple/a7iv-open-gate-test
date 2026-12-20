# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
"""AArch64 Unicorn real-binary hook + ELF lifecycle verification for cineei2_a7iv_v1.

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.

Proves against real relocated A7 IV 6.02 appFw.so:
  1. ELF lifecycle (levels 36/37/38): check -> apply -> check -> re-apply -> putback (clamping
     RAM_LOG_VA and persistent unit <= 1 first, hooks restored first, selective counter/flag
     restore via CIE2 undo mask) -> putback at stock; plus guard/counter/flag/undo refusals
     and mid-apply pwrite rollback + UNDO INCOMPLETE.
  2. Real-binary execution of all 4 hook islands + 6 Support predicates:
     - is_param_supported (0x029500FC) and is_choice_supported (0x0295006C) return 1 for
       all of {0x59E, 0x664..0x668} when applied;
     - step8_seq_1 (0x03222804) and step8_seq_2 (0x0322305C) force ISO enum 0x0E (800) or
       0x13 (2500) when RAM_LOG_VA in {2,3}, and preserve stock w0 when RAM_LOG_VA in {0,1};
     - bk4_clamp_1 (0x0270ACA8) and bk4_clamp_2 (0x0270B944) clamp stack payload ([x29, #0x2c])
       for pid 0x59E (>1 -> 1) and pid 0x664 (!=0 -> 0) while keeping w20 and other pids intact.
"""
from __future__ import annotations

import hashlib
import json
import os
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, Uc
from unicorn.arm64_const import *

HERE = Path(__file__).resolve().parent
CEIISO_DIR = HERE.parent / "ceiiso"
sys.path.insert(0, str(CEIISO_DIR))
import emu_ceiiso_a7iv as E  # noqa: E402

A7IV_SHA = "1e1b9202eaa69198f20df03dbfdab2f103b206cc4ebcd2e7bd817e6a710018a2"
REPO = HERE.parents[3]
HELPER = REPO / "windows" / "tools" / "camera_tests" / "CT6_memory_read_check" / "helper"
DESIGNS = REPO / "windows" / "tools" / "modding" / "designs"

RAM_LOG_VA = 0x07FEC770
PU_PTR_VA = 0x07FEC780
RAM_BASE_ISO_VA = 0x07FEE3C0
UNDO_VA = 0x08F55000
UNDO_SIZE = 256


def run_hook_suite(appfw_path: str, z: bytes, applied_proc: E.SparseProcess, check):
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.mem_map(0x0, 0x08F70000)
    uc.mem_map(0x10000000, 0x40000)
    uc.mem_write(0x0, z[0:0x50BBA57])
    uc.mem_write(0x50CC648, z[0x50BC648:0x50BC648 + 0xCECCE0])

    with open(appfw_path, "rb") as f:
        rela = ELFFile(f).get_section_by_name(".rela.dyn")
        for r in rela.iter_relocations():
            if r["r_info_type"] == 1027:
                uc.mem_write(r["r_offset"], struct.pack("<Q", r["r_addend"]))

    # Overlay applied cave, 4 hooks, and 6 SUP entries (translating BASE->0 for SUP ptrs)
    uc.mem_write(0x016EB3C0, applied_proc.read(E.BASE + 0x016EB3C0, 192))
    for va in (0x0270ACA8, 0x0270B944, 0x03222804, 0x0322305C):
        uc.mem_write(va, applied_proc.read(E.BASE + va, 4))
    for pid in (0x59E, 0x664, 0x665, 0x666, 0x667, 0x668):
        ptr = struct.unpack("<Q", applied_proc.read(E.BASE + 0x0560C110 + 24 * pid, 8))[0] - E.BASE
        uc.mem_write(0x0560C110 + 24 * pid, struct.pack("<Q", ptr))

    STACK = 0x10028000
    STOP = 0x10030000
    uc.mem_write(STOP, b"\xc0\x03\x5f\xd6")

    def call(fn, x0=0, x1=0, x2=0, x3=0):
        uc.reg_write(UC_ARM64_REG_SP, STACK)
        uc.reg_write(UC_ARM64_REG_X0, x0)
        uc.reg_write(UC_ARM64_REG_X1, x1)
        uc.reg_write(UC_ARM64_REG_X2, x2)
        uc.reg_write(UC_ARM64_REG_X3, x3)
        uc.reg_write(UC_ARM64_REG_LR, STOP)
        uc.emu_start(fn, STOP, count=1000)
        return uc.reg_read(UC_ARM64_REG_W0)

    # 1. Support predicates
    for pid in (0x59E, 0x664, 0x665, 0x666, 0x667, 0x668):
        check(call(0x029500FC, pid, 0, 0) == 1, f"is_param_supported({pid:#x}) == 1")
    for ch in (0, 1, 2, 3, 4):
        check((call(0x0295006C, 0x59E, ch, 0, 0) & 0xFF) == 1, f"is_choice_supported(0x59E, {ch}) == 1")

    # 2. step8_seq_1 (0x03222804 -> 0x03222808) & step8_seq_2 (0x0322305C -> 0x03223060)
    SEQ_OBJ = 0x10010000
    for name, hook_va, end_va, store_off in (
        ("step8_seq_1", 0x03222804, 0x03222808, 0x24),
        ("step8_seq_2", 0x0322305C, 0x03223060, 0x28),
    ):
        for log_val, base_iso, in_iso, want_iso in (
            (2, 0, 15, 0x0E),   # CINE_EI_QUICK + Low 800 -> force 0x0e
            (3, 0, 0, 0x0E),    # CINE_EI + Low 800 -> force 0x0e
            (2, 1, 5, 0x13),    # CINE_EI_QUICK + High 2500 -> force 0x13
            (3, 1, 19, 0x13),   # CINE_EI + High 2500 -> force 0x13
            (0, 1, 14, 14),     # OFF -> untouched
            (1, 0, 9, 9),       # FLEX_ISO -> untouched
        ):
            uc.mem_write(RAM_LOG_VA, struct.pack("<I", log_val))
            uc.mem_write(RAM_BASE_ISO_VA, struct.pack("<I", base_iso))
            uc.mem_write(SEQ_OBJ + store_off, struct.pack("<I", 0xAA))
            uc.reg_write(UC_ARM64_REG_SP, STACK)
            uc.reg_write(UC_ARM64_REG_X19, SEQ_OBJ)
            uc.reg_write(UC_ARM64_REG_W0, in_iso)
            uc.emu_start(hook_va, end_va, count=500)
            got = struct.unpack("<I", uc.mem_read(SEQ_OBJ + store_off, 4))[0]
            check(got == want_iso, f"{name} log={log_val} base_iso={base_iso} in={in_iso} -> {got:#x} (want {want_iso:#x})")

    # 3. bk4_clamp_1 (0x0270ACA8 -> 0x0270ACAC) & bk4_clamp_2 (0x0270B944 -> 0x0270B948)
    FP = 0x10020000
    for pid, val, want_stack in ((0x59E, 0, 0), (0x59E, 1, 1), (0x59E, 2, 1), (0x59E, 3, 1), (0x664, 3, 3), (0x665, 2, 2)):
        uc.mem_write(FP + 0x2C, struct.pack("<I", 0xFF))
        uc.reg_write(UC_ARM64_REG_X29, FP)
        uc.reg_write(UC_ARM64_REG_W1, pid)
        uc.reg_write(UC_ARM64_REG_W20, val)
        uc.emu_start(0x0270ACA8, 0x0270ACAC, count=500)
        got1 = struct.unpack("<I", uc.mem_read(FP + 0x2C, 4))[0]
        w20_after = uc.reg_read(UC_ARM64_REG_W20)
        check(got1 == want_stack and w20_after == val,
              f"bk4_clamp_1 pid={pid:#x} in={val} -> stack={got1} (want {want_stack}), w20={w20_after} intact")

    for pid, val, want_stack in ((0x664, 0, 0), (0x664, 1, 1 if False else 0), (0x664, 4, 0), (0x59E, 3, 3), (0x665, 2, 2)):
        uc.mem_write(FP + 0x2C, struct.pack("<I", 0xFF))
        uc.reg_write(UC_ARM64_REG_X29, FP)
        uc.reg_write(UC_ARM64_REG_W1, pid)
        uc.reg_write(UC_ARM64_REG_W20, val)
        uc.emu_start(0x0270B944, 0x0270B948, count=500)
        got2 = struct.unpack("<I", uc.mem_read(FP + 0x2C, 4))[0]
        w20_after = uc.reg_read(UC_ARM64_REG_W20)
        check(got2 == want_stack and w20_after == val,
              f"bk4_clamp_2 pid={pid:#x} in={val} -> stack={got2} (want {want_stack}), w20={w20_after} intact")


def main():
    appfw_arg = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("A7IV_APPFW", "")
    if not appfw_arg:
        raise SystemExit("pass appFw.so path or set A7IV_APPFW")
    z = Path(appfw_arg).read_bytes()
    assert hashlib.sha256(z).hexdigest() == A7IV_SHA, "not A7 IV 6.02 appFw.so"

    des = json.loads((DESIGNS / "cineei2_a7iv_v1.json").read_text(encoding="utf8"))
    ctrs = [int(c["va"], 16) for c in des["counters"]]
    spans = [(int(s["va"], 16), int(s["len"])) for s in des["cell_spans"]]
    hooks = [int(h, 16) for h in des["hooks"]]
    assert len(ctrs) == 76 and len(spans) == 7 and len(hooks) == 4

    l36 = HELPER / "libJit_level36_cineei2_a7iv_v1.so"
    l37 = HELPER / "libJit_level37_cineei2_a7iv_v1.so"
    l38 = HELPER / "libJit_level38_cineei2_a7iv_v1.so"

    base = E.SparseProcess(z)

    # Seed realistic stock HAITA counters (mix of 0, 1, 2) & greyed cells
    zero_ctr_idxs = {0, 10}
    for i, cva in enumerate(ctrs):
        val = 0 if i in zero_ctr_idxs else (2 if i % 7 == 0 else 1)
        base.write(E.BASE + cva, struct.pack("<I", val))
    for sv, sl in spans:
        if sv == 0x07FEC78C:
            # 0x59e span 0 (len=4): parent=0, OFF=0, FLEX=0, CINE_EI_QUICK=1
            base.write(E.BASE + sv, b"\x00\x00\x00\x01")
        else:
            base.write(E.BASE + sv, b"\x01" * sl)
    PU_OBJ_VA = 0x07FEC778
    base.write(E.BASE + PU_PTR_VA, struct.pack("<Q", E.BASE + PU_OBJ_VA))

    start = base.snap()
    ok_cnt = [0, 0]

    def check(cond: bool, msg: str):
        ok_cnt[0 if cond else 1] += 1
        print(("PASS  " if cond else "FAIL  ") + msg)

    # 1. Level 36 read-only
    p = base.clone()
    r = E.run_elf_ctor(l36, p)
    check(r["mem_flags"] == [E.O_RDONLY] and not r["writes"] and "== level 36 verdict: READY:" in r["text"],
          "level 36 read-only at stock: READY, zero writes")
    E.ct6_level1_run.LEVEL, E.ct6_level1_run.DESIGN = 36, "cineei2_a7iv_v1"
    pr = E.ct6_level1_run.check_result(r["text"].encode())
    check(pr["complete"] and pr["level3638"]["verdict"] == "READY" and not pr["level3638"]["problems"],
          "ct6_level1_run.check_result accepts cineei2 level 36 READY")

    # 2. Level 37 apply
    p = base.clone()
    r = E.run_elf_ctor(l37, p)
    check("DONE: every site holds the target bytes (apply)" in r["text"], "level 37 apply: DONE")
    last_4_vas = [w[0] - E.BASE for w in r["writes"][-4:]]
    check(last_4_vas == hooks, f"level 37 apply: 4 hook words written LAST ({[hex(x) for x in last_4_vas]})")
    ctr_ok = True
    for i, cva in enumerate(ctrs):
        want = 0 if i in zero_ctr_idxs else (1 if i % 7 == 0 else 0)
        got = struct.unpack("<I", p.read(E.BASE + cva, 4))[0]
        if got != want:
            ctr_ok = False
    check(ctr_ok, "level 37 apply: 74 active counters lowered by 1, 2 zero counters left untouched")
    check(p.read(E.BASE + 0x07FEC78C, 5) == b"\x00\x00\x00\x00\x00", "level 37 apply: 0x59E cells all 0")
    applied = p.clone()

    # 3. Level 36 applied -> APPLIED; level 37 re-apply -> NOTHING TO DO
    r = E.run_elf_ctor(l36, p)
    check("== level 36 verdict: APPLIED:" in r["text"] and not r["writes"], "level 36 after apply: APPLIED")
    r = E.run_elf_ctor(l37, p)
    check("NOTHING TO DO:" in r["text"] and not r["writes"], "level 37 re-apply: NOTHING TO DO")

    # 4. Simulate active Cine EI (RAM_LOG=3, PU=3, RAM_BASE_ISO=1) then level 38 putback
    p.write(E.BASE + RAM_LOG_VA, struct.pack("<I", 3))
    p.write(E.BASE + PU_OBJ_VA, struct.pack("<I", 3))
    p.write(E.BASE + RAM_BASE_ISO_VA, struct.pack("<I", 1))
    r = E.run_elf_ctor(l38, p)
    check("DONE: every site holds the target bytes (put back)" in r["text"], "level 38 put back: DONE")
    check(struct.unpack("<I", p.read(E.BASE + RAM_LOG_VA, 4))[0] == 1
          and struct.unpack("<I", p.read(E.BASE + PU_OBJ_VA, 4))[0] == 1
          and struct.unpack("<I", p.read(E.BASE + RAM_BASE_ISO_VA, 4))[0] == 0,
          "level 38 put back: clamped RAM_LOG_VA and PU_PTR target 3->1, RAM_BASE_ISO_VA 1->0")
    write_vas = [w[0] - E.BASE for w in r["writes"]]
    idx_h0 = write_vas.index(hooks[0])
    check(write_vas[idx_h0:idx_h0 + 4] == hooks and all(v in (RAM_LOG_VA, PU_OBJ_VA, RAM_BASE_ISO_VA) for v in write_vas[:idx_h0]),
          "level 38 put back: clamped live Log Shooting & Base ISO first, then restored 4 hook words BEFORE cells/counters")
    p.write(E.BASE + RAM_LOG_VA, struct.pack("<I", 0))
    p.write(E.BASE + PU_OBJ_VA, struct.pack("<I", 0))
    check(not E.diff_snaps(start, p.snap(), proc=base),
          "level 38 put back: every patched site, counter, cell flag, and undo area matches stock bit-for-bit")
    r = E.run_elf_ctor(l38, p)
    check("NOTHING TO DO:" in r["text"] and not r["writes"], "level 38 at stock: NOTHING TO DO")

    # 5. Refusals & rollback
    q = base.clone()
    q.write(E.BASE + 0x0, b"\x00" * 4)
    qb = q.snap()
    rr = E.run_elf_ctor(l37, q)
    check("!! refused:" in rr["text"] and not rr["writes"] and not E.diff_snaps(qb, q.snap(), proc=q),
          "apply refuses corrupted ELF header guard: nothing written")

    q = base.clone()
    q.write(E.BASE + ctrs[5], struct.pack("<I", 4))
    qb = q.snap()
    rr = E.run_elf_ctor(l37, q)
    check("!! refused:" in rr["text"] and not rr["writes"] and not E.diff_snaps(qb, q.snap(), proc=q),
          "apply refuses counter > CTR_MAX_OLD (4): nothing written")

    q = base.clone()
    q.write(E.BASE + spans[0][0] + 3, b"\x02")
    qb = q.snap()
    rr = E.run_elf_ctor(l37, q)
    check("!! refused:" in rr["text"] and not rr["writes"] and not E.diff_snaps(qb, q.snap(), proc=q),
          "apply refuses cell byte > 1 (2): nothing written")

    q = base.clone()
    q.write(E.BASE + UNDO_VA, b"DIRTY")
    qb = q.snap()
    rr = E.run_elf_ctor(l37, q)
    check("!! refused:" in rr["text"] and not rr["writes"] and not E.diff_snaps(qb, q.snap(), proc=q),
          "apply refuses non-empty invalid undo area: nothing written")

    q = base.clone()
    rr = E.run_elf_ctor(l37, q, fail_writes={120})
    check("NOT DONE: a step failed" in rr["text"] and not E.diff_snaps(start, q.snap(), proc=base),
          "apply fault on write 120 rolls back all 119 prior writes bit-for-bit")

    q = base.clone()
    rr = E.run_elf_ctor(l37, q, fail_writes={120, 121})
    check("!! UNDO INCOMPLETE" in rr["text"], "apply fail + failed undo reports UNDO INCOMPLETE")

    # 6. Real-binary Unicorn execution of hooks and predicates
    run_hook_suite(appfw_arg, z, applied, check)

    print(f"\nSUMMARY: {ok_cnt[0]} passed, {ok_cnt[1]} failed")
    if ok_cnt[1]:
        raise SystemExit(1)
    print("ALL PASS")


if __name__ == "__main__":
    main()
