import hashlib
import importlib.util
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_GRP_JUMP, CS_MODE_THUMB, Cs
from capstone.arm import (
    ARM_CC_AL,
    ARM_INS_B,
    ARM_INS_BX,
    ARM_OP_IMM,
    ARM_OP_MEM,
    ARM_OP_REG,
    ARM_REG_IP,
    ARM_REG_PC,
    ARM_REG_R0,
    ARM_REG_R7,
    ARM_REG_SP,
)
from unicorn import UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, Uc
from unicorn import arm_const as UC_ARM

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
HELPER = CT6 / "helper"
DESIGNS = ROOT / "windows/tools/modding/designs"
CONTRIB = ROOT / "contrib/a7iv/hdmi32"
CP_RAM_BASE = 0x108000

sys.path.insert(0, str(CT6.parent / "CT1_usb_first_contact"))
sys.path.insert(0, str(CT6))
import ct6_level1_run as R  # noqa: E402
import open_gate_apply as A  # noqa: E402


def walk_thumb_cfg(ram: bytearray, entries: list, code_ranges: list, allowed_store_fn, baseline_tbb=(0x1E4DB2,)):
    """Static Thumb-2 CFG walker checking decode integrity, PC-as-store-source, stray stores, and unguarded TBB."""
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = True
    in_ranges = lambda a: any(lo <= a < hi for lo, hi in code_ranges)

    visited = set()
    decoded_insns = {}
    issues = []
    work = [(e, None) for e in entries]

    while work:
        addr, cmp_state = work.pop()
        key = (addr, cmp_state)
        if key in visited or not in_ranges(addr):
            continue
        visited.add(key)

        off = addr - CP_RAM_BASE
        insns = list(md.disasm(bytes(ram[off : off + 4]), addr, count=1))
        if not insns or insns[0].address != addr:
            issues.append(("decode_failure", addr, ram[off : off + 4].hex()))
            continue
        insn = insns[0]
        mnem = insn.mnemonic
        op_str = insn.op_str
        decoded_insns[addr] = (insn.size, mnem, op_str, bytes(insn.bytes))
        next_addr = addr + insn.size

        for b_off in range(1, insn.size):
            if addr + b_off in decoded_insns:
                issues.append(("mid_insn_overlap", addr, f"{mnem} {op_str}"))

        base_mnem = mnem.split(".")[0]
        if base_mnem in ("str", "strb", "strh", "strd", "stm", "stmdb", "stmia", "push"):
            ops = insn.operands
            src_ops = ops[:-1] if base_mnem.startswith("str") else ops
            if base_mnem == "strd":
                src_ops = ops[:2]
            for o in src_ops:
                if o.type == ARM_OP_REG and o.reg == ARM_REG_PC:
                    issues.append(("pc_store_source", addr, f"{mnem} {op_str}"))
            if not allowed_store_fn(addr, insn):
                issues.append(("stray_store", addr, f"{mnem} {op_str}"))

        if base_mnem == "tbb":
            idx_reg = insn.operands[0].mem.index
            strict_ok = (
                cmp_state is not None
                and cmp_state[0] == idx_reg
                and cmp_state[2] is True
            )
            if not strict_ok and addr not in baseline_tbb:
                issues.append(("unguarded_tbb", addr, f"{mnem} {op_str} cmp_state={cmp_state}"))
            if cmp_state is not None and cmp_state[0] == idx_reg and cmp_state[2] is True:
                limit = cmp_state[1]
                for idx in range(limit + 1):
                    tb = ram[(addr + 4 + idx) - CP_RAM_BASE]
                    work.append(((addr + 4) + 2 * tb, None))
            continue

        if insn.id == ARM_INS_BX:
            continue
        if base_mnem == "pop" and any(o.type == ARM_OP_REG and o.reg == ARM_REG_PC for o in insn.operands):
            continue
        if insn.group(CS_GRP_JUMP) and insn.operands and insn.operands[-1].type == ARM_OP_IMM:
            tgt = insn.operands[-1].imm
            if insn.id == ARM_INS_B and insn.cc == ARM_CC_AL:
                if in_ranges(tgt):
                    work.append((tgt, None))
                continue
            if in_ranges(tgt):
                work.append((tgt, None))
            if mnem in ("bhi", "bhi.w") and cmp_state is not None:
                next_cmp = (cmp_state[0], cmp_state[1], True, insn.size == 2)
            else:
                next_cmp = None
            work.append((next_addr, next_cmp))
            continue

        if base_mnem == "bl":
            tgt = insn.operands[0].imm
            if in_ranges(tgt):
                work.append((tgt, None))
            work.append((next_addr, None))
            continue
        if base_mnem == "blx":
            work.append((next_addr, None))
            continue

        next_cmp = cmp_state
        if base_mnem == "cmp" and len(insn.operands) == 2 and insn.operands[0].type == ARM_OP_REG and insn.operands[1].type == ARM_OP_IMM:
            next_cmp = (insn.operands[0].reg, insn.operands[1].imm, False, False)
        elif cmp_state is not None:
            _, written_regs = insn.regs_access()
            if cmp_state[0] in written_regs:
                next_cmp = None

        work.append((next_addr, next_cmp))

    return decoded_insns, issues


def _a7iv_pict_allowed_store(addr: int, insn) -> bool:
    base_mnem = insn.mnemonic.split(".")[0]
    if base_mnem == "push":
        return True
    if base_mnem == "strh" and len(insn.operands) == 2 and insn.operands[1].type == ARM_OP_MEM:
        m = insn.operands[1].mem
        return m.base == ARM_REG_IP and m.index == 0 and m.disp in (0, 2, 4, 6)
    return False


def _a7iv_pro_allowed_store(addr: int, insn) -> bool:
    base_mnem = insn.mnemonic.split(".")[0]
    if base_mnem == "push":
        return True
    if base_mnem in ("str", "strd", "strh", "strb") and insn.operands[-1].type == ARM_OP_MEM:
        m = insn.operands[-1].mem
        if m.base == ARM_REG_SP and 0 <= m.disp <= 0x40:
            return True
        if addr == 0x628178 and base_mnem == "strb" and m.base == ARM_REG_R7 and m.disp == 7:
            return True
    if 0x00B10E60 <= addr < 0x00B10F20:
        if base_mnem == "strh" and insn.operands[-1].type == ARM_OP_MEM:
            m = insn.operands[-1].mem
            return m.base == ARM_REG_R0 and m.index == 0 and m.disp in (0, 2, 4, 6)
    return False


class Hdmi32A7IVTests(unittest.TestCase):
    def test_libraries_present_and_pinned(self):
        expected = [
            (16, "hdmi32_a7iv_v1", A.HDMI32_STEP[2]),
            (17, "hdmi32_a7iv_v1", A.HDMI32_STEP_PB[2]),
            (16, "hdmi32_pro_a7iv_cave_v1", A.HDMI32_PRO_CAVE[2]),
            (17, "hdmi32_pro_a7iv_cave_v1", A.HDMI32_PRO_CAVE_PB[2]),
            (16, "hdmi32_pro_a7iv_commit_v1", A.HDMI32_PRO_COMMIT[2]),
            (17, "hdmi32_pro_a7iv_commit_v1", A.HDMI32_PRO_COMMIT_PB[2]),
        ]
        for lvl, design, apply_sha in expected:
            self.assertIn(design, R.DESIGN_LIBS)
            self.assertIn(lvl, R.DESIGN_LIBS[design])
            fname, run_sha = R.DESIGN_LIBS[design][lvl]
            self.assertEqual(run_sha, apply_sha, f"{design} level {lvl}")
            so_path = HELPER / fname
            self.assertTrue(so_path.is_file(), f"missing {so_path}")
            got = hashlib.sha256(so_path.read_bytes()).hexdigest()
            self.assertEqual(got, run_sha, f"sha mismatch on {fname}")

    def test_elf_abi_matches_a7iv_helpers(self):
        for design in ("hdmi32_a7iv_v1", "hdmi32_pro_a7iv_cave_v1", "hdmi32_pro_a7iv_commit_v1"):
            for lvl in (16, 17):
                so_path = HELPER / R.DESIGN_LIBS[design][lvl][0]
                elf = so_path.read_bytes()
                self.assertEqual(elf[:4], b"\x7fELF")
                self.assertEqual(elf[4], 2)
                self.assertEqual(struct.unpack_from("<H", elf, 16)[0], 3)
                self.assertEqual(struct.unpack_from("<H", elf, 18)[0], 183)
                off, es, num = struct.unpack_from("<Q", elf, 0x20)[0], *struct.unpack_from("<HH", elf, 0x36)
                ph = [struct.unpack_from("<IIQQQQQQ", elf, off + k * es) for k in range(num)]
                va2off = lambda va: next(p[2] + va - p[3] for p in ph if p[0] == 1 and p[3] <= va < p[3] + p[5])
                dyn = next(p for p in ph if p[0] == 2)
                tags, needed = {}, []
                for o in range(dyn[2], dyn[2] + dyn[5], 16):
                    t, v = struct.unpack_from("<qQ", elf, o)
                    if t == 0:
                        break
                    needed.append(v) if t == 1 else tags.__setitem__(t, v)
                cstr = lambda o: elf[o:elf.index(b"\0", o)].decode()
                self.assertEqual([cstr(va2off(tags[5]) + n) for n in needed], ["libsencore.so"])
                self.assertEqual(cstr(va2off(tags[5]) + tags[14]), "libJit.so")
                self.assertEqual(tags[27], 8)

    def test_design_jsons_and_disjoint(self):
        h32 = json.loads((DESIGNS / "hdmi32_a7iv_v1.json").read_text(encoding="utf-8"))
        cave = json.loads((DESIGNS / "hdmi32_pro_a7iv_cave_v1.json").read_text(encoding="utf-8"))
        commit = json.loads((DESIGNS / "hdmi32_pro_a7iv_commit_v1.json").read_text(encoding="utf-8"))

        self.assertEqual(h32["design"], "hdmi32_a7iv_v1")
        self.assertTrue(h32["ordered"])
        self.assertEqual(len(h32["sites"]), 6)
        self.assertEqual(len({s["ram_address"] for s in h32["sites"]}), 5)
        self.assertEqual(len(h32["guards"]), 2)
        self.assertEqual(h32["sites"][0]["ram_address"], "0x1e4e0c")
        self.assertEqual(h32["sites"][-1]["ram_address"], "0x1e4e0c")

        self.assertEqual(cave["design"], "hdmi32_pro_a7iv_cave_v1")
        self.assertTrue(cave["ordered"])
        self.assertEqual(len(cave["sites"]), 48)
        self.assertEqual(len(cave["guards"]), 2)
        self.assertEqual(cave["sites"][0]["ram_address"], "0xb10e60")
        self.assertTrue(all(s["old"] == "00000000" for s in cave["sites"]))

        self.assertEqual(commit["design"], "hdmi32_pro_a7iv_commit_v1")
        self.assertTrue(commit["ordered"])
        self.assertEqual(len(commit["sites"]), 3)
        self.assertEqual([s["ram_address"] for s in commit["sites"]], ["0x1e4fac", "0x628070", "0x62818c"])

        # Verify zero overlap with ddxbase & all other cpapp designs
        ours = []
        for doc in (h32, cave, commit):
            seen = set()
            for s in doc["sites"]:
                sa = int(s["ram_address"], 16)
                if sa not in seen:
                    seen.add(sa)
                    ours.append((doc["design"], sa, sa + 4))
            for g in doc["guards"]:
                ga = int(g["ram_address"], 16)
                ours.append((doc["design"] + ".guard", ga, ga + len(g["bytes"]) // 2))
        for p in sorted(DESIGNS.glob("*.json")):
            if p.stem in ("hdmi32_a7iv_v1", "hdmi32_pro_a7iv_cave_v1", "hdmi32_pro_a7iv_commit_v1"):
                continue
            other = json.loads(p.read_text(encoding="utf-8"))
            for key in ("sites", "patches"):
                for item in other.get(key, []):
                    if item.get("binary") not in (None, "cpapp-b.bin", "cp_image", "coprocessor"):
                        continue
                    addr_s = item.get("ram_address") or item.get("addr")
                    if not addr_s:
                        continue
                    oa = int(addr_s, 16)
                    ob = oa + (item.get("length") or (len(item.get("old", item.get("new", ""))) // 2) or 4)
                    for label, sa, sb in ours:
                        self.assertFalse(sa < ob and oa < sb, f"{label} [{sa:#x}..{sb:#x}) overlaps {p.name} [{oa:#x}..{ob:#x})")

    def test_desktop_options_and_launchers(self):
        opts = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf-8"))
        action_args = [tuple(a["args"]) for a in opts["actions"]]
        self.assertIn(("--hdmi32-only",), action_args)
        self.assertIn(("--hdmi32-putback",), action_args)
        box_args = [tuple(b["args"]) for b in opts["boxes"]]
        self.assertIn(("--hdmi32",), box_args)
        for p in (
            ROOT / "macos/hdmi32_apply.command",
            ROOT / "macos/hdmi32_putback.command",
            ROOT / "windows/hdmi32_apply.cmd",
            ROOT / "windows/hdmi32_putback.cmd",
            CONTRIB / "README.md",
            CONTRIB / "emu_hdmi32_a7iv.py",
            CONTRIB / "build_hdmi32_a7iv.py",
            CONTRIB / "emulation_result_hdmi32_a7iv.txt",
        ):
            self.assertTrue(p.is_file(), f"missing {p}")

    def test_apply_selftest_and_order(self):
        # 1. Standalone apply: hdmi32 -> cave -> commit
        r = subprocess.run(
            [sys.executable, "-I", "-B", str(CT6 / "open_gate_apply.py"), "--hdmi32-only", "--selftest"],
            capture_output=True, text=True, check=True,
        )
        self.assertIn("step 1: level 16, hdmi32_a7iv_v1", r.stdout)
        self.assertIn("step 2: level 16, hdmi32_pro_a7iv_cave_v1", r.stdout)
        self.assertIn("step 3: level 16, hdmi32_pro_a7iv_commit_v1", r.stdout)
        self.assertIn("The 3 steps in ONE session on the simulated camera: every check passed", r.stdout)

        # 2. Standalone putback: commit -> cave -> hdmi32
        r = subprocess.run(
            [sys.executable, "-I", "-B", str(CT6 / "open_gate_apply.py"), "--hdmi32-putback", "--selftest"],
            capture_output=True, text=True, check=True,
        )
        self.assertIn("step 1: level 17, hdmi32_pro_a7iv_commit_v1", r.stdout)
        self.assertIn("step 2: level 17, hdmi32_pro_a7iv_cave_v1", r.stdout)
        self.assertIn("step 3: level 17, hdmi32_a7iv_v1", r.stdout)
        self.assertIn("The 3 steps in ONE session on the simulated camera: every check passed", r.stdout)

        # 3. Combined 4K open gate + --hdmi32
        r = subprocess.run(
            [sys.executable, "-I", "-B", str(CT6 / "open_gate_apply.py"), "--ntsc", "--nr-on", "--no-ddx-fix", "--hdmi32", "--selftest"],
            capture_output=True, text=True, check=True,
        )
        self.assertIn("step 7: level 16, hdmi32_a7iv_v1", r.stdout)
        self.assertIn("step 8: level 16, hdmi32_pro_a7iv_cave_v1", r.stdout)
        self.assertIn("step 9: level 16, hdmi32_pro_a7iv_commit_v1", r.stdout)
        self.assertIn("The 9 steps in ONE session on the simulated camera: every check passed", r.stdout)

    def test_unicorn_emulation_if_firmware_provided(self):
        cp_path = os.environ.get("A7IV_CPAPP_B")
        if not cp_path or not Path(cp_path).is_file():
            self.skipTest("Set A7IV_CPAPP_B=/path/to/cpapp-b.bin to run full Unicorn emulation")
        spec = importlib.util.spec_from_file_location("build_hdmi32_a7iv", str(CONTRIB / "build_hdmi32_a7iv.py"))
        B = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(B)
        cp = Path(cp_path).read_bytes()
        rows_h32 = B.T.build_hdmi32_words(cp)
        _, _, rows_cave, rows_commit = B.T.build_hdmi32_pro_words(cp)
        built = {
            "h32_apply": HELPER / "libJit_level16_hdmi32_a7iv_v1.so",
            "h32_putback": HELPER / "libJit_level17_hdmi32_a7iv_v1.so",
            "cave_apply": HELPER / "libJit_level16_hdmi32_pro_a7iv_cave_v1.so",
            "cave_putback": HELPER / "libJit_level17_hdmi32_pro_a7iv_cave_v1.so",
            "commit_apply": HELPER / "libJit_level16_hdmi32_pro_a7iv_commit_v1.so",
            "commit_putback": HELPER / "libJit_level17_hdmi32_pro_a7iv_commit_v1.so",
        }
        elf_lines = B.emulate_all(cp, built, rows_h32, rows_cave, rows_commit)
        thumb_lines, _ = B.T.run_all_tests(cp)
        self.assertEqual(len(elf_lines), 7)
        self.assertEqual(len(thumb_lines), 7)

    def test_phase1_order_and_chain_validation(self):
        h32 = json.loads((DESIGNS / "hdmi32_a7iv_v1.json").read_text(encoding="utf-8"))
        expected_order = [
            ("0x1e4e0c", "0020acf8", "080c1de0"),
            ("0x1e4e04", "0020acf8", "080c21e0"),
            ("0x1e4e08", "04102de0", "0320ece7"),
            ("0x1e4e14", "0200080c", "9646f7e7"),
            ("0x1e4e10", "0000acf8", "002bf7d1"),
            ("0x1e4e0c", "080c1de0", "022af9d1"),
        ]
        got = [(s["ram_address"], s["old"], s["new"]) for s in h32["sites"]]
        self.assertEqual(got, expected_order)

        spec = importlib.util.spec_from_file_location("build_hdmi32_a7iv", str(CONTRIB / "build_hdmi32_a7iv.py"))
        B = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(B)
        bad_rows = [
            (0x1E4E0C, bytes.fromhex("0020acf8"), bytes.fromhex("080c1de0"), "p1"),
            (0x1E4E0C, bytes.fromhex("deadbeef"), bytes.fromhex("022af9d1"), "broken"),
        ]
        with self.assertRaises(AssertionError):
            B.validate_word_chain(bad_rows)

    def test_aarch64_elf_two_phase_partly_resume_and_rollback(self):
        cp_path = os.environ.get("A7IV_CPAPP_B")
        if not cp_path or not Path(cp_path).is_file():
            self.skipTest("Set A7IV_CPAPP_B=/path/to/cpapp-b.bin to run full Unicorn emulation")
        spec = importlib.util.spec_from_file_location("build_hdmi32_a7iv", str(CONTRIB / "build_hdmi32_a7iv.py"))
        B = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(B)
        cp = Path(cp_path).read_bytes()
        h32 = json.loads((DESIGNS / "hdmi32_a7iv_v1.json").read_text(encoding="utf-8"))

        h32_apply = HELPER / R.DESIGN_LIBS["hdmi32_a7iv_v1"][16][0]
        h32_putback = HELPER / R.DESIGN_LIBS["hdmi32_a7iv_v1"][17][0]

        # Simulate interrupted apply after first 3 writes (phase-1 + 0x1e4e04 + 0x1e4e08)
        ram = bytearray(cp)
        for s in h32["sites"][:3]:
            a = int(s["ram_address"], 16)
            ram[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(s["new"])

        out, st = B.run_write_elf(h32_apply, ram)
        self.assertIn("as expected (intermediate)", out)
        self.assertIn("DONE: every site holds the target bytes (apply)", out)
        self.assertEqual(len(st["writes"]), 3)
        expected_final = bytearray(cp)
        for s in h32["sites"]:
            a = int(s["ram_address"], 16)
            expected_final[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(s["new"])
        self.assertEqual(ram, expected_final)

        # Putback rollback at intermediate step 3 restores target cleanly
        bad = bytearray(expected_final)
        out_rb, _ = B.run_write_elf(h32_putback, bad, fail_readback_after=3)
        self.assertIn("put back", out_rb)
        self.assertEqual(bad, expected_final)

        # Full putback restores stock cpapp-b.bin bit-exactly
        out_pb, st_pb = B.run_write_elf(h32_putback, ram)
        self.assertIn("DONE: every site holds the target bytes (put back)", out_pb)
        self.assertEqual(len(st_pb["writes"]), 6)
        self.assertEqual(bytes(ram), cp)

    def test_intermediate_states_cfg_and_unicorn_simulation(self):
        cp_path = os.environ.get("A7IV_CPAPP_B")
        if not cp_path or not Path(cp_path).is_file():
            self.skipTest("Set A7IV_CPAPP_B=/path/to/cpapp-b.bin to run full Unicorn emulation")
        cp = Path(cp_path).read_bytes()
        ram0 = bytearray(cp)
        h32 = json.loads((DESIGNS / "hdmi32_a7iv_v1.json").read_text(encoding="utf-8"))
        cave = json.loads((DESIGNS / "hdmi32_pro_a7iv_cave_v1.json").read_text(encoding="utf-8"))
        commit = json.loads((DESIGNS / "hdmi32_pro_a7iv_commit_v1.json").read_text(encoding="utf-8"))

        pict_entries = [0x1E4DA0]
        pict_ranges = [(0x1E4DA0, 0x1E4E88)]
        stock_insns, stock_issues = walk_thumb_cfg(ram0, pict_entries, pict_ranges, _a7iv_pict_allowed_store)
        self.assertEqual(stock_issues, [])

        ram_final = bytearray(ram0)
        for s in h32["sites"]:
            a = int(s["ram_address"], 16)
            ram_final[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(s["new"])
        final_insns, final_issues = walk_thumb_cfg(ram_final, pict_entries, pict_ranges, _a7iv_pict_allowed_store)
        self.assertEqual(final_issues, [])

        # Negative regression: writing 0x1e4e08 before 0x1e4e04 tears stock strh.w r1, [ip, #4] -> strh.w r2, [ip, #3]
        bad_ram = bytearray(ram0)
        bad_ram[0x1E4E08 - CP_RAM_BASE : 0x1E4E08 - CP_RAM_BASE + 4] = bytes.fromhex("0320ece7")
        _, bad_issues = walk_thumb_cfg(bad_ram, pict_entries, pict_ranges, _a7iv_pict_allowed_store)
        self.assertTrue(any(k == "stray_store" for k, _, _ in bad_issues), bad_issues)

        apply_states = [bytearray(ram0)]
        for s in h32["sites"]:
            nxt = bytearray(apply_states[-1])
            a = int(s["ram_address"], 16)
            nxt[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(s["new"])
            apply_states.append(nxt)
        self.assertEqual(apply_states[-1], ram_final)

        putback_states = [bytearray(ram_final)]
        for s in reversed(h32["sites"]):
            nxt = bytearray(putback_states[-1])
            a = int(s["ram_address"], 16)
            nxt[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(s["old"])
            putback_states.append(nxt)
        self.assertEqual(putback_states[-1], ram0)

        expected_phase1 = {
            0x1E4E0C: (2, "lsrs", "r0, r1, #0x10", bytes.fromhex("080c")),
            0x1E4E0E: (2, "b", "#0x1e4e4c", bytes.fromhex("1de0")),
        }
        guard_sentinel = bytes.fromhex("a55a5aa5") * 4

        for direction, states in (("apply", apply_states), ("putback", putback_states)):
            for k, ram_k in enumerate(states):
                insns_k, issues_k = walk_thumb_cfg(ram_k, pict_entries, pict_ranges, _a7iv_pict_allowed_store)
                self.assertEqual(issues_k, [], f"{direction} k={k}: {issues_k}")
                for addr, val in insns_k.items():
                    if val == stock_insns.get(addr) or val == final_insns.get(addr):
                        continue
                    self.assertEqual(val, expected_phase1.get(addr), f"{direction} k={k} unexpected @ {addr:#x}: {val}")

                mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
                mu.mem_map(0x00100000, 0x01600000)
                mu.mem_write(CP_RAM_BASE, bytes(ram_k))
                mu.mem_map(0x20000000, 0x00200000)
                out_rect = 0x20030000
                mu.mem_write(out_rect - 16, guard_sentinel)
                mu.mem_write(out_rect + 8, guard_sentinel)

                def call_pict(w, h, panel, aspect_idx, fit):
                    sp = 0x20020000
                    mu.mem_write(out_rect, b"\xff" * 8)
                    mu.mem_write(sp, struct.pack("<II", fit, out_rect))
                    mu.reg_write(UC_ARM.UC_ARM_REG_SP, sp)
                    mu.reg_write(UC_ARM.UC_ARM_REG_R0, 0)
                    mu.reg_write(UC_ARM.UC_ARM_REG_R1, ((h & 0xFFFF) << 16) | (w & 0xFFFF))
                    mu.reg_write(UC_ARM.UC_ARM_REG_R2, panel)
                    mu.reg_write(UC_ARM.UC_ARM_REG_R3, aspect_idx)
                    mu.reg_write(UC_ARM.UC_ARM_REG_LR, 0x20000100)
                    mu.emu_start(0x1E4DA0 | 1, 0x20000100, count=5000)
                    self.assertEqual(mu.mem_read(out_rect - 16, 16), guard_sentinel)
                    self.assertEqual(mu.mem_read(out_rect + 8, 16), guard_sentinel)
                    return struct.unpack("<4H", mu.mem_read(out_rect, 8))

                is_phase2 = (k == 6) if direction == "apply" else (k == 0)
                self.assertEqual(call_pict(1920, 1080, 2, 1, 0), (150, 0, 1620, 1080) if is_phase2 else (0, 0, 1920, 1080), f"{direction} k={k}")
                self.assertEqual(call_pict(1920, 1080, 2, 1, 1), (0, 0, 1920, 1080), f"{direction} k={k}")
                self.assertEqual(call_pict(720, 480, 1, 1, 0), (0, 0, 720, 480), f"{direction} k={k}")
                self.assertEqual(call_pict(720, 480, 1, 2, 3), (0, 38, 720, 404), f"{direction} k={k}")
                self.assertEqual(call_pict(1024, 768, 0, 1, 0), (0, 0, 1024, 768), f"{direction} k={k}")

        # Walk CFG across every intermediate state of hdmi32_pro_a7iv (cave + ordered commit apply & putback)
        pro_entries = [0x1E4F90, 0x628060, 0x628178]
        pro_ranges = [(0x1E4F90, 0x1E4FD0), (0x628060, 0x628082), (0x628178, 0x628198), (0x00B10E60, 0x00B10F20)]
        cur = bytearray(ram_final)
        for s in cave["sites"]:
            a = int(s["ram_address"], 16)
            cur[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(s["new"])
        _, issues = walk_thumb_cfg(cur, pro_entries, pro_ranges, _a7iv_pro_allowed_store, baseline_tbb=())
        self.assertEqual(issues, [])
        for k, s in enumerate(commit["sites"], 1):
            a = int(s["ram_address"], 16)
            cur[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(s["new"])
            _, issues = walk_thumb_cfg(cur, pro_entries, pro_ranges, _a7iv_pro_allowed_store, baseline_tbb=())
            self.assertEqual(issues, [], f"commit apply k={k}: {issues}")
        for k, s in enumerate(reversed(commit["sites"]), 1):
            a = int(s["ram_address"], 16)
            cur[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(s["old"])
            _, issues = walk_thumb_cfg(cur, pro_entries, pro_ranges, _a7iv_pro_allowed_store, baseline_tbb=())
            self.assertEqual(issues, [], f"commit putback k={k}: {issues}")


if __name__ == "__main__":
    unittest.main()
