"""Offline tests for A7 IV 6.02 FX2-style AWB priority & lens-compat bypass.

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
import hashlib, json, struct, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
HELPER = CT6 / "helper"
DESIGNS = ROOT / "windows/tools/modding/designs"
sys.path.insert(0, str(CT6))
import ct6_level1_run as run_mod
import open_gate_apply as app_mod

EXPECTED = {'awbprio97_a7iv_v1': {16: ('libJit_level16_awbprio97_a7iv_v1.so', 16576, '31512e0f900df09a55db5748e3c61e407c98778bbeec3661013d1f8a6a8b44ab'), 17: ('libJit_level17_awbprio97_a7iv_v1.so', 16592, '37df77007932093981d213e3fe6929e2fa42185601d346eef55a4bc2c297e8c0')}, 'awbprio88_a7iv_v1': {16: ('libJit_level16_awbprio88_a7iv_v1.so', 16576, '837a79378cfdd17947ffd2338bf52251d90ba852e7ab0fc65de17c443a0f24b3'), 17: ('libJit_level17_awbprio88_a7iv_v1.so', 16592, '01dfe9e78216525e0e061df332cb42d890aa6f84750177078845c8367a17601f')}, 'lensaf_a7iv_v1': {16: ('libJit_level16_lensaf_a7iv_v1.so', 16304, 'd9723a8d8caf3f37129ddceef85e91d2d76551e781f791b0bcb9e66c1c883078'), 17: ('libJit_level17_lensaf_a7iv_v1.so', 16320, '3488080e03359a7f245630ec87259457f65139917d92d2931b4a36dea657b2dd')}}

def _dt_needed(raw: bytes) -> list:
    e_phoff = struct.unpack_from("<Q", raw, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", raw, 0x36)
    phs = [struct.unpack_from("<IIQQQQQQ", raw, e_phoff + k * e_phentsize) for k in range(e_phnum)]
    dyn = next(p for p in phs if p[0] == 2)
    tags, needed = {}, []
    for o in range(dyn[2], dyn[2] + dyn[5], 16):
        t, v = struct.unpack_from("<qQ", raw, o)
        if t == 0:
            break
        needed.append(v) if t == 1 else tags.__setitem__(t, v)
    va2off = lambda va: next(p[2] + va - p[3] for p in phs if p[0] == 1 and p[3] <= va < p[3] + p[5])
    strtab = va2off(tags[5])
    return [raw[strtab + n:raw.index(b"\0", strtab + n)].decode() for n in needed]


def test_pins_elf_and_designs():
    for design, lvls in EXPECTED.items():
        for lv, (fname, sz, sha) in lvls.items():
            assert run_mod.DESIGN_LIBS[design][lv] == (fname, sha)
            raw = (HELPER / fname).read_bytes()
            assert len(raw) == sz <= 65520
            assert hashlib.sha256(raw).hexdigest() == sha
            assert _dt_needed(raw) == ["libsencore.so"]
    for design in ("awbprio97_a7iv_v1", "awbprio88_a7iv_v1"):
        d = json.loads((DESIGNS / f"{design}.json").read_text(encoding="utf8"))
        assert d["volatile_ram_only"] is True and d["in_backup_block"] is False
        assert len(d["sites"]) == 3 and len(d["guards"]) >= 2
    assert app_mod.AWBPRIO97[2] == EXPECTED["awbprio97_a7iv_v1"][16][2]
    assert app_mod.AWBPRIO88[2] == EXPECTED["awbprio88_a7iv_v1"][16][2]
    assert app_mod.LENSCOMPAT[2] == EXPECTED["lensaf_a7iv_v1"][16][2]
