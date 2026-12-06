"""Run W18 (check), W19 (apply), and W20 (put back) of camid_a7iv_v1 in AArch64 Unicorn against real A7 IV 6.02 binaries.
OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.

  python -B emu_camid_a7iv.py W18.so W19.so W20.so A7IV_APPFW AV_CAM_BIN EXPECTED_MP_HEADER

Checks:
  - Model matches real appFw.so & av-cam.bin (with R_AARCH64_RELATIVE relocs applied at BASE, .bss STATE=1 at stock)
  - W18 read-only check at stock -> CHECK READY, O_RDONLY /dev/mem only, zero writes
  - W19 apply -> DONE, exactly 38 pwrite64 writes to /proc/self/mem (2 skip branches + 1 support + 30 .rodata records + 4 .data.rel.ro items + 1 .bss byte)
  - W18 read-only check after apply -> CHECK APPLIED
  - W19 re-apply -> NOTHING TO DO, 0 writes
  - W20 put back -> DONE, restores watched memory bit-for-bit to stock
  - W20 put back at stock -> NOTHING TO DO, 0 writes
  - Result file already exists -> does nothing at all
  - Partial states (support byte alone, data/bss sites alone, put back partial)
  - Every 1-bit flip on every guard byte (av-cam.bin, lm guards, ld guards, ld reloc ptrs) and every invalid site value -> refused, 0 writes
  - Relocated pointer tampering (0, wrong in-image address, out-of-image address, unrelocated addend) -> refused
  - Mapping refusals (wrong r--p offset, missing rw-p, missing/non-contiguous/file-backed/read-only .bss, missing appFw.so)
  - Rollback at every write index 1..38 (apply fail, apply unseen, putback fail) -> NOT DONE, memory restored bit-exact
"""
import hashlib
import multiprocessing as mp
import re
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True
from unicorn import UC_ARCH_ARM64, UC_HOOK_INTR, UC_MODE_ARM, Uc  # noqa: E402
from unicorn.arm64_const import (  # noqa: E402
    UC_ARM64_REG_CPACR_EL1,
    UC_ARM64_REG_LR,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,
    UC_ARM64_REG_X5,
    UC_ARM64_REG_X8,
)

A7IV_SHA = "1e1b9202eaa69198f20df03dbfdab2f103b206cc4ebcd2e7bd817e6a710018a2"
PAGE = 0x1000
BASE = 0x7F60C49000
LIB_BASE = 0x40000000
STACK_TOP = 0x7FF00000
STOP = 0x7FFF0000
MMAP_AT = 0x60000000
AVCAM_PHYS = 0x401000000
AV_FIRST = 0x381000
AV_BYTES = 0x3000
RESULT = "/tmp_wbshd/readcheck_result.txt"
DATA_VA_START = 0x50CC648
FILE_DATA_END = 0x5DA9328
BSS_VA_START = 0x5DB9328
FOFF = 0x10000

SITE = 0x4AC2219
ARRAY = 0x4AC2218
STATE = 0x7FEABA6
PID_ENT = 0x56383A8

O_RDONLY, O_RDWR, O_NEW = 0, 2, 1 | 0x40 | 0x80
EEXIST, ENOENT, EBADF, EIO = -17, -2, -9, -5
NAMES = {56: "openat", 57: "close", 63: "read", 64: "write", 67: "pread64", 68: "pwrite64", 175: "geteuid", 215: "munmap", 222: "mmap"}

A7IV_MAPS = (
    "7f60c49000-7f65d05000 r-xp 00000000 fc:8f 108743                         /usr/lib/appFw.so\n"
    "7f65d05000-7f65d15000 ---p 050bc000 fc:8f 108743                         /usr/lib/appFw.so\n"
    "7f65d15000-7f666a0000 r--p 050bc000 fc:8f 108743                         /usr/lib/appFw.so\n"
    "7f666a0000-7f66a03000 rw-p 05a47000 fc:8f 108743                         /usr/lib/appFw.so\n"
    "7f66a03000-7f69ba9000 rw-p 00000000 00:00 0 \n"
)

G = {}


def seg_info(z):
    phoff = struct.unpack_from("<Q", z, 0x20)[0]
    es, n = struct.unpack_from("<HH", z, 0x36)
    return [struct.unpack_from("<IIQQQQQQ", z, phoff + i * es) for i in range(n)]


def parse_header(text):
    def parse_tbl(name):
        m = re.search(r"static const struct mp_site %s\[\] = \{[^\n]*\n(.*?)\n\};" % name, text, re.S)
        assert m is not None, name
        pat = re.compile(r"\{ (0x[0-9a-f]+), (\d+), (\d), \{ ([^}]*) \}, \{ ([^}]*) \} \}")
        out = []
        for x in pat.finditer(m.group(1)):
            ln = int(x.group(2))
            st = bytes(int(b, 16) for b in x.group(4).split(","))[:ln]
            ch = bytes(int(b, 16) for b in x.group(5).split(","))[:ln]
            out.append((int(x.group(1), 16), ln, int(x.group(3)), st, ch))
        return out

    return parse_tbl("mp_av"), parse_tbl("mp_lm"), parse_tbl("mp_ld")


class Image:
    def __init__(self, z, base=BASE):
        self.z = z
        self.base = base
        shoff = struct.unpack_from("<Q", z, 0x28)[0]
        es, n, si = struct.unpack_from("<HHH", z, 0x3A)
        secs = [struct.unpack_from("<IIQQQQIIQQ", z, shoff + i * es) for i in range(n)]
        shstr = z[secs[si][4]:secs[si][4] + secs[si][5]]

        def nm(idx):
            end = shstr.find(b"\0", idx)
            return "" if end < 0 else shstr[idx:end].decode()

        rela = next(s for s in secs if nm(s[0]) == ".rela.dyn")
        self.rel = {}
        for o in range(rela[4], rela[4] + rela[5], 24):
            off, info, add = struct.unpack_from("<QQq", z, o)
            if (info & 0xFFFFFFFF) == 1027 and off >= DATA_VA_START:
                self.rel[off] = add

    def page(self, va):
        if va < DATA_VA_START:
            chunk = self.z[va:va + PAGE]
            return bytes(chunk) + bytes(PAGE - len(chunk))
        fva = va - FOFF
        if fva >= FILE_DATA_END:
            return bytes(PAGE)
        avail = min(PAGE, FILE_DATA_END - fva)
        data = bytearray(self.z[fva:fva + avail])
        data += bytes(PAGE - len(data))
        for k in range(0, PAGE, 8):
            if (va + k) in self.rel:
                struct.pack_into("<Q", data, k, (self.base + self.rel[va + k]) & 0xFFFFFFFFFFFFFFFF)
        return bytes(data)


class Run:
    def __init__(self, lib_bytes, img, av_blob, pages, maps_text, readonly=False, result_exists=False,
                 patch=None, av_patch=None, fail_write=None, unseen_write=None):
        self.log, self.fds, self.next_fd = [], {}, 3
        self.result, self.bad, self.writes, self.nwrite = bytearray(), [], [], 0
        self.readonly = readonly
        self.result_exists = result_exists
        self.fail_write = fail_write
        self.unseen_write = unseen_write
        self.av = bytearray(av_blob)
        for off, b in (av_patch or {}).items():
            self.av[off] = b
        self.maps = maps_text.encode()
        self.pages = pages
        self.mu = mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        mu.reg_write(UC_ARM64_REG_CPACR_EL1, mu.reg_read(UC_ARM64_REG_CPACR_EL1) | (3 << 20))

        segs = [s for s in seg_info(lib_bytes) if s[0] == 1]
        hi = max(s[3] + s[6] for s in segs)
        mu.mem_map(LIB_BASE, (hi + 0x10000) & ~(PAGE - 1))
        for s in segs:
            mu.mem_write(LIB_BASE + s[3], lib_bytes[s[2]:s[2] + s[5]])
        shoff = struct.unpack_from("<Q", lib_bytes, 0x28)[0]
        es, n, si = struct.unpack_from("<HHH", lib_bytes, 0x3A)
        secs = [struct.unpack_from("<IIQQQQIIQQ", lib_bytes, shoff + i * es) for i in range(n)]
        shstr = lib_bytes[secs[si][4]:secs[si][4] + secs[si][5]]

        def nm(idx):
            end = shstr.find(b"\0", idx)
            return "" if end < 0 else shstr[idx:end].decode()

        by = {nm(s[0]): s for s in secs}
        if ".rela.dyn" in by:
            rsec = by[".rela.dyn"]
            for o in range(rsec[4], rsec[4] + rsec[5], 24):
                off, info, add = struct.unpack_from("<QQq", lib_bytes, o)
                assert (info & 0xFFFFFFFF) == 1027
                mu.mem_write(LIB_BASE + off, struct.pack("<Q", LIB_BASE + add))
        ia = by[".init_array"]
        self.inits = [struct.unpack_from("<Q", bytes(mu.mem_read(LIB_BASE + ia[3], ia[5])), k)[0] for k in range(0, ia[5], 8)]

        mu.mem_map(STACK_TOP - 0x100000, 0x100000)
        mu.mem_map(STOP, PAGE)
        mu.mem_write(STOP, b"\xc0\x03\x5f\xd6")
        for p in self.pages:
            mu.mem_map(BASE + p, PAGE)
            mu.mem_write(BASE + p, img.page(p))
        for va, val in (patch or {}).items():
            mu.mem_write(BASE + va, bytes([val]) if isinstance(val, int) else val)
        mu.mem_map(MMAP_AT, 0x10000)
        self.mmap_len = 0
        mu.hook_add(UC_HOOK_INTR, self.on_svc)

    def cstr(self, addr):
        out = bytearray()
        while True:
            b = self.mu.mem_read(addr + len(out), 1)[0]
            if not b:
                return out.decode()
            out.append(b)

    def ret(self, v):
        self.mu.reg_write(UC_ARM64_REG_X0, v & 0xFFFFFFFFFFFFFFFF)

    def on_svc(self, mu, _intno, _):
        r = lambda k: mu.reg_read(k)
        nr = r(UC_ARM64_REG_X8)
        a0, a1, a2, a3, a4, a5 = (r(k) for k in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_X4, UC_ARM64_REG_X5))
        name = NAMES.get(nr, "syscall_%d" % nr)
        self.log.append((name, a0, a1, a2, a3))
        if name == "geteuid":
            return self.ret(0)
        if name not in ("openat", "close", "read", "write", "pread64", "pwrite64", "mmap", "munmap"):
            self.bad.append("forbidden syscall %s (%d)" % (name, nr))
            return self.ret(-38)
        if name == "openat":
            path, flags = self.cstr(a1), a2
            fd = self.next_fd
            if path == RESULT:
                if flags != O_NEW:
                    self.bad.append("result opened flags %#x" % flags)
                if self.result_exists:
                    return self.ret(EEXIST)
                self.next_fd += 1
                self.fds[fd] = ("result",)
                return self.ret(fd)
            if path == "/proc/self/maps":
                if flags != O_RDONLY:
                    self.bad.append("maps flags %#x" % flags)
                self.next_fd += 1
                self.fds[fd] = ("maps", 0)
                return self.ret(fd)
            if path == "/dev/mem":
                want = O_RDONLY if self.readonly else O_RDWR
                if flags != want:
                    self.bad.append("/dev/mem flags %#x != %#x" % (flags, want))
                self.next_fd += 1
                self.fds[fd] = ("devmem",)
                return self.ret(fd)
            if path == "/proc/self/mem":
                if self.readonly or flags != O_RDWR:
                    self.bad.append("/proc/self/mem invalid access (readonly=%s flags=%#x)" % (self.readonly, flags))
                    return self.ret(ENOENT)
                self.next_fd += 1
                self.fds[fd] = ("procmem",)
                return self.ret(fd)
            self.bad.append("unexpected path %s" % path)
            return self.ret(ENOENT)
        if name == "close":
            self.fds.pop(a0, None)
            return self.ret(0)
        if name == "read":
            f = self.fds.get(a0)
            if not f or f[0] != "maps":
                return self.ret(EBADF)
            pos = f[1]
            chunk = self.maps[pos:pos + a2]
            mu.mem_write(a1, chunk)
            self.fds[a0] = ("maps", pos + len(chunk))
            return self.ret(len(chunk))
        if name == "write":
            f = self.fds.get(a0)
            if not f or f[0] != "result":
                self.bad.append("write to non-result fd")
                return self.ret(EBADF)
            self.result.extend(mu.mem_read(a1, a2))
            return self.ret(a2)
        if name == "pread64":
            f = self.fds.get(a0)
            if not f or f[0] != "devmem":
                return self.ret(EBADF)
            off = a3 - AVCAM_PHYS
            if off < AV_FIRST or off + a2 > AV_FIRST + AV_BYTES:
                self.bad.append("pread64 out of av range %#x" % off)
                return self.ret(EIO)
            mu.mem_write(a1, bytes(self.av[off:off + a2]))
            return self.ret(a2)
        if name == "pwrite64":
            if self.readonly:
                self.bad.append("pwrite64 in readonly mode")
                return self.ret(EIO)
            f = self.fds.get(a0)
            if not f or f[0] != "procmem":
                self.bad.append("pwrite64 to non-procmem fd")
                return self.ret(EBADF)
            self.nwrite += 1
            if self.fail_write == self.nwrite:
                return self.ret(EIO)
            va = a3 - BASE
            if (va & ~(PAGE - 1)) not in self.pages:
                self.bad.append("pwrite64 outside mapped pages %#x" % va)
                return self.ret(EIO)
            blob = bytes(mu.mem_read(a1, a2))
            self.writes.append((va, a2, blob))
            if self.unseen_write != self.nwrite:
                mu.mem_write(a3, blob)
            return self.ret(a2)
        if name == "mmap":
            f = self.fds.get(a4)
            if not f or f[0] != "devmem" or a5 != AVCAM_PHYS + AV_FIRST or a1 != AV_BYTES:
                self.bad.append("unexpected mmap fd=%s off=%#x len=%#x" % (f, a5, a1))
                return self.ret(-1)
            want_prot = 1 if self.readonly else 3
            if a2 != want_prot:
                self.bad.append("mmap prot %#x != %#x" % (a2, want_prot))
                return self.ret(-1)
            mu.mem_write(MMAP_AT, bytes(self.av[AV_FIRST:AV_FIRST + AV_BYTES]))
            self.mmap_len = a1
            return self.ret(MMAP_AT)
        if name == "munmap":
            return self.ret(0)

    def go(self):
        for fn in self.inits:
            self.mu.reg_write(UC_ARM64_REG_SP, STACK_TOP - 0x1000)
            self.mu.reg_write(UC_ARM64_REG_LR, STOP)
            self.mu.emu_start(fn, STOP)
        self.text = self.result.decode("utf8", "replace")
        return self

    def snap(self):
        return b"".join(bytes(self.mu.mem_read(BASE + p, PAGE)) for p in self.pages)


def outcome(text):
    if "!! UNDO INCOMPLETE" in text:
        return "undo incomplete"
    if "NOTHING TO DO" in text:
        return "nothing to do"
    if "DONE: every site" in text:
        return "done"
    if "NOT DONE: a step failed" in text:
        return "rolled back"
    if "nothing is written" in text:
        return "refused"
    if "== level 18 verdict: READY:" in text:
        return "check ready"
    if "== level 18 verdict: APPLIED:" in text:
        return "check applied"
    if "== level 18 verdict: NOT READY:" in text:
        return "check not ready"
    return "other"


def snap_off(pages, va):
    pg = va & ~(PAGE - 1)
    return pages.index(pg) * PAGE + (va - pg)


def with_sites(base, sites, which):
    b = bytearray(base)
    pages = G["pages"]
    for va, n, kind, st, ch in sites:
        val = st if which == "stock" else ch
        o = snap_off(pages, va)
        b[o:o + n] = val[:n]
    return bytes(b)


def run_lib(which, **kw):
    ro = which == 18
    mtxt = kw.pop("maps_text", G["maps"])
    return Run(G["lib%d" % which], G["img"], G["av"], G["pages"], mtxt, readonly=ro,
               patch={STATE: 1, **(kw.pop("patch", None) or {})}, **kw).go()


def refusal_worker(arg):
    va, xor = arg
    pages = G["pages"]
    base_byte = G["stock_snap"][snap_off(pages, va)]
    rr = run_lib(19, patch={va: (base_byte ^ xor) & 0xFF})
    return va, outcome(rr.text) == "refused" and not rr.writes and not rr.bad


def av_worker(off):
    base_byte = G["av"][off]
    rr = run_lib(19, av_patch={off: base_byte ^ 1})
    return off, outcome(rr.text) == "refused" and not rr.writes and not rr.bad


def rollback_worker(arg):
    kind, n = arg
    st, ap = G["stock_snap"], G["applied_snap"]
    if kind == "apply_fail":
        rr = run_lib(19, fail_write=n)
        return outcome(rr.text) == "rolled back" and rr.snap() == st and not rr.bad, len(rr.writes)
    if kind == "apply_unseen":
        rr = run_lib(19, unseen_write=n)
        return outcome(rr.text) == "rolled back" and rr.snap() == st and not rr.bad, len(rr.writes)
    rr = run_lib(20, patch=G["applied_patch"], fail_write=n)
    return outcome(rr.text) == "rolled back" and rr.snap() == ap and not rr.bad, len(rr.writes)


def main():
    lib18_p, lib19_p, lib20_p, appfw_p, av_p, header_p = sys.argv[1:7]
    z = Path(appfw_p).read_bytes()
    av = Path(av_p).read_bytes()
    assert hashlib.sha256(z).hexdigest() == A7IV_SHA
    av_t, lm_t, ld_t = parse_header(Path(header_p).read_text(encoding="utf8"))
    pages = sorted({va & ~(PAGE - 1) for va, *_ in lm_t + ld_t})
    G.update(
        lib18=Path(lib18_p).read_bytes(),
        lib19=Path(lib19_p).read_bytes(),
        lib20=Path(lib20_p).read_bytes(),
        img=Image(z),
        av=av,
        z=z,
        maps=A7IV_MAPS,
        pages=pages,
        av_t=av_t,
        lm_t=lm_t,
        ld_t=ld_t,
    )
    ok = [0, 0]

    def check(cond, text):
        ok[0 if cond else 1] += 1
        print(("PASS  " if cond else "FAIL  ") + text, flush=True)

    fresh = run_lib(18)
    stock = fresh.snap()
    G["stock_snap"] = stock
    check(not fresh.bad and outcome(fresh.text) == "check ready" and not fresh.writes,
          "W18 check at stock: VERDICT READY, O_RDONLY /dev/mem only, zero writes")

    mism = 0
    for va, n, kind, st, _ in ld_t:
        cur = stock[snap_off(pages, va):snap_off(pages, va) + n]
        if kind == 2:
            mism += (struct.unpack("<Q", cur)[0] != BASE + struct.unpack("<Q", st)[0])
        elif kind == 4:
            mism += (cur != st[:n])
        else:
            mism += (cur != z[va - FOFF:va - FOFF + n])
    for va, n, kind, st, _ in lm_t:
        cur = stock[snap_off(pages, va):snap_off(pages, va) + n]
        mism += (cur != z[va:va + n])
    check(mism == 0, "model: all %d ld, %d lm, %d av entries match firmware file + relocations" % (len(ld_t), len(lm_t), len(av_t)))

    ld_sites = [e for e in ld_t if e[2] in (1, 4)]
    lm_sites = [e for e in lm_t if e[2] == 1]
    all_sites = lm_sites + ld_sites
    NS = len(all_sites)
    check(NS == 38 and len(lm_sites) == 33 and len(ld_sites) == 5,
          "design: %d total sites (2 code skips + 1 support + 30 .rodata records in mp_lm, 4 data items + 1 .bss state in mp_ld)" % NS)

    applied = with_sites(stock, all_sites, "changed")
    applied_patch = {va: ch[:n] for va, n, _, _, ch in all_sites}
    site_set = {va for va, *_ in all_sites}
    G["applied_snap"] = applied
    G["applied_patch"] = applied_patch

    # 1. Apply
    r1 = run_lib(19)
    check(not r1.bad and outcome(r1.text) == "done" and "readcheck 1 level 19\n" in r1.text,
          "W19 apply: DONE, zero forbidden syscalls/faults")
    check(r1.snap() == applied, "W19 apply: watched memory bit-exact to expected applied state")
    check(len(r1.writes) == NS and {w[0] for w in r1.writes} == site_set
          and sorted((w[0], w[2]) for w in r1.writes) == sorted((va, ch[:n]) for va, n, _, _, ch in all_sites),
          "W19 apply: exactly %d pwrite64 writes to /proc/self/mem at sites only" % NS)
    check([w[0] for w in r1.writes[:len(lm_sites)]] == [va for va, *_ in lm_sites]
          and [w[0] for w in r1.writes[len(lm_sites):]] == [va for va, *_ in ld_sites],
          "W19 apply: mp_lm (33 sites incl. 2 code skips + support byte) written before mp_ld (4 items + 1 .bss state)")
    arr_after = bytes(r1.mu.mem_read(BASE + ARRAY, 5))
    check(arr_after == bytes([1, 1, 1, 1, 1]), "W19 apply: support array became { 1, 1, 1, 1, 1 }")

    # 2. Check applied & Re-apply
    c_app = run_lib(18, patch=applied_patch)
    check(not c_app.bad and outcome(c_app.text) == "check applied" and not c_app.writes,
          "W18 check after apply: VERDICT APPLIED, zero writes")
    r2 = run_lib(19, patch=applied_patch)
    check(not r2.bad and outcome(r2.text) == "nothing to do" and not r2.writes and r2.snap() == applied,
          "W19 re-apply: NOTHING TO DO, 0 writes")

    # 3. Put back & put back at stock
    r3 = run_lib(20, patch=applied_patch)
    check(not r3.bad and outcome(r3.text) == "done" and "(put back)" in r3.text and r3.snap() == stock,
          "W20 put back: DONE, memory restored bit-exact to stock")
    check(sorted((w[0], w[2]) for w in r3.writes) == sorted((va, st[:n]) for va, n, _, st, _ in all_sites),
          "W20 put back: %d pwrite64 writes restoring stock bytes" % NS)
    r4 = run_lib(20)
    check(not r4.bad and outcome(r4.text) == "nothing to do" and not r4.writes and r4.snap() == stock,
          "W20 put back at stock: NOTHING TO DO, 0 writes")

    # 4. Result file exists
    r5 = run_lib(19, result_exists=True)
    check(not r5.writes and not r5.result and r5.snap() == stock,
          "result file already exists: nothing happens, 0 writes")

    # 5. Partial states
    rm = run_lib(19, patch={SITE: 1})
    check(outcome(rm.text) == "done" and len(rm.writes) == NS - 1 and rm.snap() == applied,
          "partial state (support byte applied): remaining %d sites applied, DONE" % (NS - 1))
    rd = run_lib(19, patch={va: ch[:n] for va, n, _, _, ch in ld_sites})
    check(outcome(rd.text) == "done" and len(rd.writes) == len(lm_sites) and rd.snap() == applied,
          "partial state (all ld sites applied): remaining %d lm sites applied, DONE" % len(lm_sites))
    rp = run_lib(20, patch={SITE: 1})
    check(outcome(rp.text) == "done" and len(rp.writes) == 1 and rp.writes[0][0] == SITE and rp.snap() == stock,
          "partial put back (support byte alone): 1 write restores stock")

    # 6. Refusal on every guard / site byte (parallel)
    cases, kinds = [], []
    for va, n, kind, st, ch in ld_t:
        for j in range(n):
            cases.append((va + j, 2 if kind in (1, 4) else 1))
            kinds.append(("ld", kind))
    for va, n, kind, st, ch in lm_t:
        for j in range(n):
            cases.append((va + j, 2 if kind == 1 else 1))
            kinds.append(("lm", kind))
    av_offs = [va + j for va, n, *_ in av_t for j in range(n)]

    ctx = mp.get_context("fork")
    with ctx.Pool(8) as pool:
        res = pool.map(refusal_worker, cases, chunksize=8)
        av_res = pool.map(av_worker, av_offs)

    by = {}
    for (va, ok_r), k in zip(res, kinds):
        by.setdefault(k, []).append(ok_r)
    for k in sorted(by):
        check(all(by[k]) and len(by[k]) > 0,
              "refusal %s: all %d 1-bit perturbations refused with 0 writes (%d passed)" % (k, len(by[k]), sum(by[k])))
    check(all(r[1] for r in av_res),
          "refusal av: all %d av-cam.bin guard byte flips refused with 0 writes" % len(av_res))

    sup_relocs = [e for e in ld_t if e[0] in (PID_ENT, PID_ENT + 8)]
    check(len(sup_relocs) == 2 and all(e[2] == 2 for e in sup_relocs),
          "support table entry pointers guarded as kind 2")
    for pw in sup_relocs[:1]:
        for lab, val in (("zero", 0), ("other in-image", BASE + 0x123456), ("out-of-image", 0x1000),
                         ("unrelocated addend", struct.unpack("<Q", pw[3][:8])[0])):
            rr = run_lib(19, patch={pw[0]: struct.pack("<Q", val)})
            check(outcome(rr.text) == "refused" and "load base plus the file's pointer value" in rr.text and not rr.writes,
                  "refusal reloc %#x (%s)" % (pw[0], lab))

    # 7. Mapping refusals
    bad_maps = [
        ("wrong r--p offset", A7IV_MAPS.replace("r--p 050bc000", "r--p 050bd000")),
        ("missing rw-p mapping", "\n".join(l for l in A7IV_MAPS.splitlines() if "rw-p 05a47000" not in l) + "\n"),
        ("missing anonymous .bss", "\n".join(l for l in A7IV_MAPS.splitlines() if "00:00 0" not in l) + "\n"),
        ("non-contiguous .bss", A7IV_MAPS.replace("7f66a03000-7f69ba9000", "7f66a04000-7f69ba9000")),
        ("read-only .bss", A7IV_MAPS.replace("7f66a03000-7f69ba9000 rw-p", "7f66a03000-7f69ba9000 r--p")),
        ("file-backed .bss line", A7IV_MAPS.replace("00:00 0 ", "fc:8f 99 /usr/lib/fake.so")),
        ("missing appFw.so entirely", ""),
    ]
    for lab, mtxt in bad_maps:
        rr = run_lib(19, maps_text=mtxt)
        check(outcome(rr.text) == "refused" and not rr.writes and not rr.bad,
              "mapping refusal (%s): refused, 0 writes" % lab)

    # 8. Rollback at every write index 1..38
    jobs = [("apply_fail", n) for n in range(1, NS + 1)] + \
           [("apply_unseen", n) for n in range(1, NS + 1)] + \
           [("put_fail", n) for n in range(1, NS + 1)]
    with ctx.Pool(8) as pool:
        rb = pool.map(rollback_worker, jobs, chunksize=4)
    for k in ("apply_fail", "apply_unseen", "put_fail"):
        sub = [good for (jk, _), (good, _) in zip(jobs, rb) if jk == k]
        check(all(sub) and len(sub) == NS,
              "rollback %s: all %d/%d write indices rolled back bit-exact" % (k, sum(sub), NS))

    print("\n%d checks passed, %d failed" % (ok[0], ok[1]))
    sys.exit(1 if ok[1] else 0)


if __name__ == "__main__":
    main()
