/*
 * a7iv_camid: self-contained AArch64 helper for camid_a7iv_v1 (A7 IV firmware 6.02).
 * OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
 *
 * Implements levels 18 (read-only check), 19 (apply) and 20 (put back) for headers
 * containing:
 *   - mp_av[] (av-cam.bin guards, kind 0)
 *   - mp_lm[] (appFw.so PT_LOAD 0 guards/sites, kind 0 guard, kind 1 site)
 *   - mp_ld[] + mp_ld_foff[] (appFw.so PT_LOAD 1 + .bss: kind 0 guard, kind 1 site,
 *     kind 2 relocated pointer word = load_base + addend, kind 4 anonymous .bss byte)
 *
 * 100% volatile RAM-only (zero flash, NVRAM, or Backup writes). Writes only to
 * RESULT_PATH on RAM disk and, in levels 19/20, to verified sites in /proc/self/mem
 * with full read-back and reverse-order rollback on any mismatch or write failure.
 */

#ifndef LEVEL
#define LEVEL 18
#endif
#if LEVEL < 18 || LEVEL > 20
#error "LEVEL must be 18, 19, or 20"
#endif
#ifndef MP_H
#error "MP_H must be defined"
#endif
#ifndef AVCAM_PHYS
#define AVCAM_PHYS 0x401000000UL
#endif

typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long u64;
typedef long i64;

#include MP_H

#define RC_STR_(x) #x
#define RC_STR(x) RC_STR_(x)
#ifndef TEST_ROOT
#define TEST_ROOT ""
#endif
#define RESULT_PATH TEST_ROOT "/tmp_wbshd/readcheck_result.txt"
#define TOTAL_CAP   (1024 * 1024)

#define NR_openat   56
#define NR_close    57
#define NR_read     63
#define NR_write    64
#define NR_pread64  67
#define NR_pwrite64 68
#define NR_geteuid  175
#define NR_munmap   215
#define NR_mmap     222

#define AT_FDCWD (-100)
#define F_RDONLY 0
#define F_RDWR   2
#define F_NEW    (1 | 0x40 | 0x80)

static i64 sc(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f)
{
    register i64 x8 __asm__("x8") = n;
    register i64 x0 __asm__("x0") = a;
    register i64 x1 __asm__("x1") = b;
    register i64 x2 __asm__("x2") = c;
    register i64 x3 __asm__("x3") = d;
    register i64 x4 __asm__("x4") = e;
    register i64 x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
    return x0;
}

static i64 sys_open(const char *p, int flags, int mode) { return sc(NR_openat, AT_FDCWD, (i64)p, flags, mode, 0, 0); }
static i64 sys_read(int fd, void *b, u64 n) { return sc(NR_read, fd, (i64)b, (i64)n, 0, 0, 0); }
static i64 sys_write(int fd, const void *b, u64 n) { return sc(NR_write, fd, (i64)b, (i64)n, 0, 0, 0); }
static i64 sys_close(int fd) { return sc(NR_close, fd, 0, 0, 0, 0, 0); }
static i64 sys_geteuid(void) { return sc(NR_geteuid, 0, 0, 0, 0, 0, 0); }
static i64 sys_munmap(void *p, u64 len) { return sc(NR_munmap, (i64)p, (i64)len, 0, 0, 0, 0); }
#if LEVEL == 18
static i64 sys_mmap_ro(int fd, u64 len, u64 off)
{
    i64 r = sc(NR_mmap, 0, (i64)len, 1 /* PROT_READ */, 1 /* MAP_SHARED */, fd, (i64)off);
    return (r < 0 && r > -4096) ? -1 : r;
}
#else
static i64 sys_mmap_rw(int fd, u64 len, u64 off)
{
    i64 r = sc(NR_mmap, 0, (i64)len, 3 /* PROT_READ | PROT_WRITE */, 1 /* MAP_SHARED */, fd, (i64)off);
    return (r < 0 && r > -4096) ? -1 : r;
}
#endif

static int out_fd = -1;
static u64 out_total;

static u64 slen(const char *s) { u64 n = 0; while (s[n]) n++; return n; }

static void put_raw(const void *p, u64 n)
{
    if (out_fd < 0 || !n || out_total >= TOTAL_CAP) return;
    if (n > TOTAL_CAP - out_total) n = TOTAL_CAP - out_total;
    const u8 *b = (const u8 *)p;
    u64 off = 0;
    while (off < n) {
        i64 w = sys_write(out_fd, b + off, n - off);
        if (w <= 0) { out_fd = -1; return; }
        off += (u64)w;
        out_total += (u64)w;
    }
}

static void puts_(const char *s) { put_raw(s, slen(s)); }

static void putnum(i64 v)
{
    char buf[24];
    int i = 0;
    u64 u;
    if (v < 0) { puts_("-"); u = (u64)(-(v + 1)) + 1ULL; }
    else u = (u64)v;
    if (!u) buf[i++] = '0';
    while (u) { buf[i++] = (char)('0' + (u % 10)); u /= 10; }
    while (i > 0) { i--; put_raw(&buf[i], 1); }
}

static void puthex(const u8 *b, u64 n)
{
    static const char hx[] = "0123456789abcdef";
    char c[2];
    for (u64 i = 0; i < n; i++) {
        c[0] = hx[b[i] >> 4];
        c[1] = hx[b[i] & 15];
        put_raw(c, 2);
    }
}

static void mp_putx(u64 v)
{
    u8 b[8];
    int start = 7;
    for (int i = 0; i < 8; i++) b[7 - i] = (u8)(v >> (8 * i));
    for (int i = 0; i < 7; i++) { if (b[i]) { start = i; break; } }
    puts_("0x");
    puthex(b + start, (u64)(8 - start));
}

static int mp_eq(const u8 *a, const u8 *b, u32 n)
{
    for (u32 i = 0; i < n; i++) if (a[i] != b[i]) return 0;
    return 1;
}

static u64 rd_le64(const u8 *p)
{
    u64 v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

static int mp_hex(const char **pp, u64 *out)
{
    const char *p = *pp;
    u64 v = 0;
    int n = 0;
    for (;; p++, n++) {
        char c = *p;
        u32 d;
        if (c >= '0' && c <= '9') d = (u32)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (u32)(c - 'a' + 10);
        else break;
        v = (v << 4) | d;
    }
    *pp = p;
    *out = v;
    return n;
}

static int mp_ends_lib(const char *s, u64 n)
{
    static const char want[] = "/" MP_LIB;
    u64 w = sizeof want - 1;
    if (n < w) return 0;
    for (u64 k = 0; k < w; k++) if (s[n - w + k] != want[k]) return 0;
    return 1;
}

static int mp_has_slash(const char *p)
{
    while (*p) { if (*p == '/') return 1; p++; }
    return 0;
}

static int mp_line(const char *s, u64 n, u64 *lo, u64 *hi, char *perms)
{
    u64 a, b, off;
    const char *p = s;
    if (!mp_ends_lib(s, n)) return 0;
    if (!mp_hex(&p, &a) || *p++ != '-' || !mp_hex(&p, &b) || *p++ != ' ') return 0;
    for (int k = 0; k < 4; k++) { if (!*p) return 0; perms[k] = *p++; }
    perms[4] = 0;
    if (*p++ != ' ' || !mp_hex(&p, &off) || off != 0 || b <= a) return 0;
    *lo = a;
    *hi = b;
    return 1;
}

static int mp_find_lib(u64 *lo, u64 *hi, char *perms)
{
    static u8 buf[4096];
    static char line[512];
    u64 n = 0;
    int found = 0, over = 0;
    i64 fd = sys_open(TEST_ROOT "/proc/self/maps", F_RDONLY, 0);
    if (fd < 0) return 0;
    for (;;) {
        i64 r = sys_read((int)fd, buf, sizeof buf);
        if (r <= 0) break;
        for (i64 i = 0; i < r; i++) {
            char c = (char)buf[i];
            if (c != '\n') { if (n + 1 < sizeof line) line[n++] = c; else over = 1; continue; }
            line[n] = 0;
            if (!over && !found && mp_line(line, n, lo, hi, perms)) found = 1;
            n = 0; over = 0;
        }
    }
    if (n && !over && !found && mp_line(line, n, lo, hi, perms)) found = 1;
    sys_close((int)fd);
    return found;
}

static int mp_parse_map_line(const char *s, u64 *a, u64 *b, char *perms, u64 *off, const char **rest)
{
    const char *p = s;
    if (!mp_hex(&p, a) || *p++ != '-' || !mp_hex(&p, b) || *p++ != ' ') return 0;
    for (int k = 0; k < 4; k++) { if (!*p) return 0; perms[k] = *p++; }
    perms[4] = 0;
    if (*p++ != ' ' || !mp_hex(&p, off) || *b <= *a) return 0;
    *rest = p;
    return 1;
}

__attribute__((noinline)) static int mp_ld_mapped(u64 at, u32 len, u8 kind, u64 foff_want)
{
    static u8 buf[4096];
    static char line[512];
    u64 n = 0, rw_contig_end = 0;
    int found = 0, over = 0;
    i64 fd = sys_open(TEST_ROOT "/proc/self/maps", F_RDONLY, 0);
    if (fd < 0) return 0;
    for (;;) {
        i64 r = sys_read((int)fd, buf, sizeof buf);
        if (r <= 0) break;
        for (i64 i = 0; i < r; i++) {
            char c = (char)buf[i];
            if (c != '\n') { if (n + 1 < sizeof line) line[n++] = c; else over = 1; continue; }
            line[n] = 0;
            if (!over && !found) {
                u64 a, b, off;
                char perms[8];
                const char *rest = 0;
                if (mp_parse_map_line(line, &a, &b, perms, &off, &rest)) {
                    int is_lib = mp_ends_lib(line, n);
                    if (kind != 4) {
                        if (is_lib && perms[0] == 'r' && a <= at && at < b && len <= b - at && off + (at - a) == foff_want)
                            found = 1;
                    } else {
                        if (is_lib && perms[0] == 'r' && perms[1] == 'w') {
                            rw_contig_end = b;
                            if (a <= at && at < b && len <= b - at) found = 1;
                        } else if (rw_contig_end && a == rw_contig_end && perms[0] == 'r' && perms[1] == 'w' && off == 0 && !mp_has_slash(rest)) {
                            rw_contig_end = b;
                            if (a <= at && at < b && len <= b - at) found = 1;
                        } else if (rw_contig_end && a != rw_contig_end) {
                            rw_contig_end = 0;
                        }
                    }
                }
            }
            n = 0; over = 0;
        }
    }
    if (n && !over && !found) {
        line[n] = 0;
        u64 a, b, off;
        char perms[8];
        const char *rest = 0;
        if (mp_parse_map_line(line, &a, &b, perms, &off, &rest)) {
            int is_lib = mp_ends_lib(line, n);
            if (kind != 4) {
                if (is_lib && perms[0] == 'r' && a <= at && at < b && len <= b - at && off + (at - a) == foff_want)
                    found = 1;
            } else {
                if (is_lib && perms[0] == 'r' && perms[1] == 'w') {
                    if (a <= at && at < b && len <= b - at) found = 1;
                } else if (rw_contig_end && a == rw_contig_end && perms[0] == 'r' && perms[1] == 'w' && off == 0 && !mp_has_slash(rest)) {
                    if (a <= at && at < b && len <= b - at) found = 1;
                }
            }
        }
    }
    sys_close((int)fd);
    return found;
}

#if LEVEL == 18
struct mp_tally { u32 guards, guards_ok, sites, stock, target, other; };

static void mp_sum(const char *what, const struct mp_tally *y)
{
    puts_(what); puts_(": guards "); putnum(y->guards_ok); puts_(" of "); putnum(y->guards); puts_(" as in the file; sites: ");
    putnum(y->stock); puts_(" stock, "); putnum(y->target); puts_(" target, "); putnum(y->other); puts_("\n");
}

static void mp_check(const char *tag, const struct mp_site *t, u64 n, const u8 *mem, u64 first, u64 span, struct mp_tally *y)
{
    for (u64 i = 0; i < n; i++) {
        u8 got[16];
        u32 len = t[i].len;
        int is_site = (t[i].kind == 1 || t[i].kind == 4);
        puts_("  "); puts_(tag); puts_(" "); putnum((i64)i); puts_(is_site ? " site " : " guard "); mp_putx(t[i].off); puts_(" "); putnum(len);
        if (len > 16 || t[i].off < first || t[i].off + len > first + span) { puts_(" !! outside the range read\n"); y->other++; continue; }
        for (u32 k = 0; k < len; k++) got[k] = mem[t[i].off - first + k];
        if (!is_site) {
            y->guards++;
            if (mp_eq(got, t[i].stock, len)) { y->guards_ok++; puts_(" SAME "); } else puts_(" DIFFERS ");
        } else {
            y->sites++;
            if (mp_eq(got, t[i].stock, len)) { y->stock++; puts_(" STOCK "); }
            else if (mp_eq(got, t[i].changed, len)) { y->target++; puts_(" TARGET "); }
            else { y->other++; puts_(" OTHER "); }
        }
        puthex(got, len); puts_("\n");
    }
}

static void mp_ld_check(u64 base, struct mp_tally *y)
{
    u64 n = sizeof mp_ld / sizeof mp_ld[0];
    puts_(MP_LIB " data segment, at the load base plus the virtual address, "); putnum((i64)n); puts_(" entries\n");
    for (u64 i = 0; i < n; i++) {
        const struct mp_site *e = &mp_ld[i];
        u8 got[16];
        int is_site = (e->kind == 1 || e->kind == 4);
        puts_("  ld "); putnum((i64)i); puts_(is_site ? " site " : " guard "); mp_putx(e->off); puts_(" "); putnum(e->len);
        if (is_site) y->sites++; else y->guards++;
        if (e->len > 16 || !mp_ld_mapped(base + e->off, e->len, e->kind, mp_ld_foff[i])) {
            puts_(" !! not in a readable mapping of " MP_LIB "\n"); y->other++; continue;
        }
        const volatile u8 *mem = (const volatile u8 *)(base + e->off);
        for (u32 k = 0; k < e->len; k++) got[k] = mem[k];
        if (e->kind == 2) {
            if (e->len == 8 && rd_le64(got) == base + rd_le64(e->stock)) { y->guards_ok++; puts_(" SAME "); } else puts_(" DIFFERS ");
        } else if (e->kind == 0) {
            if (mp_eq(got, e->stock, e->len)) { y->guards_ok++; puts_(" SAME "); } else puts_(" DIFFERS ");
        } else {
            if (mp_eq(got, e->stock, e->len)) { y->stock++; puts_(" STOCK "); }
            else if (mp_eq(got, e->changed, e->len)) { y->target++; puts_(" TARGET "); }
            else { y->other++; puts_(" OTHER "); }
        }
        puthex(got, e->len); puts_("\n");
    }
}

static void level18(void)
{
    struct mp_tally av = { 0, 0, 0, 0, 0, 0 }, lm = { 0, 0, 0, 0, 0, 0 }, ld = { 0, 0, 0, 0, 0, 0 };
    u64 n_av = sizeof mp_av / sizeof mp_av[0], n_lm = sizeof mp_lm / sizeof mp_lm[0], n_ld = sizeof mp_ld / sizeof mp_ld[0];
    int av_read = 0, lm_read = 0;
    puts_("== level 18: the encoder-side sites of " MP_DESIGN ", read-only\n");
    i64 fd = sys_open(TEST_ROOT "/dev/mem", F_RDONLY, 0);
    if (fd < 0) { puts_("!! /dev/mem open failed "); putnum(fd); puts_("\n"); }
    else {
        i64 m = sys_mmap_ro((int)fd, MP_AV_BYTES, (u64)AVCAM_PHYS + MP_AV_FIRST);
        if (m == -1) puts_("!! mmap of av-cam.bin failed\n");
        else {
            mp_check("av", mp_av, n_av, (const u8 *)m, MP_AV_FIRST, MP_AV_BYTES, &av);
            sys_munmap((void *)m, MP_AV_BYTES);
            av_read = 1;
        }
        sys_close((int)fd);
    }
    mp_sum("av-cam.bin", &av);

    u64 lo = 0, hi = 0;
    char perms[8];
    if (!mp_find_lib(&lo, &hi, perms)) puts_("!! " MP_LIB " is not in this process's list of mappings\n");
    else if (perms[0] != 'r') puts_("!! that mapping is not readable\n");
    else {
        puts_(MP_LIB " mapped at "); mp_putx(lo); puts_("-"); mp_putx(hi); puts_(" "); puts_(perms); puts_(", ");
        putnum((i64)n_lm); puts_(" entries\n");
        mp_check("lm", mp_lm, n_lm, (const u8 *)lo, 0, hi - lo, &lm);
        lm_read = 1;
    }
    mp_sum(MP_LIB, &lm);

    if (lm_read) mp_ld_check(lo, &ld);
    else puts_("!! the data segment is not read: load base not known\n");
    mp_sum(MP_LIB " data segment", &ld);

    int whole = av_read && lm_read && av.guards == av.guards_ok && lm.guards == lm.guards_ok && ld.guards == ld.guards_ok
                && av.sites + lm.sites + ld.sites == n_av + n_lm + n_ld - av.guards - lm.guards - ld.guards
                && !av.other && !lm.other && !ld.other;
    if (whole && !av.target && !lm.target && !ld.target)
        puts_("== level 18 verdict: READY: every guard is as in the file and every site holds the stock bytes\n");
    else if (whole && !av.stock && !lm.stock && !ld.stock)
        puts_("== level 18 verdict: APPLIED: every guard is as in the file and every site holds the design's bytes\n");
    else
        puts_("== level 18 verdict: NOT READY: see the lines above\n");
}
#endif

#if LEVEL == 19 || LEVEL == 20
#if LEVEL == 19
#define MP_FROM(e) ((e)->stock)
#define MP_TO(e)   ((e)->changed)
#define MP_VERB    "apply"
#else
#define MP_FROM(e) ((e)->changed)
#define MP_TO(e)   ((e)->stock)
#define MP_VERB    "put back"
#endif

typedef char mp_av_fits[(sizeof mp_av / sizeof mp_av[0]) <= MP_MAX ? 1 : -1];
typedef char mp_lm_fits[(sizeof mp_lm / sizeof mp_lm[0]) <= MP_MAX ? 1 : -1];
typedef char mp_ld_fits[(sizeof mp_ld / sizeof mp_ld[0]) <= MP_MAX ? 1 : -1];
typedef char mp_ld_foff_fits[(sizeof mp_ld_foff / sizeof mp_ld_foff[0]) == (sizeof mp_ld / sizeof mp_ld[0]) ? 1 : -1];

__attribute__((noinline)) static int mp_kview(int fd, u64 phys, u8 *out, u32 len)
{
    return sc(NR_pread64, fd, (i64)out, (i64)len, (i64)phys, 0, 0) == (i64)len;
}

__attribute__((noinline)) static int mp_lm_put(int pm, u64 lo, const struct mp_site *e, const u8 *bytes)
{
    return sc(NR_pwrite64, pm, (i64)bytes, (i64)e->len, (i64)(lo + e->off), 0, 0) == (i64)e->len;
}

static int mp_lm_is(u64 lo, const struct mp_site *e, const u8 *bytes)
{
    const volatile u8 *mem = (const volatile u8 *)lo;
    for (u32 k = 0; k < e->len; k++) if (mem[e->off + k] != bytes[k]) return 0;
    return 1;
}

static void mp_where(const char *tag, const struct mp_site *e)
{
    int is_site = (e->kind == 1 || e->kind == 4);
    puts_(tag); puts_(is_site ? " site " : " guard "); mp_putx(e->off);
}

static int mp_refuse(const char *tag, const struct mp_site *e, const char *why)
{
    puts_("!! "); mp_where(tag, e); puts_(": "); puts_(why); puts_("; nothing is written\n");
    return 0;
}

static u8 mp_do_av[MP_MAX], mp_do_lm[MP_MAX], mp_do_ld[MP_MAX];

static int mp_pass1(const char *tag, const struct mp_site *t, u64 n, u8 *todo, const volatile u8 *mem, u64 first, u64 span, int fd, u64 rel_base, u32 *n_todo)
{
    for (u64 i = 0; i < n; i++) {
        const struct mp_site *e = &t[i];
        u8 got[16], kv[16];
        todo[i] = 0;
        if (e->len > 16 || e->off < first || e->off + e->len > first + span) return mp_refuse(tag, e, "lies outside the range that may be read");
        for (u32 k = 0; k < e->len; k++) got[k] = mem[e->off - first + k];
        if (fd >= 0) {
            if (!mp_kview(fd, (u64)AVCAM_PHYS + e->off, kv, e->len)) return mp_refuse(tag, e, "the kernel's own view cannot be read");
            if (!mp_eq(kv, got, e->len)) return mp_refuse(tag, e, "the kernel's own view differs from the mapping");
        }
        if (e->kind == 2) {
            if (e->len != 8 || rd_le64(got) != rel_base + rd_le64(e->stock))
                return mp_refuse(tag, e, "does not equal load base plus the file's pointer value");
            continue;
        }
        if (e->kind == 0) {
            if (!mp_eq(got, e->stock, e->len)) return mp_refuse(tag, e, "is not as in the file");
            continue;
        }
        if (mp_eq(got, MP_FROM(e), e->len)) { todo[i] = 1; (*n_todo)++; mp_where(tag, e); puts_(": as expected\n"); }
        else if (mp_eq(got, MP_TO(e), e->len)) { mp_where(tag, e); puts_(": already holds the target bytes\n"); }
        else return mp_refuse(tag, e, "holds neither set of bytes");
    }
    return 1;
}

__attribute__((noinline)) static int mp_ld_pass1(u64 base, u32 *n_todo)
{
    const struct mp_site *e = mp_ld;
    for (u64 i = 0; i < sizeof mp_ld / sizeof mp_ld[0]; i++, e++) {
        mp_do_ld[i] = 0;
        if (e->len > 16 || !mp_ld_mapped(base + e->off, e->len, e->kind, mp_ld_foff[i]))
            return mp_refuse("ld", e, "is not in a readable mapping of " MP_LIB " at its file offset");
        if (!mp_pass1("ld", e, 1, &mp_do_ld[i], (const volatile u8 *)(base + e->off), e->off, e->len, -1, base, n_todo))
            return 0;
    }
    return 1;
}

static void mp_run(volatile u8 *av, int fd, int pm, u64 lo, u64 hi)
{
    u64 n_av = sizeof mp_av / sizeof mp_av[0];
    u64 n_lm = sizeof mp_lm / sizeof mp_lm[0];
    u64 n_ld = sizeof mp_ld / sizeof mp_ld[0];
    u32 n_todo = 0;
    int failed = 0, undo_bad = 0;
    (void)av;
    if (!mp_pass1("av", mp_av, n_av, mp_do_av, av, MP_AV_FIRST, MP_AV_BYTES, fd, 0, &n_todo)) return;
    if (!mp_pass1("lm", mp_lm, n_lm, mp_do_lm, (const volatile u8 *)lo, 0, hi - lo, -1, lo, &n_todo)) return;
    if (!mp_ld_pass1(lo, &n_todo)) return;
    puts_("checks passed: every guard is as in the file, every site holds one of the two sets of bytes, and the kernel's own view of av-cam.bin equals the mapping\n");
    if (!n_todo) { puts_("NOTHING TO DO: every site already holds the target bytes (" MP_VERB ")\n"); return; }

    for (u64 i = 0; i < n_lm && !failed; i++) {
        const struct mp_site *e = &mp_lm[i];
        if (mp_do_lm[i] != 1) continue;
        mp_do_lm[i] = 2;
        if (!mp_lm_put(pm, lo, e, MP_TO(e))) { puts_("!! "); mp_where("lm", e); puts_(": write failed\n"); failed = 1; }
        else if (!mp_lm_is(lo, e, MP_TO(e))) { puts_("!! "); mp_where("lm", e); puts_(": write not seen in memory\n"); failed = 1; }
        else { mp_where("lm", e); puts_(": written and read back\n"); }
    }
    for (u64 i = 0; i < n_ld && !failed; i++) {
        const struct mp_site *e = &mp_ld[i];
        if (mp_do_ld[i] != 1) continue;
        mp_do_ld[i] = 2;
        if (!mp_lm_put(pm, lo, e, MP_TO(e))) { puts_("!! "); mp_where("ld", e); puts_(": write failed\n"); failed = 1; }
        else if (!mp_lm_is(lo, e, MP_TO(e))) { puts_("!! "); mp_where("ld", e); puts_(": write not seen in memory\n"); failed = 1; }
        else { mp_where("ld", e); puts_(": written and read back\n"); }
    }
    if (!failed) { puts_("DONE: every site holds the target bytes (" MP_VERB ")\n"); return; }

    for (u64 i = n_ld; i > 0; i--) {
        const struct mp_site *e = &mp_ld[i - 1];
        if (mp_do_ld[i - 1] != 2) continue;
        mp_lm_put(pm, lo, e, MP_FROM(e));
        if (mp_lm_is(lo, e, MP_FROM(e))) { puts_("undo "); mp_where("ld", e); puts_(": put back\n"); }
        else { puts_("!! undo "); mp_where("ld", e); puts_(": NOT put back\n"); undo_bad = 1; }
    }
    for (u64 i = n_lm; i > 0; i--) {
        const struct mp_site *e = &mp_lm[i - 1];
        if (mp_do_lm[i - 1] != 2) continue;
        mp_lm_put(pm, lo, e, MP_FROM(e));
        if (mp_lm_is(lo, e, MP_FROM(e))) { puts_("undo "); mp_where("lm", e); puts_(": put back\n"); }
        else { puts_("!! undo "); mp_where("lm", e); puts_(": NOT put back\n"); undo_bad = 1; }
    }
    puts_(undo_bad ? "!! UNDO INCOMPLETE: memory may be partly changed; cold boot the camera before anything else\n"
                   : "NOT DONE: a step failed; every site this run touched was put back\n");
}

static void level19(void)
{
    u64 lo = 0, hi = 0;
    char perms[8];
    puts_("== level " RC_STR(LEVEL) ": " MP_VERB " the main-processor sites of " MP_DESIGN "\n");
    i64 fd = sys_open(TEST_ROOT "/dev/mem", F_RDWR, 0);
    if (fd < 0) { puts_("!! /dev/mem open failed "); putnum(fd); puts_("; nothing is written\n"); return; }
    i64 m = sys_mmap_rw((int)fd, MP_AV_BYTES, (u64)AVCAM_PHYS + MP_AV_FIRST);
    if (m == -1) { puts_("!! mmap of av-cam.bin failed; nothing is written\n"); sys_close((int)fd); return; }
    if (!mp_find_lib(&lo, &hi, perms)) puts_("!! " MP_LIB " is not in this process's list of mappings; nothing is written\n");
    else if (perms[0] != 'r') puts_("!! that mapping of " MP_LIB " is not readable; nothing is written\n");
    else {
        i64 pm = sys_open(TEST_ROOT "/proc/self/mem", F_RDWR, 0);
        if (pm < 0) { puts_("!! /proc/self/mem open failed "); putnum(pm); puts_("; nothing is written\n"); }
        else {
            puts_("av-cam.bin at physical "); mp_putx((u64)AVCAM_PHYS); puts_(", "); putnum((i64)(sizeof mp_av / sizeof mp_av[0]));
            puts_(" entries; " MP_LIB " mapped at "); mp_putx(lo); puts_("-"); mp_putx(hi); puts_(" "); puts_(perms); puts_(", ");
            putnum((i64)(sizeof mp_lm / sizeof mp_lm[0])); puts_(" entries\n");
            mp_run((volatile u8 *)m, (int)fd, (int)pm, lo, hi);
            sys_close((int)pm);
        }
    }
    sys_munmap((void *)m, MP_AV_BYTES);
    sys_close((int)fd);
}
#endif

__attribute__((constructor)) static void a7iv_camid_ctor(void)
{
    i64 fd = sys_open(RESULT_PATH, F_NEW, 0600);
    if (fd < 0) return;
    out_fd = (int)fd;
    puts_("readcheck 1 level " RC_STR(LEVEL) "\neuid "); putnum(sys_geteuid()); puts_("\n");
#if LEVEL == 18
    level18();
#else
    level19();
#endif
    puts_("== done, bytes written before this line: "); putnum((i64)out_total); puts_("\n");
    if (out_fd >= 0) sys_close(out_fd);
    out_fd = -1;
}
