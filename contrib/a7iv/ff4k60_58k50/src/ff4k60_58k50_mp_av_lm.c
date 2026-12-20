/*
 * ff4k60_58k50_mp_av_lm.c: freestanding AArch64 main-processor helper for A7 IV 6.02
 * av-cam.bin (/dev/mem at 0x401000000) + libmpr.so (/proc/self/mem + __clear_cache),
 * levels 19 (apply) / 20 (put back). Zero external shared-library dependencies.
 *
 * OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
 * 100% volatile RAM-only: ZERO flash, NAND, NVRAM, BKID 0x00030072, or Backup writes.
 */

#ifndef LEVEL
#define LEVEL 19
#endif
#if LEVEL != 19 && LEVEL != 20
#error "LEVEL must be 19 or 20"
#endif
#ifndef MP_H
#error "Define MP_H=\"expected_mp_og35k_mpr_av_a7iv_v1.h\""
#endif

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long u64;
typedef long i64;

struct mp_site  { u32 va; u16 len; u16 is_av; u32 off; };
struct mp_guard { u32 va; u16 len; u16 is_av; u32 off; };

#include MP_H

#ifndef TEST_ROOT
#define TEST_ROOT ""
#endif
#define RESULT_PATH TEST_ROOT "/tmp_wbshd/readcheck_result.txt"
#define MAPS_PATH   TEST_ROOT "/proc/self/maps"
#define MEM_PATH    TEST_ROOT "/proc/self/mem"
#define DEVMEM_PATH TEST_ROOT "/dev/mem"
#define TOTAL_CAP   (256 * 1024)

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

#define N_SITES  (sizeof mp_sites / sizeof mp_sites[0])
#define N_GUARDS (sizeof mp_guards / sizeof mp_guards[0])

#if LEVEL == 19
#define BLOB_FROM(s) (&old_blob[(s)->off])
#define BLOB_TO(s)   (&new_blob[(s)->off])
#define VERB         "apply"
#else
#define BLOB_FROM(s) (&new_blob[(s)->off])
#define BLOB_TO(s)   (&old_blob[(s)->off])
#define VERB         "put back"
#endif

static i64 sc(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f)
{
    register i64 x8 __asm__("x8") = n;
    register i64 x0 __asm__("x0") = a;
    register i64 x1 __asm__("x1") = b;
    register i64 x2 __asm__("x2") = c;
    register i64 x3 __asm__("x3") = d;
    register i64 x4 __asm__("x4") = e;
    register i64 x5 __asm__("x5") = f;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}

static i64 sys_open(const char *p, int flags, int mode) { return sc(NR_openat, AT_FDCWD, (i64)p, flags, mode, 0, 0); }
static i64 sys_read(int fd, void *b, u64 n)            { return sc(NR_read, fd, (i64)b, (i64)n, 0, 0, 0); }
static i64 sys_write(int fd, const void *b, u64 n)     { return sc(NR_write, fd, (i64)b, (i64)n, 0, 0, 0); }
static i64 sys_pread(int fd, void *b, u64 n, u64 off)  { return sc(NR_pread64, fd, (i64)b, (i64)n, (i64)off, 0, 0); }
static i64 sys_pwrite(int fd, const void *b, u64 n, u64 off) { return sc(NR_pwrite64, fd, (i64)b, (i64)n, (i64)off, 0, 0); }
static i64 sys_close(int fd)                           { return sc(NR_close, fd, 0, 0, 0, 0, 0); }
static i64 sys_geteuid(void)                           { return sc(NR_geteuid, 0, 0, 0, 0, 0, 0); }
static i64 sys_munmap(void *p, u64 len)                { return sc(NR_munmap, (i64)p, (i64)len, 0, 0, 0, 0); }
static i64 sys_mmap_rw(int fd, u64 len, u64 off)
{
    i64 r = sc(NR_mmap, 0, (i64)len, 3, 1, fd, (i64)off);
    return (r < 0 && r > -4096) ? -1 : r;
}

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
    do { buf[i++] = (char)('0' + (u % 10)); u /= 10; } while (u);
    while (i--) put_raw(&buf[i], 1);
}

static void puthex64(u64 v)
{
    static const char hx[] = "0123456789abcdef";
    char buf[16];
    int digits = (v > 0xffffffffULL) ? 16 : 8;
    for (int i = 0; i < digits; i++)
        buf[i] = hx[(v >> (4 * (digits - 1 - i))) & 0xf];
    puts_("0x");
    put_raw(buf, (u64)digits);
}

static int has_suffix(const char *s, u64 len, const char *suf)
{
    u64 sl = slen(suf);
    if (len < sl) return 0;
    for (u64 i = 0; i < sl; i++)
        if (s[len - sl + i] != suf[i]) return 0;
    return 1;
}

static int parse_maps_libmpr(u64 *out_lo, u64 *out_hi, char perms[8])
{
    i64 fd = sys_open(MAPS_PATH, F_RDONLY, 0);
    if (fd < 0) return -1;
    char buf[4096];
    u64 carry = 0;
    int found = 0;
    for (;;) {
        i64 n = sys_read((int)fd, buf + carry, sizeof(buf) - 1 - carry);
        if (n <= 0) break;
        u64 tot = carry + (u64)n;
        u64 pos = 0;
        for (u64 i = 0; i < tot; i++) {
            if (buf[i] != '\n') continue;
            const char *line = buf + pos;
            u64 llen = i - pos;
            pos = i + 1;
            if (!has_suffix(line, llen, "/libmpr.so")) continue;
            u64 lo = 0, hi = 0, k = 0;
            while (k < llen && line[k] != '-') {
                char c = line[k++];
                u64 d = (c >= '0' && c <= '9') ? (u64)(c - '0') :
                        (c >= 'a' && c <= 'f') ? (u64)(c - 'a' + 10) : 99;
                if (d > 15) { lo = 0; break; }
                lo = (lo << 4) | d;
            }
            if (k >= llen || line[k] != '-') continue;
            k++;
            while (k < llen && line[k] != ' ') {
                char c = line[k++];
                u64 d = (c >= '0' && c <= '9') ? (u64)(c - '0') :
                        (c >= 'a' && c <= 'f') ? (u64)(c - 'a' + 10) : 99;
                if (d > 15) { hi = 0; break; }
                hi = (hi << 4) | d;
            }
            while (k < llen && line[k] == ' ') k++;
            char pm[5] = {0, 0, 0, 0, 0};
            for (int p = 0; p < 4 && k < llen; p++) pm[p] = line[k++];
            if (pm[0] == 'r' && pm[2] == 'x' && lo && hi > lo) {
                *out_lo = lo;
                *out_hi = hi;
                for (int p = 0; p < 5; p++) perms[p] = pm[p];
                found = 1;
                break;
            }
        }
        if (found) break;
        carry = tot - pos;
        if (carry >= sizeof(buf) - 64) carry = 0;
        for (u64 j = 0; j < carry; j++) buf[j] = buf[pos + j];
    }
    sys_close((int)fd);
    return found ? 0 : -1;
}

static void flush_icache_range(u64 start, u64 len)
{
    for (u64 a = start & ~63ULL; a < start + len; a += 64ULL)
        __asm__ volatile("dc cvau, %0" :: "r"(a) : "memory");
    __asm__ volatile("dsb ish" ::: "memory");
    for (u64 a = start & ~63ULL; a < start + len; a += 64ULL)
        __asm__ volatile("ic ivau, %0" :: "r"(a) : "memory");
    __asm__ volatile("dsb ish\n\tisb" ::: "memory");
}

static int mp_read(int mem_fd, u8 *av_map, u64 mpr_lo, u64 mpr_hi,
                   u16 is_av, u32 va, u16 len, u8 *dst)
{
    if (is_av) {
        if ((u64)va + len > AV_SPAN) return -1;
        for (u16 j = 0; j < len; j++) dst[j] = av_map[va + j];
        return 0;
    }
    if (mpr_lo + va + len > mpr_hi) return -1;
    i64 r = sys_pread(mem_fd, dst, len, mpr_lo + va);
    return (r == (i64)len) ? 0 : -1;
}

static int mp_write(int mem_fd, u8 *av_map, u64 mpr_lo, u64 mpr_hi,
                    u16 is_av, u32 va, u16 len, const u8 *src)
{
    if (is_av) {
        if ((u64)va + len > AV_SPAN) return -1;
        for (u16 j = 0; j < len; j++) av_map[va + j] = src[j];
        return 0;
    }
    if (mpr_lo + va + len > mpr_hi) return -1;
    i64 w = sys_pwrite(mem_fd, src, len, mpr_lo + va);
    if (w != (i64)len) return -1;
    flush_icache_range(mpr_lo + va, len);
    return 0;
}

static int site_state(int mem_fd, u8 *av_map, u64 mpr_lo, u64 mpr_hi, const struct mp_site *s)
{
    u8 cur[256];
    if (s->len > sizeof(cur)) return 3;
    if (mp_read(mem_fd, av_map, mpr_lo, mpr_hi, s->is_av, s->va, s->len, cur) < 0) return 3;
    const u8 *from_b = BLOB_FROM(s), *to_b = BLOB_TO(s);
    int from = 1, to = 1;
    for (u16 j = 0; j < s->len; j++) {
        if (cur[j] != from_b[j]) from = 0;
        if (cur[j] != to_b[j]) to = 0;
    }
    return to ? 1 : from ? 0 : 2;
}

static void level1920(void)
{
    static u8 done[N_SITES];
    u64 mpr_lo = 0, mpr_hi = 0;
    char mpr_perms[8] = {0};

    puts_("== level "); putnum(LEVEL); puts_(": " VERB " the main-processor sites of " MP_DESIGN "\n");
    if (parse_maps_libmpr(&mpr_lo, &mpr_hi, mpr_perms) < 0) {
        puts_("!! libmpr.so executable mapping not found; nothing is written\n");
        return;
    }
    u32 n_av = 0, n_lm = 0;
    for (u64 i = 0; i < N_SITES; i++) {
        if (mp_sites[i].is_av) n_av++; else n_lm++;
    }
    puts_("av-cam.bin at physical "); puthex64(AV_PHYS);
    puts_(", "); putnum(n_av);
    puts_(" entries; libmpr.so mapped at "); puthex64(mpr_lo);
    puts_("-"); puthex64(mpr_hi); puts_(" "); puts_(mpr_perms);
    puts_(", "); putnum(n_lm); puts_(" entries\n");

    i64 mem_fd = sys_open(MEM_PATH, F_RDWR, 0);
    if (mem_fd < 0) {
        puts_("!! /proc/self/mem open failed; nothing is written\n");
        return;
    }
    i64 devmem_fd = sys_open(DEVMEM_PATH, F_RDWR, 0);
    if (devmem_fd < 0) {
        puts_("!! /dev/mem open failed; nothing is written\n");
        sys_close((int)mem_fd);
        return;
    }
    i64 av_map_raw = sys_mmap_rw((int)devmem_fd, AV_SPAN, AV_PHYS);
    if (av_map_raw == -1) {
        puts_("!! /dev/mem mmap for av-cam.bin failed; nothing is written\n");
        sys_close((int)devmem_fd);
        sys_close((int)mem_fd);
        return;
    }
    u8 *av_map = (u8 *)av_map_raw;

    for (u64 k = 0; k < N_GUARDS; k++) {
        const struct mp_guard *g = &mp_guards[k];
        u8 cur[256];
        if (g->len > sizeof(cur) || mp_read((int)mem_fd, av_map, mpr_lo, mpr_hi, g->is_av, g->va, g->len, cur) < 0) {
            puts_(g->is_av ? "!! av guard " : "!! lm guard "); puthex64(g->va);
            puts_(" could not be read; nothing is written\n");
            goto out;
        }
        const u8 *exp = &guard_blob[g->off];
        for (u16 j = 0; j < g->len; j++) {
            if (cur[j] != exp[j]) {
                puts_(g->is_av ? "!! av guard " : "!! lm guard "); puthex64(g->va);
                puts_(" is not as in the file; nothing is written\n");
                goto out;
            }
        }
    }
    puts_("checks passed: every guard is as in the file, "); putnum(N_GUARDS); puts_(" guards verified\n");

    u32 todo = 0;
    for (u64 i = 0; i < N_SITES; i++) {
        const struct mp_site *s = &mp_sites[i];
        puts_(s->is_av ? "av site " : "lm site "); puthex64(s->va); puts_(": ");
        int st = site_state((int)mem_fd, av_map, mpr_lo, mpr_hi, s);
        if (st == 3) { puts_("!! read failed; nothing is written\n"); goto out; }
        if (st == 0) { puts_("as expected\n"); todo++; }
        else if (st == 1) puts_("already holds the target bytes\n");
        else { puts_("!! holds neither set of bytes; nothing is written\n"); goto out; }
    }
    if (!todo) { puts_("NOTHING TO DO: every site already holds the target bytes\n"); goto out; }

    int failed = 0;
    for (u64 k = 0; k < N_SITES && !failed; k++) {
        u64 i = (LEVEL == 19) ? k : (N_SITES - 1 - k);
        const struct mp_site *s = &mp_sites[i];
        int st = site_state((int)mem_fd, av_map, mpr_lo, mpr_hi, s);
        if (st == 1) continue;
        puts_(s->is_av ? "av site " : "lm site "); puthex64(s->va); puts_(": ");
        if (st != 0) { puts_("!! unexpected change before write\n"); failed = 1; break; }
        done[i] = 1;
        if (mp_write((int)mem_fd, av_map, mpr_lo, mpr_hi, s->is_av, s->va, s->len, BLOB_TO(s)) < 0) {
            puts_("!! write failed\n"); failed = 1; break;
        }
        if (site_state((int)mem_fd, av_map, mpr_lo, mpr_hi, s) != 1) {
            puts_("!! not as written on read-back\n"); failed = 1; break;
        }
        puts_("written and read back\n");
    }
    if (!failed) {
        for (u64 i = 0; i < N_SITES; i++) {
            if (site_state((int)mem_fd, av_map, mpr_lo, mpr_hi, &mp_sites[i]) != 1) {
                puts_(mp_sites[i].is_av ? "av site " : "lm site ");
                puthex64(mp_sites[i].va); puts_("!! mismatch after pass 2\n");
                failed = 1;
            }
        }
    }
    if (!failed) { puts_("DONE: every site holds the target bytes (" VERB ")\n"); goto out; }

    int left = 0;
    for (u64 k = 0; k < N_SITES; k++) {
        u64 i = (LEVEL == 19) ? (N_SITES - 1 - k) : k;
        const struct mp_site *s = &mp_sites[i];
        if (!done[i]) continue;
        puts_(s->is_av ? "undo av site " : "undo lm site "); puthex64(s->va);
        if (mp_write((int)mem_fd, av_map, mpr_lo, mpr_hi, s->is_av, s->va, s->len, BLOB_FROM(s)) < 0 ||
            site_state((int)mem_fd, av_map, mpr_lo, mpr_hi, s) != 0) {
            puts_(": !! NOT PUT BACK\n"); left++;
        } else {
            puts_(": put back\n");
        }
    }
    puts_(left ? "!! UNDO INCOMPLETE. Cold boot the camera before anything else.\n"
               : "NOT DONE: a step failed; every site this run touched was put back\n");
out:
    sys_munmap((void *)av_map, AV_SPAN);
    sys_close((int)devmem_fd);
    sys_close((int)mem_fd);
    puts_("buffer released\n");
}

__attribute__((constructor)) static void ff4k60_58k50_mp_av_lm_ctor(void)
{
    i64 fd = sys_open(RESULT_PATH, F_NEW, 0600);
    if (fd < 0) return;
    out_fd = (int)fd;
    out_total = 0;
    puts_("readcheck 1 level "); putnum(LEVEL);
    puts_("\neuid "); putnum(sys_geteuid()); puts_("\n");
    level1920();
    puts_("== done, bytes written before this line: "); putnum((i64)out_total); puts_("\n");
    if (out_fd >= 0) sys_close(out_fd);
    out_fd = -1;
}
