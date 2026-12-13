// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
/* Freestanding AArch64 PB (levels 36/37/38) helper for user3dlut_ap_a7iv_v1.
 * Follows the exact output protocol parsed by ct6_level1_run.py (levels 36/37/38)
 * with zero external shared-library dependencies (NEEDED=[]).
 *
 * Level 36: read-only check (all guards, seg0 sites, seg1 sites, and HAITA relocs in appFw.so)
 * Level 37: ordered apply (caves/stubs/tables/relocs first, runtime hooks LAST)
 * Level 38: ordered putback (reverse order: runtime hooks FIRST, tables/caves LAST)
 *
 * OFFLINE-EMULATED ONLY — NOT YET TESTED ON PHYSICAL HARDWARE.
 */
#include <stdint.h>

typedef uint8_t  u8;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t  i64;

#ifndef LEVEL
#error "Define LEVEL=36, 37, or 38"
#endif
#ifndef PB_H
#error "Define PB_H=\"expected_pb_user3dlut_ap_a7iv_v1.h\""
#endif

struct pb_site { u32 off; u8 len, kind, reloc; u8 stock[16], changed[16]; };

#include PB_H

#ifndef PB_MAX
#define PB_MAX 512
#endif
_Static_assert(PB_N_S0 >= 1 && PB_N_S0 <= PB_MAX, "PB_N_S0 out of range");

#define NR_openat   56
#define NR_close    57
#define NR_read     63
#define NR_write    64
#define NR_pread64  67
#define NR_pwrite64 68
#define NR_geteuid  175

#define O_RDONLY 0
#define O_WRONLY 1
#define O_RDWR   2
#define O_CREAT  0100
#define O_EXCL   0200
#define F_NEW    (O_WRONLY | O_CREAT | O_EXCL)

#ifndef TEST_ROOT
#define TEST_ROOT ""
#endif
#define RESULT_PATH TEST_ROOT "/tmp_wbshd/readcheck_result.txt"
#define TOTAL_CAP   (256 * 1024)

enum { PB_STOCK = 0, PB_TARGET = 1, PB_OTHER = 2, PB_UNREAD = 3 };

#if LEVEL == 36
#define PB_VERB "check (read-only)"
#define PB_STR_LVL "36"
#elif LEVEL == 37
#define PB_VERB "apply"
#define PB_STR_LVL "37"
#else
#define PB_VERB "put back"
#define PB_STR_LVL "38"
#endif

static i64 sc(i64 nr, i64 a0, i64 a1, i64 a2, i64 a3, i64 a4, i64 a5)
{
    register i64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0") = a0;
    register i64 x1 __asm__("x1") = a1;
    register i64 x2 __asm__("x2") = a2;
    register i64 x3 __asm__("x3") = a3;
    register i64 x4 __asm__("x4") = a4;
    register i64 x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}

static i64 sys_open(const char *p, int flags, int mode) { return sc(NR_openat, -100, (i64)p, flags, mode, 0, 0); }
static i64 sys_read(int fd, void *b, u64 n)            { return sc(NR_read, fd, (i64)b, (i64)n, 0, 0, 0); }
static i64 sys_write(int fd, const void *b, u64 n)     { return sc(NR_write, fd, (i64)b, (i64)n, 0, 0, 0); }
static i64 sys_close(int fd)                           { return sc(NR_close, fd, 0, 0, 0, 0, 0); }
static i64 sys_geteuid(void)                           { return sc(NR_geteuid, 0, 0, 0, 0, 0, 0); }

static int out_fd = -1;
static u64 out_total;

static u64 slen(const char *s) { u64 n = 0; while (s[n]) n++; return n; }

static void put(const void *b, u64 n)
{
    if (out_fd < 0 || out_total >= TOTAL_CAP) return;
    if (n > TOTAL_CAP - out_total) n = TOTAL_CAP - out_total;
    const u8 *p = (const u8 *)b;
    while (n) {
        i64 w = sys_write(out_fd, p, n);
        if (w <= 0) { out_fd = -1; return; }
        p += w;
        n -= (u64)w;
        out_total += (u64)w;
    }
}

static void puts_(const char *s) { put(s, slen(s)); }

static void putnum(i64 v)
{
    char t[24];
    int i = 23, neg = v < 0;
    u64 u = neg ? (u64)(-v) : (u64)v;
    t[i] = 0;
    do { t[--i] = (char)('0' + u % 10); u /= 10; } while (u);
    if (neg) t[--i] = '-';
    puts_(t + i);
}

static void puthex(const u8 *b, u64 n)
{
    static const char d[] = "0123456789abcdef";
    for (u64 i = 0; i < n; i++) {
        char c[2] = { d[b[i] >> 4], d[b[i] & 15] };
        put(c, 2);
    }
}

static void pb_x(u64 v)
{
    u8 be[8];
    int k = 0;
    for (int i = 0; i < 8; i++) be[i] = (u8)(v >> (8 * (7 - i)));
    while (k < 7 && !be[k]) k++;
    puts_("0x");
    puthex(be + k, (u64)(8 - k));
}

static int pb_eq(const u8 *a, const u8 *b, u64 n)
{
    for (u64 i = 0; i < n; i++) if (a[i] != b[i]) return 0;
    return 1;
}

static u64 ld64(const u8 *p)
{
    u64 v = 0;
    for (int i = 0; i < 8; i++) v |= ((u64)p[i]) << (8 * i);
    return v;
}

#if LEVEL != 36
static void st64(u8 *p, u64 v)
{
    for (int i = 0; i < 8; i++) p[i] = (u8)(v >> (8 * i));
}
#endif

static i64 pb_pm = -1;
static u64 pb_lo, pb_hi, pb_rw_lo, pb_rw_hi;

__attribute__((noinline)) static int pb_rd(u64 at, void *out, u64 n)
{
    return sc(NR_pread64, pb_pm, (i64)out, (i64)n, (i64)at, 0, 0) == (i64)n;
}

#if LEVEL != 36
__attribute__((noinline)) static int pb_wr(u64 at, const void *in, u64 n)
{
    return sc(NR_pwrite64, pb_pm, (i64)in, (i64)n, (i64)at, 0, 0) == (i64)n;
}

static void pb_sync_code(u64 at, u64 n)
{
    u64 p = at & ~63ull, e = (at + n + 63ull) & ~63ull;
    for (u64 a = p; a < e; a += 64ull) __asm__ volatile("dc cvau, %0" :: "r"(a) : "memory");
    __asm__ volatile("dsb ish" ::: "memory");
    for (u64 a = p; a < e; a += 64ull) __asm__ volatile("ic ivau, %0" :: "r"(a) : "memory");
    __asm__ volatile("dsb ish\nisb" ::: "memory");
}
#endif

static int pb_hex(const char **pp, u64 *out)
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

static void pb_parse_line(const char *s, u64 n, char *perms_out, int *got_rx)
{
    static const volatile char want[] = "/" PB_LIB;
    u64 w = sizeof want - 1, a, b, off;
    const char *p = s;
    char perms[8];
    if (!pb_hex(&p, &a) || *p++ != '-' || !pb_hex(&p, &b) || *p++ != ' ') return;
    for (int k = 0; k < 4; k++) { if (!*p) return; perms[k] = *p++; }
    perms[4] = 0;
    if (*p++ != ' ' || !pb_hex(&p, &off) || b <= a) return;

    int is_lib = (n >= w);
    if (is_lib) {
        for (u64 k = 0; k < w; k++) if (s[n - w + k] != want[k]) { is_lib = 0; break; }
    }
    if (is_lib) {
        if (off == 0 && !*got_rx) {
            pb_lo = a;
            pb_hi = b;
            for (int k = 0; k < 5; k++) perms_out[k] = perms[k];
            *got_rx = 1;
        } else if (*got_rx && perms[0] == 'r' && perms[1] == 'w') {
            if (!pb_rw_lo) pb_rw_lo = a;
            if (b > pb_rw_hi) pb_rw_hi = b;
        }
    } else if (*got_rx && pb_rw_hi && a == pb_rw_hi && perms[0] == 'r' && perms[1] == 'w' && off == 0) {
        pb_rw_hi = b; /* contiguous anonymous .bss following PT_LOAD[1] */
    }
}

__attribute__((noinline)) static int pb_maps(char *perms)
{
    static u8 buf[4096];
    static char line[512];
    u64 n = 0;
    int got_rx = 0, over = 0;
    pb_lo = pb_hi = pb_rw_lo = pb_rw_hi = 0;
    i64 fd = sys_open(TEST_ROOT "/proc/self/maps", O_RDONLY, 0);
    if (fd < 0) return 0;
    for (;;) {
        i64 r = sys_read((int)fd, buf, sizeof buf);
        if (r <= 0) break;
        for (i64 i = 0; i < r; i++) {
            char c = (char)buf[i];
            if (c != '\n') { if (n + 1 < sizeof line) line[n++] = c; else over = 1; continue; }
            line[n] = 0;
            if (!over) pb_parse_line(line, n, perms, &got_rx);
            n = 0;
            over = 0;
        }
    }
    if (n && !over) pb_parse_line(line, n, perms, &got_rx);
    sys_close((int)fd);
    return got_rx && pb_rw_hi > pb_rw_lo;
}

static int in_bounds(u32 off, u8 len)
{
    u64 end = pb_lo + (u64)off + (u64)len;
    if (off < PB_RX_END) return end <= pb_hi;
    return pb_lo + (u64)off >= pb_rw_lo && end <= pb_rw_hi;
}

static int pb_site(const struct pb_site *e)
{
    u8 got[16];
    puts_(e->off < PB_RX_END ? "  seg0 " : "  data ");
    puts_(e->kind ? "site " : "guard ");
    pb_x(e->off);
    puts_(" ");
    putnum(e->len);
    if (!in_bounds(e->off, e->len)) {
        puts_(" !! out of mapping\n");
        return PB_UNREAD;
    }
    if (e->len > 16 || !pb_rd(pb_lo + e->off, got, e->len)) {
        puts_(" !! not readable\n");
        return PB_UNREAD;
    }
    int st = PB_OTHER;
    if (e->reloc) {
        u64 cur = ld64(got);
        u64 s_ptr = pb_lo + ld64(e->stock);
        u64 t_ptr = pb_lo + ld64(e->changed);
        if (cur == s_ptr) st = PB_STOCK;
        else if (e->kind && cur == t_ptr) st = PB_TARGET;
    } else {
        if (pb_eq(got, e->stock, e->len)) st = PB_STOCK;
        else if (e->kind && pb_eq(got, e->changed, e->len)) st = PB_TARGET;
    }
    if (e->kind == 0) puts_(st == PB_STOCK ? " SAME " : " DIFFERS ");
    else puts_(st == PB_STOCK ? " STOCK " : st == PB_TARGET ? " TARGET " : " OTHER ");
    puthex(got, e->len);
    puts_("\n");
    return st;
}

#if LEVEL != 36
static int pb_put_site(const struct pb_site *e, int to_target, int undo)
{
    u8 bytes[16], back[16];
    u64 at = pb_lo + e->off;
    if (e->reloc) {
        u64 ptr = pb_lo + ld64(to_target ? e->changed : e->stock);
        st64(bytes, ptr);
    } else {
        const u8 *src = to_target ? e->changed : e->stock;
        for (u8 i = 0; i < e->len; i++) bytes[i] = src[i];
    }
    if (undo) { puts_(e->off < PB_RX_END ? "undo seg0 site " : "undo data site "); pb_x(e->off); }
    else { puts_(e->off < PB_RX_END ? "seg0 site " : "data site "); pb_x(e->off); }
    if (!pb_wr(at, bytes, e->len)) { puts_(" !! write failed\n"); return 0; }
    if (e->off < PB_RX_END) pb_sync_code(at, e->len);
    if (!pb_rd(at, back, e->len) || !pb_eq(back, bytes, e->len)) { puts_(" !! read-back mismatch\n"); return 0; }
    puts_(undo ? ": put back\n" : ": written and read back\n");
    return 1;
}
#endif

static void pb_run(void)
{
    static u8 st_s0[PB_MAX];
    int bad = 0;
    i64 n_stock = 0, n_target = 0;

    for (u64 i = 0; i < PB_N_S0; i++) {
        st_s0[i] = (u8)pb_site(&pb_s0[i]);
        if (st_s0[i] >= PB_OTHER) bad = 1;
        else if (pb_s0[i].kind) {
            if (st_s0[i] == PB_TARGET) n_target++;
            else n_stock++;
        }
    }

    puts_("sites: ");
    putnum(n_stock);
    puts_(" stock, ");
    putnum(n_target);
    puts_(" target");
    puts_(bad ? "; something is neither (see the lines above)\n" : "\n");

#if LEVEL == 36
    if (bad) puts_("== level 36 verdict: NOT READY: see the lines above\n");
    else if (!n_target) puts_("== level 36 verdict: READY: every guard is as in the file and every site holds the stock bytes\n");
    else if (!n_stock) puts_("== level 36 verdict: APPLIED: every site holds the design's bytes\n");
    else puts_("== level 36 verdict: PARTLY APPLIED: some sites hold the stock bytes, some the design's\n");
#else
    if (bad) {
        puts_("!! refused: a guard or a site is not as it must be; nothing is written\n");
        return;
    }
#if LEVEL == 37
    if (!n_stock) { puts_("NOTHING TO DO: every site already holds the target bytes (apply)\n"); return; }
#else
    if (!n_target) { puts_("NOTHING TO DO: every site already holds the target bytes (put back)\n"); return; }
#endif
    puts_("checks passed: every guard is as in the file, every site holds one of the two sets of bytes\n");
    static u8 done_s0[PB_MAX];
    int failed = 0;
#if LEVEL == 37
    for (u64 i = 0; i < PB_N_S0 && !failed; i++) {
        if (pb_s0[i].kind && st_s0[i] == PB_STOCK) {
            done_s0[i] = 1;
            failed = !pb_put_site(&pb_s0[i], 1, 0);
        }
    }
    if (!failed) { puts_("DONE: every site holds the target bytes (apply)\n"); return; }
#else
    for (u64 k = 0; k < PB_N_S0 && !failed; k++) {
        u64 i = PB_N_S0 - 1 - k;
        if (pb_s0[i].kind && st_s0[i] == PB_TARGET) {
            done_s0[i] = 1;
            failed = !pb_put_site(&pb_s0[i], 0, 0);
        }
    }
    if (!failed) { puts_("DONE: every site holds the target bytes (put back)\n"); return; }
#endif
    int undo_bad = 0;
#if LEVEL == 37
    for (u64 k = 0; k < PB_N_S0; k++) {
        u64 i = PB_N_S0 - 1 - k;
        if (done_s0[i]) undo_bad |= !pb_put_site(&pb_s0[i], 0, 1);
    }
#else
    for (u64 i = 0; i < PB_N_S0; i++) {
        if (done_s0[i]) undo_bad |= !pb_put_site(&pb_s0[i], 1, 1);
    }
#endif
    puts_(undo_bad
          ? "UNDO INCOMPLETE: main-processor memory may be partly changed; cold boot the camera (battery out) before anything else\n"
          : "NOT DONE: a step failed; every site this run touched was put back\n");
#endif
}

static void copy_proc(const char *path)
{
    static u8 buf[4096];
    puts_("== file ");
    puts_(path);
    puts_("\n");
    i64 fd = sys_open(path, O_RDONLY, 0);
    if (fd < 0) { puts_("!! open failed "); putnum(fd); puts_("\n"); return; }
    u64 got = 0;
    for (;;) {
        i64 r = sys_read((int)fd, buf, sizeof buf);
        if (r <= 0) break;
        put(buf, (u64)r);
        got += (u64)r;
        if (got >= 8192) break;
    }
    sys_close((int)fd);
    puts_("\n== end ");
    putnum((i64)got);
    puts_(" bytes\n");
}

static void run(void)
{
    char perms[8];
    i64 fd = sys_open(RESULT_PATH, F_NEW, 0600);
    if (fd < 0) return;
    out_fd = (int)fd;
    puts_("readcheck 1 level ");
    putnum(LEVEL);
    puts_("\neuid ");
    putnum(sys_geteuid());
    puts_("\n");
    copy_proc("/proc/version");
    puts_("== level " PB_STR_LVL ": " PB_VERB " the sites of " PB_DESIGN " in " PB_LIB "\n");
    if (!pb_maps(perms)) {
        puts_("!! " PB_LIB " is not in this process's list of mappings; nothing is written\n");
    } else {
        puts_(PB_LIB " mapped at ");
        pb_x(pb_lo);
        puts_("-");
        pb_x(pb_hi);
        puts_(" ");
        puts_(perms);
        puts_("\n");
        pb_pm = sys_open(TEST_ROOT "/proc/self/mem", LEVEL == 36 ? O_RDONLY : O_RDWR, 0);
        if (pb_pm < 0) {
            puts_("!! /proc/self/mem open failed ");
            putnum(pb_pm);
            puts_("; nothing is written\n");
        } else {
            pb_run();
            sys_close((int)pb_pm);
            pb_pm = -1;
        }
    }
    puts_("== done, bytes written before this line: ");
    putnum((i64)out_total);
    puts_("\n");
    if (out_fd >= 0) sys_close(out_fd);
    out_fd = -1;
}

__attribute__((constructor)) static void a7iv_user3dlut_ap_ctor(void) { run(); }
