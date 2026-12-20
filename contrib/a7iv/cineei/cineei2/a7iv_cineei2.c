// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
/*
 * A7 IV (ILCE-7M4) 6.02 Cine EI / Cine EI Quick / Base ISO (800/2500) / Exposure Index,
 * volatile RAM only.
 * OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
 *
 * Output protocol matches ct6_level1_run.py (LEVEL 36 = check, 37 = apply, 38 = put back),
 * written once to /tmp_wbshd/readcheck_result.txt (O_CREAT|O_EXCL).
 */
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef long long i64;

#include "expected_ci_cineei2_a7iv_v1.h"

#ifndef LEVEL
#define LEVEL 36
#endif
#ifndef TEST_ROOT
#define TEST_ROOT ""
#endif
#define RESULT_PATH TEST_ROOT "/tmp_wbshd/readcheck_result.txt"
#define MAPS_PATH TEST_ROOT "/proc/self/maps"
#define MEM_PATH TEST_ROOT "/proc/self/mem"

#define NR_openat 56
#define NR_close 57
#define NR_read 63
#define NR_write 64
#define NR_pread64 67
#define NR_pwrite64 68
#define NR_geteuid 175
#define AT_FDCWD (-100)
#define O_RDONLY_ 0
#define O_RDWR_ 2
#define O_NEW_ (1 | 0x40 | 0x80)

#if LEVEL == 36
#define CI_VERB "check (read-only)"
#elif LEVEL == 37
#define CI_VERB "apply"
#else
#define CI_VERB "put back"
#endif

#define UNDO_MAGIC 0x32454943u /* "CIE2" */
#define UNDO_VERSION 1u
#define MASK_CTR_BYTES ((CI_NCTR + 7u) / 8u)
#define MASK_FLAG_BYTES ((CI_NFLAG + 7u) / 8u)
#define UNDO_MASK_AT 32u
#define UNDO_FLAG_AT (UNDO_MASK_AT + ((MASK_CTR_BYTES + 15u) / 16u) * 16u)
#define UNDO_BYTES (UNDO_FLAG_AT + ((MASK_FLAG_BYTES + 15u) / 16u) * 16u)

_Static_assert(UNDO_BYTES <= CI_UNDO_SIZE, "undo record does not fit its area");
_Static_assert(CI_CAVE_SIZE % 16u == 0u, "code area is written in 16-byte units");
_Static_assert(CI_JMAX >= CI_CAVE_SIZE / 16u + CI_NPRED + CI_NUI + CI_NCTR + CI_NFLAG + UNDO_BYTES / 16u + CI_NHOOK + 4u, "journal too small");

__attribute__((noinline)) static i64 sc(i64 nr, i64 a0, i64 a1, i64 a2, i64 a3, i64 a4, i64 a5)
{
    register i64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0") = a0;
    register i64 x1 __asm__("x1") = a1;
    register i64 x2 __asm__("x2") = a2;
    register i64 x3 __asm__("x3") = a3;
    register i64 x4 __asm__("x4") = a4;
    register i64 x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
    return x0;
}

static char ob[2048];
static u32 on;
static i64 ofd = -1;
static u64 out_total;
static u32 nproblems;

static void ofl(void)
{
    u32 d = 0;
    while (ofd >= 0 && d < on) {
        i64 w = sc(NR_write, ofd, (i64)(ob + d), (i64)(on - d), 0, 0, 0);
        if (w <= 0) break;
        d += (u32)w;
    }
    out_total += d;
    on = 0;
}
static void pc(char c) { if (on >= sizeof ob) ofl(); ob[on++] = c; }
static void ps(const char *s) { while (*s) pc(*s++); }
static void pd(u64 v)
{
    char t[24];
    int n = 0;
    if (!v) { pc('0'); return; }
    while (v && n < 24) { t[n++] = (char)('0' + v % 10u); v /= 10u; }
    while (n) pc(t[--n]);
}
static void px(u64 v)
{
    static const char h[] = "0123456789abcdef";
    int s = 60, started = 0;
    ps("0x");
    for (; s >= 0; s -= 4) {
        u32 nib = (u32)((v >> s) & 15u);
        if (nib || started || s == 0) { pc(h[nib]); started = 1; }
    }
}
static void phex(const u8 *b, u32 n)
{
    static const char h[] = "0123456789abcdef";
    for (u32 i = 0; i < n; i++) { pc(h[b[i] >> 4]); pc(h[b[i] & 15]); }
}
static void prob(const char *what, u64 at, const char *why)
{
    if (nproblems < 40u) { ps("!! "); ps(what); if (at) { px(at); pc(' '); } ps(why); pc('\n'); }
    nproblems++;
}

static int eq(const void *a, const void *b, u32 n)
{
    const u8 *p = (const u8 *)a, *q = (const u8 *)b;
    for (u32 i = 0; i < n; i++) if (p[i] != q[i]) return 0;
    return 1;
}
static int is_zero(const void *a, u32 n)
{
    const u8 *p = (const u8 *)a;
    for (u32 i = 0; i < n; i++) if (p[i] != 0) return 0;
    return 1;
}
static u32 ld32(const u8 *p)
{
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}
#if LEVEL != 36
static void st32(u8 *p, u32 v)
{
    p[0] = (u8)v; p[1] = (u8)(v >> 8); p[2] = (u8)(v >> 16); p[3] = (u8)(v >> 24);
}
static void cp(void *dst, const void *src, u32 n)
{
    u8 *d = (u8 *)dst;
    const u8 *s = (const u8 *)src;
    for (u32 i = 0; i < n; i++) d[i] = s[i];
}
static void sync_code(u64 at, u32 n)
{
    u64 p = at & ~63ull, e = (at + n + 63ull) & ~63ull;
    for (u64 a = p; a < e; a += 64ull) __asm__ volatile("dc cvau, %0" :: "r"(a) : "memory");
    __asm__ volatile("dsb ish" ::: "memory");
    for (u64 a = p; a < e; a += 64ull) __asm__ volatile("ic ivau, %0" :: "r"(a) : "memory");
    __asm__ volatile("dsb ish\nisb" ::: "memory");
}
#endif
static u32 undo_sum(const u8 *b)
{
    u32 h = 0x811c9dc5u;
    for (u32 i = 0; i < UNDO_BYTES; i++) {
        if (i >= 28u && i < 32u) continue;
        h ^= b[i];
        h *= 0x01000193u;
    }
    return h;
}

static i64 memfd = -1;
static u64 lo, hi;

static int rd(u64 at, void *dst, u32 n)
{
    u8 *p = (u8 *)dst;
    u32 d = 0;
    while (d < n) {
        i64 r = sc(NR_pread64, memfd, (i64)(p + d), (i64)(n - d), (i64)(at + d), 0, 0);
        if (r <= 0) return 0;
        d += (u32)r;
    }
    return 1;
}
#if LEVEL != 36
static int wr(u64 at, const void *src, u32 n)
{
    const u8 *p = (const u8 *)src;
    u32 d = 0;
    while (d < n) {
        i64 w = sc(NR_pwrite64, memfd, (i64)(p + d), (i64)(n - d), (i64)(at + d), 0, 0);
        if (w <= 0) return 0;
        d += (u32)w;
    }
    return 1;
}
#endif

static int find_base(void)
{
    i64 fd = sc(NR_openat, AT_FDCWD, (i64)MAPS_PATH, O_RDONLY_, 0, 0, 0);
    char chunk[1024], line[320];
    u32 ll = 0, found = 0;
    i64 got;
    if (fd < 0) return 0;
    while ((got = sc(NR_read, fd, (i64)chunk, sizeof chunk, 0, 0, 0)) > 0) {
        for (i64 k = 0; k < got; k++) {
            char c = chunk[k];
            if (c != '\n') {
                if (ll < sizeof line - 1) line[ll++] = c;
                continue;
            }
            line[ll] = 0;
            if (ll > 9 && line[ll - 9] == '/' && line[ll - 8] == 'a' && line[ll - 7] == 'p' && line[ll - 6] == 'p' &&
                line[ll - 5] == 'F' && line[ll - 4] == 'w' && line[ll - 3] == '.' && line[ll - 2] == 's' && line[ll - 1] == 'o') {
                u32 p = 0;
                u64 start = 0, end = 0;
                int ok = 1;
                while (p < ll && line[p] != '-') {
                    char h = line[p];
                    u32 v = (h >= '0' && h <= '9') ? (u32)(h - '0') : (h >= 'a' && h <= 'f') ? (u32)(h - 'a' + 10) : 99u;
                    if (v == 99u) { ok = 0; break; }
                    start = (start << 4) | v;
                    p++;
                }
                if (ok && p < ll && line[p] == '-') p++; else ok = 0;
                while (ok && p < ll && line[p] != ' ') {
                    char h = line[p];
                    u32 v = (h >= '0' && h <= '9') ? (u32)(h - '0') : (h >= 'a' && h <= 'f') ? (u32)(h - 'a' + 10) : 99u;
                    if (v == 99u) { ok = 0; break; }
                    end = (end << 4) | v;
                    p++;
                }
                while (ok && p < ll && line[p] != ' ') p++;
                if (ok && p + 5 < ll && line[p + 1] == 'r' && line[p + 2] == '-' && line[p + 3] == 'x' && line[p + 4] == 'p') {
                    u64 off = 0;
                    u32 q = p + 6;
                    while (q < ll && line[q] != ' ') {
                        char h = line[q];
                        u32 v = (h >= '0' && h <= '9') ? (u32)(h - '0') : (h >= 'a' && h <= 'f') ? (u32)(h - 'a' + 10) : 99u;
                        if (v == 99u) { off = 1; break; }
                        off = (off << 4) | v;
                        q++;
                    }
                    if (off == 0 && end > start) { lo = start; hi = end; found++; }
                }
            }
            ll = 0;
        }
    }
    sc(NR_close, fd, 0, 0, 0, 0, 0);
    return found == 1;
}

#if LEVEL != 36
struct jent { u64 at; u32 n; u8 old[16]; };
static struct jent jr[CI_JMAX];
static u32 nj;

static int put_abs(const char *what, u64 at, const void *nw, u32 n)
{
    u8 old[16], back[16];
    if (n == 0 || n > 16 || nj >= CI_JMAX) { prob(what, at, "journal full or bad length"); return 0; }
    if (!rd(at, old, n)) { prob(what, at, "cannot read before writing"); return 0; }
    if (eq(old, nw, n)) return 1;
    jr[nj].at = at; jr[nj].n = n; cp(jr[nj].old, old, n); nj++;
    if (!wr(at, nw, n)) { prob(what, at, "write failed"); return 0; }
    if (at >= lo && at - lo < CI_RX_END) sync_code(at, n);
    if (!rd(at, back, n) || !eq(back, nw, n)) { prob(what, at, "write did not show in read-back"); return 0; }
    return 1;
}

static int put(const char *what, u64 off, const void *nw, u32 n)
{
    return put_abs(what, lo + off, nw, n);
}

static int step_counter(u64 off, u32 id, int delta, u32 *before, int *did)
{
    u8 b[4], nw[4], back[4];
    u64 at = lo + off;
    u32 cur;
    *did = 0;
    if (!rd(at, b, 4)) { prob("counter ", id, "cannot read"); return 0; }
    cur = ld32(b);
    if (cur != *before) { prob("counter ", id, "changed while we ran"); return 0; }
    if (delta < 0) {
        if (cur == 0) return 1;
        if (cur > CI_CTR_MAX_OLD) { prob("counter ", id, "out of range"); return 0; }
    }
    if (nj >= CI_JMAX) { prob("counter ", id, "journal full"); return 0; }
    st32(nw, (u32)((int)cur + delta));
    jr[nj].at = at; jr[nj].n = 4; cp(jr[nj].old, b, 4); nj++;
    if (!wr(at, nw, 4) || !rd(at, back, 4) || !eq(back, nw, 4)) { prob("counter ", id, "write did not stick"); return 0; }
    *did = 1;
    return 1;
}

static int step_flag(u64 off, u8 to, u8 *before, int *did)
{
    u8 cur, back;
    u64 at = lo + off;
    *did = 0;
    if (!rd(at, &cur, 1)) { prob("cell byte ", off, "cannot read"); return 0; }
    if (cur != *before) { prob("cell byte ", off, "changed while we ran"); return 0; }
    if (cur == to) return 1;
    if (cur > 1) { prob("cell byte ", off, "neither 0 nor 1"); return 0; }
    if (nj >= CI_JMAX) { prob("cell byte ", off, "journal full"); return 0; }
    jr[nj].at = at; jr[nj].n = 1; jr[nj].old[0] = cur; nj++;
    if (!wr(at, &to, 1) || !rd(at, &back, 1) || back != to) { prob("cell byte ", off, "write did not stick"); return 0; }
    *did = 1;
    return 1;
}

static int rollback(void)
{
    u8 back[16];
    int ok = 1;
    u32 undone = 0;
    for (u32 k = nj; k > 0; k--) {
        struct jent *e = &jr[k - 1];
        if (!wr(e->at, e->old, e->n)) {
            prob("undo at ", e->at, "put back failed");
            ok = 0;
            continue;
        }
        if (e->at >= lo && e->at - lo < CI_RX_END) sync_code(e->at, e->n);
        if (!rd(e->at, back, e->n) || !eq(back, e->old, e->n)) {
            prob("undo at ", e->at, "put back failed");
            ok = 0;
        } else {
            undone++;
        }
    }
    ps("rollback: "); pd(undone); ps("/"); pd(nj); ps(ok ? " entries put back and read back\n" : " entries put back (SOME FAILED)\n");
    return ok;
}
#endif

enum { G_STOCK, G_TARGET, G_MIXED, G_OTHER };
static const char *gname[4] = { "STOCK", "TARGET", "MIXED", "OTHER" };

static int grp(u32 s, u32 t, u32 o)
{
    if (o) return G_OTHER;
    if (t == 0) return G_STOCK;
    if (s == 0) return G_TARGET;
    return G_MIXED;
}

static int g_cave, g_hooks, g_ui, g_preds, undo_kind;
static u32 n_cave_t, n_hooks_t, n_ui_t, n_preds_t;
static u32 guards_bad, ctr_other, ctr_lowerable, flags_other, flag_zero;
static u32 ctr_old[CI_NCTR];
static u8 ctr_kind[CI_NCTR];
static u8 flag_val[CI_NFLAG];
static u8 undo_buf[CI_UNDO_SIZE];
static u32 ram_log, ram_base_iso, pu_val, pu_ok;
static u64 pu_ptr;

static void survey(void)
{
    u8 b[16];
    u32 s, t, o;
    guards_bad = 0;
    for (u32 i = 0; i < CI_NGUARD; i++) {
        ps("  seg0 guard "); px(ci_guards[i].va); pc(' '); pd(ci_guards[i].n); pc(' ');
        if (!rd(lo + ci_guards[i].va, b, ci_guards[i].n) || !eq(b, ci_guards[i].bytes, ci_guards[i].n)) {
            ps("DIFFERS \n");
            prob("guard ", ci_guards[i].va, "differs from the firmware file");
            guards_bad++;
        } else {
            ps("SAME "); phex(b, ci_guards[i].n); pc('\n');
        }
    }
    s = t = o = 0;
    for (u32 u = 0; u < CI_CAVE_SIZE / 16u; u++) {
        u32 off = 16u * u;
        if (!rd(lo + CI_CAVE_VA + off, b, 16)) { o++; continue; }
        if (eq(b, ci_cave_stock + off, 16)) s++;
        else if (eq(b, ci_cave_patch + off, 16)) t++;
        else o++;
    }
    n_cave_t = t;
    g_cave = grp(s, t, o);
    s = t = o = 0;
    for (u32 i = 0; i < CI_NHOOK; i++) {
        u32 w = 0;
        ps("  seg0 site "); px(ci_hooks[i].va); ps(" 4 ");
        if (!rd(lo + ci_hooks[i].va, b, 4)) { ps("OTHER \n"); o++; continue; }
        w = ld32(b);
        if (w == ci_hooks[i].old_w) { ps("STOCK "); phex(b, 4); pc('\n'); s++; }
        else if (w == ci_hooks[i].nw) { ps("TARGET "); phex(b, 4); pc('\n'); t++; }
        else { ps("OTHER "); phex(b, 4); pc('\n'); o++; }
    }
    n_hooks_t = t;
    g_hooks = grp(s, t, o);
    s = t = o = 0;
    for (u32 i = 0; i < CI_NUI; i++) {
        if (!rd(lo + ci_ui[i].va, b, 1)) { o++; continue; }
        if (b[0] == ci_ui[i].old_v) s++;
        else if (b[0] == ci_ui[i].nw) t++;
        else o++;
    }
    n_ui_t = t;
    g_ui = grp(s, t, o);
    s = t = o = 0;
    for (u32 i = 0; i < CI_NPRED; i++) {
        u8 q[8];
        u64 v = 0;
        if (!rd(lo + ci_preds[i].va, q, 8)) { o++; continue; }
        v = (u64)ld32(q) | ((u64)ld32(q + 4) << 32);
        if (v == lo + ci_preds[i].old_off) s++;
        else if (v == lo + ci_preds[i].nw_off) t++;
        else o++;
    }
    n_preds_t = t;
    g_preds = grp(s, t, o);
    ctr_other = ctr_lowerable = 0;
    for (u32 i = 0; i < CI_NCTR; i++) {
        if (!rd(lo + ci_ctrs[i].va, b, 4)) { ctr_old[i] = 0xFFFFFFFFu; ctr_kind[i] = 2; ctr_other++; continue; }
        ctr_old[i] = ld32(b);
        ctr_kind[i] = ctr_old[i] == 0 ? 0 : (ctr_old[i] <= CI_CTR_MAX_OLD ? 1 : 2);
        if (ctr_kind[i] == 2) ctr_other++;
        if (ctr_kind[i] == 1) ctr_lowerable++;
    }
    flags_other = flag_zero = 0;
    for (u32 k = 0; k < CI_NSPAN; k++) {
        u8 sp[32];
        if (ci_spans[k].len > sizeof sp || !rd(lo + ci_spans[k].va, sp, ci_spans[k].len)) {
            for (u32 j = 0; j < ci_spans[k].len; j++) flag_val[ci_spans[k].bit_base + j] = 0xFF;
            flags_other += ci_spans[k].len;
            continue;
        }
        for (u32 j = 0; j < ci_spans[k].len; j++) {
            flag_val[ci_spans[k].bit_base + j] = sp[j];
            if (sp[j] > 1) flags_other++;
            if (sp[j] == CI_FLAG_STOCK) flag_zero++;
        }
    }
    if (!rd(lo + CI_UNDO_VA, undo_buf, CI_UNDO_SIZE)) undo_kind = 2;
    else if (is_zero(undo_buf, CI_UNDO_SIZE)) undo_kind = 0;
    else if (ld32(undo_buf) == UNDO_MAGIC && ld32(undo_buf + 4) == UNDO_VERSION && ld32(undo_buf + 8) == 1u &&
             ld32(undo_buf + 16) == CI_NCTR && ld32(undo_buf + 20) == CI_NFLAG &&
             ld32(undo_buf + 28) == undo_sum(undo_buf) && is_zero(undo_buf + UNDO_BYTES, CI_UNDO_SIZE - UNDO_BYTES))
        undo_kind = 1;
    else undo_kind = 2;
    ram_log = ram_base_iso = 0;
    if (rd(lo + CI_RAM_LOG_VA, b, 4)) ram_log = ld32(b);
    if (rd(lo + CI_RAM_BASE_ISO_VA, b, 4)) ram_base_iso = ld32(b);
    pu_ptr = 0; pu_val = 0; pu_ok = 0;
    {
        u8 q[8];
        if (rd(lo + CI_PU_PTR_VA, q, 8)) {
            pu_ptr = (u64)ld32(q) | ((u64)ld32(q + 4) << 32);
            if (pu_ptr && rd(pu_ptr, b, 4)) { pu_val = ld32(b); pu_ok = 1; }
        }
    }
}

static void report(void)
{
    ps("cave "); ps(gname[g_cave]); ps(" ("); pd(n_cave_t); ps("/"); pd(CI_CAVE_SIZE / 16u); ps(" units at target)\n");
    ps("hooks "); ps(gname[g_hooks]); ps(" ("); pd(n_hooks_t); ps("/"); pd(CI_NHOOK); ps(" at target)\n");
    ps("menu bytes "); ps(gname[g_ui]); ps(" ("); pd(n_ui_t); ps("/"); pd(CI_NUI); ps(" at target)\n");
    ps("predicates "); ps(gname[g_preds]); ps(" ("); pd(n_preds_t); ps("/"); pd(CI_NPRED); ps(" at target)\n");
    ps("counters: "); pd(ctr_lowerable); ps(" can be lowered (1.."); pd(CI_CTR_MAX_OLD); ps("), "); pd(CI_NCTR - ctr_lowerable - ctr_other); ps(" are 0, "); pd(ctr_other); ps(" are none of these\n");
    ps("cell bytes: "); pd(flag_zero); ps(" of "); pd(CI_NFLAG); ps(" are 1 (greyed, to be cleared), "); pd(flags_other); ps(" are neither 0 nor 1\n");
    ps("undo area: "); ps(undo_kind == 0 ? "empty" : undo_kind == 1 ? "a valid record" : "NOT EMPTY AND NOT A VALID RECORD"); pc('\n');
    ps("guards: "); pd(guards_bad); ps(" of "); pd(CI_NGUARD); ps(" differ\n");
    ps("live: Log Shooting word "); pd(ram_log); ps(", Base ISO word "); pd(ram_base_iso); ps(", persistent unit "); if (pu_ok) pd(pu_val); else ps("not readable"); pc('\n');
}

static int all_stock(void) { return g_cave == G_STOCK && g_hooks == G_STOCK && g_ui == G_STOCK && g_preds == G_STOCK; }
__attribute__((unused)) static int all_target(void) { return g_cave == G_TARGET && g_hooks == G_TARGET && g_ui == G_TARGET && g_preds == G_TARGET; }
static int any_other(void) { return g_cave == G_OTHER || g_hooks == G_OTHER || g_ui == G_OTHER || g_preds == G_OTHER || undo_kind == 2 || guards_bad || ctr_other || flags_other; }

#if LEVEL != 36
static u32 ctr_prev[CI_NCTR];
static u8 flag_prev[CI_NFLAG];
static void remember(void)
{
    for (u32 i = 0; i < CI_NCTR; i++) ctr_prev[i] = ctr_old[i];
    for (u32 i = 0; i < CI_NFLAG; i++) flag_prev[i] = flag_val[i];
}
#endif

#if LEVEL == 37
static u8 ctr_mask[MASK_CTR_BYTES], flag_mask[MASK_FLAG_BYTES];

static void make_undo(u8 *rec)
{
    for (u32 i = 0; i < CI_UNDO_SIZE; i++) rec[i] = 0;
    st32(rec, UNDO_MAGIC);
    st32(rec + 4, UNDO_VERSION);
    st32(rec + 8, 1u);
    st32(rec + 12, ram_log);
    st32(rec + 16, CI_NCTR);
    st32(rec + 20, CI_NFLAG);
    for (u32 i = 0; i < MASK_CTR_BYTES; i++) rec[UNDO_MASK_AT + i] = ctr_mask[i];
    for (u32 i = 0; i < MASK_FLAG_BYTES; i++) rec[UNDO_FLAG_AT + i] = flag_mask[i];
    st32(rec + 28, undo_sum(rec));
}

static int write_undo(const u8 *rec)
{
    for (u32 u = 1; u < UNDO_BYTES / 16u; u++)
        if (!put("undo unit ", CI_UNDO_VA + 16u * u, rec + 16u * u, 16)) return 0;
    return put("undo unit ", CI_UNDO_VA, rec, 16);
}

static int apply_all(void)
{
    u8 rec[CI_UNDO_SIZE];
    for (u32 u = 0; u < CI_CAVE_SIZE / 16u; u++) {
        if (!put("cave unit ", CI_CAVE_VA + 16u * u, ci_cave_patch + 16u * u, 16)) return 0;
        ps("seg0 site "); px(CI_CAVE_VA + 16u * u); ps(": written and read back\n");
    }
    for (u32 i = 0; i < CI_NPRED; i++) {
        u8 q[8];
        u64 v = lo + ci_preds[i].nw_off;
        st32(q, (u32)v); st32(q + 4, (u32)(v >> 32));
        if (!put("predicate ", ci_preds[i].va, q, 8)) return 0;
        ps("data site "); px(ci_preds[i].va); ps(": written and read back\n");
    }
    for (u32 i = 0; i < CI_NUI; i++) {
        if (!put("menu byte ", ci_ui[i].va, &ci_ui[i].nw, 1)) return 0;
        ps(ci_ui[i].va < CI_RX_END ? "seg0 site " : "data site "); px(ci_ui[i].va); ps(": written and read back\n");
    }
    for (u32 i = 0; i < MASK_CTR_BYTES; i++) ctr_mask[i] = 0;
    for (u32 i = 0; i < MASK_FLAG_BYTES; i++) flag_mask[i] = 0;
    for (u32 i = 0; i < CI_NCTR; i++) {
        int did;
        if (ctr_kind[i] != 1) continue;
        if (!step_counter(ci_ctrs[i].va, ci_ctrs[i].id, -1, &ctr_prev[i], &did)) return 0;
        if (did) ctr_mask[i >> 3] = (u8)(ctr_mask[i >> 3] | (1u << (i & 7u)));
    }
    for (u32 k = 0; k < CI_NSPAN; k++)
        for (u32 j = 0; j < ci_spans[k].len; j++) {
            u32 bit = ci_spans[k].bit_base + j;
            int did;
            if (flag_val[bit] != CI_FLAG_STOCK) continue;
            if (!step_flag(ci_spans[k].va + j, CI_FLAG_TARGET, &flag_prev[bit], &did)) return 0;
            if (did) flag_mask[bit >> 3] = (u8)(flag_mask[bit >> 3] | (1u << (bit & 7u)));
        }
    make_undo(rec);
    if (!write_undo(rec)) return 0;
    for (u32 i = 0; i < CI_NHOOK; i++) {
        u8 q[4];
        st32(q, ci_hooks[i].nw);
        if (!put("hook ", ci_hooks[i].va, q, 4)) return 0;
        ps("seg0 site "); px(ci_hooks[i].va); ps(": written and read back\n");
    }
    survey();
    if (!all_target() || undo_kind != 1 || any_other()) { prob("final check ", 0, "a site does not hold the design's bytes"); return 0; }
    for (u32 i = 0; i < CI_NCTR; i++) {
        u32 want = ((ctr_mask[i >> 3] >> (i & 7u)) & 1u) ? ctr_prev[i] - 1u : ctr_prev[i];
        if (ctr_old[i] != want) { prob("final check counter ", ci_ctrs[i].id, "not as lowered"); return 0; }
    }
    for (u32 b = 0; b < CI_NFLAG; b++) {
        u8 want = ((flag_mask[b >> 3] >> (b & 7u)) & 1u) ? CI_FLAG_TARGET : flag_prev[b];
        if (flag_val[b] != want) { prob("final check cell byte ", b, "not as set"); return 0; }
    }
    return 1;
}
#endif

#if LEVEL == 38
static u8 undo_prev[CI_UNDO_SIZE];
static int putback_all(void)
{
    for (u32 i = 0; i < CI_UNDO_SIZE; i++) undo_prev[i] = undo_buf[i];
    u8 q1[4], q0[4], zero[16];
    for (u32 i = 0; i < 16; i++) zero[i] = 0;
    st32(q1, 1u);
    st32(q0, 0u);
    if (ram_log > 1u && !put("Log Shooting word ", CI_RAM_LOG_VA, q1, 4)) return 0;
    if (pu_ok && pu_val > 1u && !put_abs("persistent unit ", pu_ptr, q1, 4)) return 0;
    if (ram_base_iso != 0u && !put("Base ISO word ", CI_RAM_BASE_ISO_VA, q0, 4)) return 0;
    for (u32 i = 0; i < CI_NHOOK; i++) {
        u8 q[4];
        st32(q, ci_hooks[i].old_w);
        if (!put("hook ", ci_hooks[i].va, q, 4)) return 0;
        ps("seg0 site "); px(ci_hooks[i].va); ps(": written and read back\n");
    }
    for (u32 k = 0; k < CI_NSPAN; k++)
        for (u32 j = 0; j < ci_spans[k].len; j++) {
            u32 bit = ci_spans[k].bit_base + j;
            int did;
            if (!((undo_buf[UNDO_FLAG_AT + (bit >> 3)] >> (bit & 7u)) & 1u)) continue;
            if (!step_flag(ci_spans[k].va + j, CI_FLAG_STOCK, &flag_prev[bit], &did)) return 0;
        }
    for (u32 i = 0; i < CI_NCTR; i++) {
        int did;
        if (!((undo_buf[UNDO_MASK_AT + (i >> 3)] >> (i & 7u)) & 1u)) continue;
        if (!step_counter(ci_ctrs[i].va, ci_ctrs[i].id, +1, &ctr_prev[i], &did)) return 0;
    }
    for (u32 i = 0; i < CI_NUI; i++) {
        if (!put("menu byte ", ci_ui[i].va, &ci_ui[i].old_v, 1)) return 0;
        ps(ci_ui[i].va < CI_RX_END ? "seg0 site " : "data site "); px(ci_ui[i].va); ps(": written and read back\n");
    }
    for (u32 i = 0; i < CI_NPRED; i++) {
        u8 q[8];
        u64 v = lo + ci_preds[i].old_off;
        st32(q, (u32)v); st32(q + 4, (u32)(v >> 32));
        if (!put("predicate ", ci_preds[i].va, q, 8)) return 0;
        ps("data site "); px(ci_preds[i].va); ps(": written and read back\n");
    }
    for (u32 u = 0; u < CI_CAVE_SIZE / 16u; u++) {
        if (!put("cave unit ", CI_CAVE_VA + 16u * u, ci_cave_stock + 16u * u, 16)) return 0;
        ps("seg0 site "); px(CI_CAVE_VA + 16u * u); ps(": written and read back\n");
    }
    for (u32 u = 0; u < CI_UNDO_SIZE / 16u; u++)
        if (!put("undo unit ", CI_UNDO_VA + 16u * u, zero, 16)) return 0;
    survey();
    if (!all_stock() || undo_kind != 0 || guards_bad) { prob("final check ", 0, "a site does not hold the stock bytes"); return 0; }
    for (u32 i = 0; i < CI_NCTR; i++) {
        u32 want = ((undo_prev[UNDO_MASK_AT + (i >> 3)] >> (i & 7u)) & 1u) ? ctr_prev[i] + 1u : ctr_prev[i];
        if (ctr_old[i] != want) { prob("final check counter ", ci_ctrs[i].id, "not as raised"); return 0; }
    }
    for (u32 b = 0; b < CI_NFLAG; b++) {
        u8 want = ((undo_prev[UNDO_FLAG_AT + (b >> 3)] >> (b & 7u)) & 1u) ? CI_FLAG_STOCK : flag_prev[b];
        if (flag_val[b] != want) { prob("final check cell byte ", b, "not as restored"); return 0; }
    }
    return 1;
}
#endif

static void level(void)
{
    survey();
    report();
#if LEVEL == 36
    if (any_other() || g_cave == G_MIXED || g_hooks == G_MIXED || g_ui == G_MIXED || g_preds == G_MIXED) {
        ps("== level 36 verdict: NOT READY: see the lines above\n");
    } else if (all_stock() && undo_kind == 0) {
        ps("== level 36 verdict: READY: every guard is as in the file and every site holds the stock bytes\n");
    } else if (all_target() && undo_kind == 1) {
        ps("== level 36 verdict: APPLIED: every site holds the design's bytes\n");
    } else {
        ps("== level 36 verdict: PARTLY APPLIED: some sites hold the stock bytes, some the design's\n");
    }
#else
#if LEVEL == 37
    if (all_target() && undo_kind == 1 && !guards_bad && !ctr_other && !flags_other) { ps("NOTHING TO DO: every site already holds the target bytes (apply)\n"); return; }
    if (!all_stock() || undo_kind != 0 || any_other()) { ps("!! refused: a guard, a site, a counter or the undo area is not as designed (see above); nothing is written\n"); return; }
    ps("checks passed: every guard is as in the file, and the sites hold the stock bytes\n");
    ofl();
    remember();
    if (apply_all()) { ps("DONE: every site holds the target bytes (apply)\n"); return; }
#else
    if (all_stock() && undo_kind == 0 && !guards_bad && !flags_other && !ctr_other) { ps("NOTHING TO DO: every site already holds the target bytes (put back)\n"); return; }
    if (undo_kind != 1 || any_other() || g_cave == G_MIXED || g_hooks == G_MIXED || g_ui == G_MIXED || g_preds == G_MIXED) {
        ps("!! refused: the sites are not an applied state with a valid undo record (see above); nothing is written\n");
        return;
    }
    ps("checks passed: every guard is as in the file, and the sites hold the target bytes\n");
    ofl();
    remember();
    if (putback_all()) { ps("DONE: every site holds the target bytes (put back)\n"); return; }
#endif
    ps(rollback() ? "NOT DONE: a step failed; every site this run touched was put back\n"
                  : "!! UNDO INCOMPLETE: main-processor memory may be partly changed; cold boot the camera (battery out) before anything else\n");
#endif
}

static void run(void)
{
    i64 fd = sc(NR_openat, AT_FDCWD, (i64)RESULT_PATH, O_NEW_, 0600, 0, 0);
    if (fd < 0) return;
    ofd = fd;
    ps("readcheck 1 level "); pd(LEVEL); ps("\neuid "); pd((u64)sc(NR_geteuid, 0, 0, 0, 0, 0, 0));
    ps("\n== level "); pd(LEVEL); ps(": "); ps(CI_VERB); ps(" the sites of "); ps(CI_DESIGN); ps(" in " CI_LIB "\n");
    if (!find_base()) {
        ps("!! refused: no single r-xp mapping of appFw.so at file offset 0 in /proc/self/maps; nothing is written\n");
    } else {
        ps(CI_LIB " mapped at "); px(lo); pc('-'); px(hi); ps(" r-xp\n");
        memfd = sc(NR_openat, AT_FDCWD, (i64)MEM_PATH, LEVEL == 36 ? O_RDONLY_ : O_RDWR_, 0, 0, 0);
        if (memfd < 0) ps("!! refused: /proc/self/mem cannot be opened; nothing is written\n");
        else {
            level();
            sc(NR_close, memfd, 0, 0, 0, 0, 0);
        }
    }
    ps("== done, bytes written before this line: ");
    ofl();
    pd(out_total);
    ps("\n");
    ofl();
    sc(NR_close, ofd, 0, 0, 0, 0, 0);
    ofd = -1;
}

__attribute__((constructor)) static void a7iv_cineei2_ctor(void) { run(); }
