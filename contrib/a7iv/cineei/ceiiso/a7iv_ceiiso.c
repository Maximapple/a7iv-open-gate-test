// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
/*
 * A7 IV 6.02 "Cine EI forces the ISO to the base ISO", volatile RAM only, ONE 8-byte pointer.
 * OFFLINE-EMULATED ONLY — NOT YET TESTED ON PHYSICAL HARDWARE.
 *
 *   LEVEL 36: check (read-only). Reads the guards and the slot, writes nothing (/proc/self/mem opened O_RDONLY).
 *   LEVEL 37: apply. tbl[19] := live bytes of DOC tbl[18] (lo + 0x051FD750). Only when all guards match and dst == 0.
 *   LEVEL 38: put back. tbl[19] := 0. Only when all guards match and dst == live tbl[18].
 *
 * Output matches ct6_level1_run.py level 36/37/38 parser, written once to /tmp_wbshd/readcheck_result.txt (O_CREAT|O_EXCL).
 */
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef long long i64;

#include "expected_ce_ceiiso_a7iv_v1.h"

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
#define VERB "check (read-only)"
#elif LEVEL == 37
#define VERB "apply"
#elif LEVEL == 38
#define VERB "put back"
#else
#error "LEVEL must be 36, 37, or 38"
#endif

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

static char ob[1024];
static u32 on;
static i64 ofd = -1;
static u64 out_total;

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
static void pc(char c)
{
    if (on >= sizeof ob) ofl();
    ob[on++] = c;
}
static void ps(const char *s)
{
    while (*s) pc(*s++);
}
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
    ps("0x");
    if (!v) { pc('0'); return; }
    char t[16];
    int n = 0;
    while (v && n < 16) { t[n++] = h[v & 15u]; v >>= 4; }
    while (n) pc(t[--n]);
}
static void phex64(u64 v)
{
    static const char h[] = "0123456789abcdef";
    for (int i = 0; i < 8; i++) {
        u8 b = (u8)((v >> (8u * i)) & 0xffu);
        pc(h[b >> 4]);
        pc(h[b & 15u]);
    }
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
static int rd64(u32 va, u64 *out)
{
    u8 b[8];
    if (!rd(lo + va, b, 8)) return 0;
    u64 v = 0;
    for (u32 i = 0; i < 8; i++) v |= ((u64)b[i]) << (8u * i);
    *out = v;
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
                    if (off == 0) { lo = start; hi = end; found++; }
                }
            }
            ll = 0;
        }
    }
    sc(NR_close, fd, 0, 0, 0, 0, 0);
    return found == 1;
}

enum { S_STOCK, S_TARGET, S_OTHER, S_UNREAD };
static u32 guards_bad;
static int slot_state;
static u64 slot_val, src_val;

static void survey(void)
{
    guards_bad = 0;
    for (u32 i = 0; i < CE_NGUARD; i++) {
        u64 v = 0, want = ce_guards[i].kind ? lo + ce_guards[i].val : ce_guards[i].val;
        if (!rd64(ce_guards[i].va, &v)) {
            ps("  data guard "); px(ce_guards[i].va); ps(" 8 DIFFERS \n");
            ps("!! guard "); px(ce_guards[i].va); ps(": not readable\n");
            guards_bad++;
            continue;
        }
        ps("  data guard "); px(ce_guards[i].va); ps(" 8 ");
        if (v == want) {
            ps("SAME "); phex64(v); pc('\n');
        } else {
            ps("DIFFERS "); phex64(v); pc('\n');
            guards_bad++;
        }
        if (ce_guards[i].va == CE_SRC_VA) src_val = v;
    }
    if (!rd64(CE_DST_VA, &slot_val)) {
        ps("  data site "); px(CE_DST_VA); ps(" 8 OTHER \n");
        ps("!! site "); px(CE_DST_VA); ps(": not readable\n");
        slot_state = S_UNREAD;
        return;
    }
    ps("  data site "); px(CE_DST_VA); ps(" 8 ");
    if (slot_val == 0) {
        slot_state = S_STOCK;
        ps("STOCK "); phex64(slot_val); pc('\n');
    } else if (slot_val == lo + CE_SRC_ADD) {
        slot_state = S_TARGET;
        ps("TARGET "); phex64(slot_val); pc('\n');
    } else {
        slot_state = S_OTHER;
        ps("OTHER "); phex64(slot_val); pc('\n');
    }
}

#if LEVEL != 36
static int put8(u64 v, const char *what)
{
    u8 b[8], back[8];
    for (u32 i = 0; i < 8; i++) b[i] = (u8)(v >> (8u * i));
    if (!wr(lo + CE_DST_VA, b, 8)) { ps("!! the write through /proc/self/mem failed ("); ps(what); ps(")\n"); return 0; }
    if (!rd(lo + CE_DST_VA, back, 8)) { ps("!! cannot read back ("); ps(what); ps(")\n"); return 0; }
    for (u32 i = 0; i < 8; i++)
        if (back[i] != b[i]) { ps("!! the write did not show in the read-back ("); ps(what); ps(")\n"); return 0; }
    return 1;
}
static int restore(u64 old)
{
    int ok = put8(old, "undo");
    if (ok) { ps("undo "); px(CE_DST_VA); ps(": put back\n"); }
    else { ps("!! undo "); px(CE_DST_VA); ps(": NOT put back\n"); }
    return ok;
}
#endif

static void level(void)
{
    survey();
#if LEVEL == 36
    if (guards_bad || slot_state == S_OTHER || slot_state == S_UNREAD)
        ps("== level 36 verdict: NOT READY: see the lines above\n");
    else if (slot_state == S_STOCK)
        ps("== level 36 verdict: READY: every guard is as in the file and every site holds the stock bytes\n");
    else
        ps("== level 36 verdict: APPLIED: every site holds the design's bytes\n");
#elif LEVEL == 37
    if (!guards_bad && slot_state == S_TARGET) { ps("NOTHING TO DO: every site already holds the target bytes (apply)\n"); return; }
    if (guards_bad || slot_state != S_STOCK) { ps("!! refused: a guard or the slot is not as designed (see the lines above); nothing is written\n"); return; }
    ps("checks passed: every guard is as in the file, and the site holds the stock bytes\n");
    ofl();
    {
        u64 live = src_val;
        if (put8(live, "apply")) {
            ps("data site "); px(CE_DST_VA); ps(": written and read back\n");
            survey();
            if (!guards_bad && slot_state == S_TARGET) { ps("DONE: every site holds the target bytes (apply)\n"); return; }
            ps("!! the final check failed\n");
        }
        ps(restore(0) ? "NOT DONE: a step failed; every site this run touched was put back\n"
                      : "!! UNDO INCOMPLETE: main-processor memory may be partly changed; cold boot the camera (battery out) before anything else\n");
    }
#else
    if (!guards_bad && slot_state == S_STOCK) { ps("NOTHING TO DO: every site already holds the target bytes (put back)\n"); return; }
    if (guards_bad || slot_state != S_TARGET) { ps("!! refused: the guards and the slot are not an applied state (see the lines above); nothing is written\n"); return; }
    ps("checks passed: every guard is as in the file, and the site holds the target bytes\n");
    ofl();
    {
        u64 live = src_val;
        if (put8(0, "put back")) {
            ps("data site "); px(CE_DST_VA); ps(": written and read back\n");
            survey();
            if (!guards_bad && slot_state == S_STOCK) { ps("DONE: every site holds the target bytes (put back)\n"); return; }
            ps("!! the final check failed\n");
        }
        ps(restore(live) ? "NOT DONE: a step failed; every site this run touched was put back\n"
                         : "!! UNDO INCOMPLETE: main-processor memory may be partly changed; cold boot the camera (battery out) before anything else\n");
    }
#endif
}

static void run(void)
{
    i64 fd = sc(NR_openat, AT_FDCWD, (i64)RESULT_PATH, O_NEW_, 0600, 0, 0);
    if (fd < 0) return;
    ofd = fd;
    ps("readcheck 1 level "); pd(LEVEL); ps("\neuid "); pd((u64)sc(NR_geteuid, 0, 0, 0, 0, 0, 0));
    ps("\n== level "); pd(LEVEL); ps(": "); ps(VERB); ps(" the sites of "); ps(CE_DESIGN); ps(" in appFw.so\n");
    if (!find_base()) {
        ps("!! refused: no single r-xp mapping of appFw.so at file offset 0 in /proc/self/maps; nothing is written\n");
    } else {
        ps("appFw.so mapped at "); px(lo); pc('-'); px(hi); ps(" r-xp\n");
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

__attribute__((constructor)) static void a7iv_ceiiso_ctor(void) { run(); }
