/*
 * lut3d_a7iv_ap.c — RAM-only AP step library for ILCE-7M4 6.02 Native 17^3 3D-LUT
 * (OFFLINE-EMULATED ONLY — not yet tested on physical hardware).
 *
 * Applies / puts back all non-flash appFw.so LUT patches:
 *   - menu descriptors (col=19), 33 option rows, 11 HAITA entries + wrappers
 *   - Custom Key/Dial Set flags (Display LUT Switch 0x59C, Select LUT 0x1F5)
 *   - PPLUT1..PPLUT4 Picture Profile slots (0x4AB7CBC..0x4AB7CBF)
 *   - ap_lut_uipc.c dead-slot code caves + 4 stubbed IPC calls + ISP/ISO/4063 hooks
 *   - ASLR-adjusted live R_AARCH64_RELATIVE pointers in PT_LOAD[1]
 *
 * Strictly RAM-only:
 *   - SKIPPED: 0x313a8ea..0x313a93d (/cert/lut flash write + nflasha15 symlink)
 *   - Checks /proc/self/maps covering every touched byte before writing.
 *   - Checks exact old-value guard on every single byte and pointer before writing.
 *   - Writes PT_LOAD[0] via COW mprotect(RWX) + dc cvau / ic ivau + mprotect(RX).
 *   - Full rollback on partial write failure.
 *   - Writes status ONLY to /tmp_wbshd/readcheck_result.txt.
 */
#include <stdint.h>

#ifndef HS_MODE
#error "build with -DHS_MODE=1 (apply) or -DHS_MODE=0 (putback)"
#endif

typedef uint8_t  u8;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t  i64;

#include "lut3d_a7iv_sites.h"

#define RESULT_PATH "/tmp_wbshd/readcheck_result.txt"
#define AT_FDCWD    (-100)
#define O_RDONLY    0
#define O_WRONLY    1
#define O_CREAT     0100
#define O_EXCL      0200
#define F_NEW       (O_WRONLY | O_CREAT | O_EXCL)

#define NR_openat   56
#define NR_close    57
#define NR_read     63
#define NR_write    64
#define NR_mprotect 226

static i64 sc(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f) {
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

static i64 sys_open(const char *p, int fl, int md) { return sc(NR_openat, AT_FDCWD, (i64)p, fl, md, 0, 0); }
static i64 sys_close(int fd) { return sc(NR_close, fd, 0, 0, 0, 0, 0); }
static i64 sys_read(int fd, void *b, u64 n) { return sc(NR_read, fd, (i64)b, (i64)n, 0, 0, 0); }
static i64 sys_write(int fd, const void *b, u64 n) { return sc(NR_write, fd, (i64)b, (i64)n, 0, 0, 0); }

static int out_fd = -1;
static void put_buf(const char *s, u64 n) { if (out_fd >= 0 && n > 0) (void)sys_write(out_fd, s, n); }
static void puts_(const char *s) { u64 n = 0; while (s[n]) n++; put_buf(s, n); }
static void put_hex64(u64 v) {
    static const char hx[] = "0123456789abcdef";
    char b[18]; b[0] = '0'; b[1] = 'x';
    for (int i = 0; i < 16; i++) b[2 + i] = hx[(v >> (60 - 4 * i)) & 0xf];
    put_buf(b, 18);
}

static char maps_buf[262144];
static u64 maps_len = 0;

static u64 parse_hex(const char **pp) {
    u64 v = 0; const char *p = *pp;
    for (;;) {
        char ch = *p;
        if (ch >= '0' && ch <= '9') v = (v << 4) | (u64)(ch - '0');
        else if (ch >= 'a' && ch <= 'f') v = (v << 4) | (u64)(ch - 'a' + 10);
        else if (ch >= 'A' && ch <= 'F') v = (v << 4) | (u64)(ch - 'A' + 10);
        else break;
        p++;
    }
    *pp = p; return v;
}

static int ends_with(const char *s, u64 n, const char *suf) {
    u64 m = 0; while (suf[m]) m++;
    if (n < m) return 0;
    for (u64 i = 0; i < m; i++) if (s[n - m + i] != suf[i]) return 0;
    return 1;
}

static u64 find_appfw_base(void) {
    const char *p = maps_buf, *end = maps_buf + maps_len;
    while (p < end) {
        const char *line = p, *q = p;
        while (p < end && *p != '\n') p++;
        u64 n = (u64)(p - line);
        if (p < end) p++;
        u64 lo = parse_hex(&q); if (*q != '-') continue; q++;
        (void)parse_hex(&q); if (*q != ' ') continue; q++;
        if (q[0] == 'r' && q[2] == 'x' && ends_with(line, n, "/appFw.so")) {
            while (*q && *q != ' ' && *q != '\n') q++;
            while (*q == ' ') q++;
            if (parse_hex(&q) == 0) return lo;
        }
    }
    return 0;
}

static int range_mapped(u64 va, u64 len, int want_exec) {
    u64 cur = va, stop = va + len;
    while (cur < stop) {
        const char *p = maps_buf, *end = maps_buf + maps_len;
        int hit = 0;
        while (p < end) {
            const char *line = p, *q = p;
            while (p < end && *p != '\n') p++;
            u64 n = (u64)(p - line);
            if (p < end) p++;
            u64 lo = parse_hex(&q); if (*q != '-') continue; q++;
            u64 hi = parse_hex(&q); if (*q != ' ') continue; q++;
            if (cur < lo || cur >= hi) continue;
            int own = ends_with(line, n, "/appFw.so");
            int ok = want_exec ? (own && q[0] == 'r' && q[2] == 'x')
                               : (own && q[0] == 'r' && q[1] == 'w');
            if (!ok) return 0;
            cur = hi; hit = 1; break;
        }
        if (!hit) return 0;
    }
    return 1;
}

static void sync_range(u64 addr, u64 len) {
    u64 cur = addr & ~63UL;
    u64 end = addr + len;
    while (cur < end) {
        __asm__ volatile("dc cvau, %0\n\tdsb ish\n\tic ivau, %0" :: "r"(cur) : "memory");
        cur += 64;
    }
    __asm__ volatile("dsb ish\n\tisb" ::: "memory");
}

static int write_rx_run(u64 addr, const u8 *src, u32 len) {
    u64 lo = addr & ~0xfffUL;
    u64 hi = (addr + len + 0xfffUL) & ~0xfffUL;
    if (sc(NR_mprotect, (i64)lo, (i64)(hi - lo), 7, 0, 0, 0) != 0) return 0;
    volatile u8 *dst = (volatile u8 *)addr;
    for (u32 i = 0; i < len; i++) dst[i] = src[i];
    sync_range(addr, len);
    if (sc(NR_mprotect, (i64)lo, (i64)(hi - lo), 5, 0, 0, 0) != 0) return 0;
    for (u32 i = 0; i < len; i++) if (dst[i] != src[i]) return 0;
    return 1;
}

static int write_rw_run(u64 addr, const u8 *src, u32 len) {
    volatile u8 *dst = (volatile u8 *)addr;
    for (u32 i = 0; i < len; i++) dst[i] = src[i];
    for (u32 i = 0; i < len; i++) if (dst[i] != src[i]) return 0;
    return 1;
}

static int match_bytes(u64 addr, const u8 *want, u32 len) {
    const volatile u8 *p = (const volatile u8 *)addr;
    for (u32 i = 0; i < len; i++) if (p[i] != want[i]) return 0;
    return 1;
}

static void run_step(void) {
    i64 fd = sys_open(RESULT_PATH, F_NEW, 0600);
    if (fd < 0) return;
    out_fd = (int)fd;

    puts_("lut3d_a7iv_v1 AP ");
    puts_(HS_MODE ? "apply" : "putback");
    puts_(" for ILCE-7M4 6.02 (OFFLINE-EMULATED ONLY; RAM-only; flash storage hook skipped)\n");

    i64 mfd = sys_open("/proc/self/maps", O_RDONLY, 0);
    if (mfd >= 0) {
        u64 total = 0;
        while (total < sizeof(maps_buf) - 1) {
            i64 r = sys_read((int)mfd, maps_buf + total, sizeof(maps_buf) - 1 - total);
            if (r <= 0) break;
            total += (u64)r;
        }
        maps_buf[total] = 0; maps_len = total; sys_close((int)mfd);
    }

    u64 base = find_appfw_base();
    int ok = (base != 0);
    puts_("appFw.so base "); put_hex64(base); puts_("\n");

    /* 1. Verify mappings cover every site */
    if (ok) {
        for (u32 i = 0; i < RX_RUN_COUNT; i++)
            if (!range_mapped(base + RX_RUNS[i].va, RX_RUNS[i].len, 1)) {
                puts_("!! RX site unmapped\n"); ok = 0; break;
            }
        for (u32 i = 0; ok && i < RW_RUN_COUNT; i++)
            if (!range_mapped(base + RW_RUNS[i].va, RW_RUNS[i].len, 0)) {
                puts_("!! RW site unmapped\n"); ok = 0; break;
            }
        for (u32 i = 0; ok && i < REL_PTR_COUNT; i++)
            if (!range_mapped(base + REL_PTRS[i].va, 8, 0)) {
                puts_("!! REL_PTR site unmapped\n"); ok = 0; break;
            }
    }

    /* 2. Verify all-stock or all-applied state before writing anything */
    int all_before = 1, all_after = 1;
    if (ok) {
        const u8 *rx_b = HS_MODE ? RX_OLD : RX_NEW;
        const u8 *rx_a = HS_MODE ? RX_NEW : RX_OLD;
        const u8 *rw_b = HS_MODE ? RW_OLD : RW_NEW;
        const u8 *rw_a = HS_MODE ? RW_NEW : RW_OLD;
        for (u32 i = 0; i < RX_RUN_COUNT; i++) {
            if (!match_bytes(base + RX_RUNS[i].va, rx_b + RX_RUNS[i].off, RX_RUNS[i].len)) all_before = 0;
            if (!match_bytes(base + RX_RUNS[i].va, rx_a + RX_RUNS[i].off, RX_RUNS[i].len)) all_after  = 0;
        }
        for (u32 i = 0; i < RW_RUN_COUNT; i++) {
            if (!match_bytes(base + RW_RUNS[i].va, rw_b + RW_RUNS[i].off, RW_RUNS[i].len)) all_before = 0;
            if (!match_bytes(base + RW_RUNS[i].va, rw_a + RW_RUNS[i].off, RW_RUNS[i].len)) all_after  = 0;
        }
        for (u32 i = 0; i < REL_PTR_COUNT; i++) {
            u64 cur = *(const volatile u64 *)(base + REL_PTRS[i].va);
            u64 wb = base + (HS_MODE ? REL_PTRS[i].old_addend : REL_PTRS[i].new_addend);
            u64 wa = base + (HS_MODE ? REL_PTRS[i].new_addend : REL_PTRS[i].old_addend);
            if (cur != wb) all_before = 0;
            if (cur != wa) all_after  = 0;
        }
        if (all_after) {
            puts_("VERDICT NOTHING TO DO (already in target state)\n== done\n");
            sys_close((int)fd); out_fd = -1; return;
        }
        if (!all_before) {
            puts_("!! guard mismatch (mixed or foreign bytes); nothing written\n");
            ok = 0;
        }
    }

    /* 3. Apply with full rollback on error */
    if (ok) {
        const u8 *rx_t = HS_MODE ? RX_NEW : RX_OLD;
        const u8 *rx_o = HS_MODE ? RX_OLD : RX_NEW;
        const u8 *rw_t = HS_MODE ? RW_NEW : RW_OLD;
        const u8 *rw_o = HS_MODE ? RW_OLD : RW_NEW;
        u32 rx_done = 0, rw_done = 0, rel_done = 0;
        for (u32 i = 0; i < RX_RUN_COUNT; i++) {
            if (!write_rx_run(base + RX_RUNS[i].va, rx_t + RX_RUNS[i].off, RX_RUNS[i].len)) { ok = 0; break; }
            rx_done++;
        }
        for (u32 i = 0; ok && i < RW_RUN_COUNT; i++) {
            if (!write_rw_run(base + RW_RUNS[i].va, rw_t + RW_RUNS[i].off, RW_RUNS[i].len)) { ok = 0; break; }
            rw_done++;
        }
        for (u32 i = 0; ok && i < REL_PTR_COUNT; i++) {
            u64 target = base + (HS_MODE ? REL_PTRS[i].new_addend : REL_PTRS[i].old_addend);
            volatile u64 *p = (volatile u64 *)(base + REL_PTRS[i].va);
            *p = target;
            if (*p != target) { ok = 0; break; }
            rel_done++;
        }
        if (!ok) {
            puts_("!! write failed; rolling back\n");
            while (rel_done > 0) {
                rel_done--;
                u64 orig = base + (HS_MODE ? REL_PTRS[rel_done].old_addend : REL_PTRS[rel_done].new_addend);
                *(volatile u64 *)(base + REL_PTRS[rel_done].va) = orig;
            }
            while (rw_done > 0) {
                rw_done--;
                (void)write_rw_run(base + RW_RUNS[rw_done].va, rw_o + RW_RUNS[rw_done].off, RW_RUNS[rw_done].len);
            }
            while (rx_done > 0) {
                rx_done--;
                (void)write_rx_run(base + RX_RUNS[rx_done].va, rx_o + RX_RUNS[rx_done].off, RX_RUNS[rx_done].len);
            }
        }
    }

    puts_(ok ? "VERDICT READY (written and read back)\n" : "VERDICT NOT READY (see above)\n");
    puts_("== done\n");
    sys_close((int)fd); out_fd = -1;
}

__attribute__((constructor)) static void lut3d_a7iv_ctor(void) { run_step(); }
