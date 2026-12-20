/* SPDX-License-Identifier: GPL-3.0-only */
/* Freestanding AArch64 apply/putback helper for byte-level appFw.so RAM patchsets.
 * Supports RX (.text/.rodata) writes via mprotect(RWX)->write->cache-sync->mprotect(RX)
 * and RW (.data/.bss) writes directly, with exact guard verification, global stock/target
 * precheck, idempotence, and LIFO rollback on error.
 * OFFLINE-EMULATED ONLY until verified on physical hardware. */
#ifndef PATCHSET_H
#error "Build with -DPATCHSET_H=\"...\""
#endif
#include PATCHSET_H

#ifndef BODY_TAG
#define BODY_TAG "app"
#endif

#ifndef LEVEL
#error "Build with -DLEVEL=..."
#endif

#ifndef APPLY
#error "Build with -DAPPLY=0 or -DAPPLY=1"
#endif

#if APPLY
#define SECTION "== level " LEVEL_STR ": apply " DESIGN_NAME " (" BODY_TAG ")\n"
#else
#define SECTION "== level " LEVEL_STR ": put back " DESIGN_NAME " (" BODY_TAG ")\n"
#endif

typedef unsigned long u64;
typedef unsigned int u32;
typedef unsigned char u8;
typedef long i64;

enum {
    PAGE = 4096,
    AT_FDCWD = -100,
    O_RDONLY = 0,
    F_NEW = 0xc1,
    NR_OPENAT = 56,
    NR_CLOSE = 57,
    NR_READ = 63,
    NR_WRITE = 64,
    NR_GETEUID = 175,
    NR_MPROTECT = 226
};

#ifdef HOST_TEST
extern i64 sc(i64, i64, i64, i64, i64, i64, i64);
static void sync_range(u64 a, u32 n) { (void)a; (void)n; }
#else
static i64 sc(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f)
{
    register i64 x8 asm("x8") = n;
    register i64 x0 asm("x0") = a;
    register i64 x1 asm("x1") = b;
    register i64 x2 asm("x2") = c;
    register i64 x3 asm("x3") = d;
    register i64 x4 asm("x4") = e;
    register i64 x5 asm("x5") = f;
    asm volatile("svc #0"
                 : "+r"(x0)
                 : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                 : "memory", "cc");
    return x0;
}

static void sync_range(u64 addr, u32 len)
{
    if (!len) return;
    u64 start = addr & ~63UL;
    u64 end = addr + len;
    for (u64 p = start; p < end; p += 64UL) {
        asm volatile("dc cvau, %0\n\tdsb ish\n\tic ivau, %0\n\tdsb ish\n\tisb"
                     :: "r"(p) : "memory");
    }
}
#endif

struct output {
    i64 fd;
    u64 total;
    int failed;
};

static void text(struct output *o, const char *s)
{
    u64 n = 0;
    while (s[n]) ++n;
    while (n && !o->failed) {
        i64 w = sc(NR_WRITE, o->fd, (i64)s, (i64)n, 0, 0, 0);
        if (w == -4) continue;
        if (w <= 0 || (u64)w > n) {
            o->failed = 1;
            break;
        }
        o->total += (u64)w;
        n -= (u64)w;
        s += w;
    }
}

static void decimal(struct output *o, u64 n)
{
    char buf[21];
    unsigned i = 20;
    buf[i] = 0;
    do {
        buf[--i] = (char)('0' + n % 10);
    } while ((n /= 10) != 0);
    text(o, buf + i);
}

static void hex64(struct output *o, u64 v)
{
    char buf[] = "0x0000000000000000";
    for (unsigned i = 18; i > 2;) {
        buf[--i] = "0123456789abcdef"[v & 15];
        v >>= 4;
    }
    text(o, buf);
}

static char maps_buf[262144];
static u64 maps_len = 0;

static u64 parse_hex(const char **pp)
{
    u64 v = 0;
    const char *p = *pp;
    for (;;) {
        char ch = *p;
        if (ch >= '0' && ch <= '9') v = (v << 4) | (u64)(ch - '0');
        else if (ch >= 'a' && ch <= 'f') v = (v << 4) | (u64)(ch - 'a' + 10);
        else if (ch >= 'A' && ch <= 'F') v = (v << 4) | (u64)(ch - 'A' + 10);
        else break;
        ++p;
    }
    *pp = p;
    return v;
}

static int ends_with(const char *s, u64 n, const char *suf)
{
    u64 m = 0;
    while (suf[m]) ++m;
    if (n < m) return 0;
    for (u64 i = 0; i < m; ++i) {
        if (s[n - m + i] != suf[i]) return 0;
    }
    return 1;
}

static u64 find_appfw_base(void)
{
    const char *p = maps_buf, *end = maps_buf + maps_len;
    u64 found = 0;
    while (p < end) {
        const char *line = p, *q = p;
        while (p < end && *p != '\n') ++p;
        u64 n = (u64)(p - line);
        if (p < end) ++p;
        u64 lo = parse_hex(&q);
        if (*q != '-') continue;
        ++q;
        (void)parse_hex(&q);
        if (*q != ' ') continue;
        ++q;
        if (q[0] == 'r' && q[2] == 'x' && ends_with(line, n, "/appFw.so")) {
            while (*q && *q != ' ' && *q != '\n') ++q;
            while (*q == ' ') ++q;
            if (parse_hex(&q) == 0) {
                if (found && found != lo) return 0;
                found = lo;
            }
        }
    }
    return found;
}

static int range_mapped(u64 va, u32 len, int want_rw)
{
    u64 cur = va, stop = va + len;
    while (cur < stop) {
        const char *p = maps_buf, *end = maps_buf + maps_len;
        int hit = 0;
        while (p < end) {
            const char *line = p, *q = p;
            while (p < end && *p != '\n') ++p;
            u64 n = (u64)(p - line);
            if (p < end) ++p;
            u64 lo = parse_hex(&q);
            if (*q != '-') continue;
            ++q;
            u64 hi = parse_hex(&q);
            if (*q != ' ') continue;
            ++q;
            if (cur < lo || cur >= hi) continue;
            int own = ends_with(line, n, "/appFw.so");
            int anon = 1;
            for (u64 k = 0; k < n; ++k) {
                if (line[k] == '/' || line[k] == '[') anon = 0;
            }
            int good = want_rw ? ((own || anon) && q[0] == 'r' && q[1] == 'w')
                               : (own && q[0] == 'r' && q[2] == 'x');
            if (!good) return 0;
            cur = hi;
            hit = 1;
            break;
        }
        if (!hit) return 0;
    }
    return 1;
}

#if !APPLY
static int overlaps_write(u64 addr, u32 len)
{
    u64 end = addr + len;
    for (unsigned i = 0; i < WRITE_COUNT; ++i) {
        u64 wa = app_writes[i].addr;
        u64 wb = wa + app_writes[i].len;
        if (addr < wb && wa < end) return 1;
    }
    return 0;
}
#endif

static int apply_bytes(u64 addr, const u8 *src, u32 len, int is_rw)
{
    if (!len) return 0;
    u64 pg = addr & ~(u64)(PAGE - 1);
    u64 pg_end = (addr + len + PAGE - 1) & ~(u64)(PAGE - 1);
    u64 span = pg_end - pg;
    if (!is_rw) {
        if (sc(NR_MPROTECT, (i64)pg, (i64)span, 7, 0, 0, 0) != 0) return 0;
    }
    volatile u8 *dst = (volatile u8 *)addr;
    for (u32 i = 0; i < len; ++i) dst[i] = src[i];
    if (!is_rw) {
        sync_range(addr, len);
        if (sc(NR_MPROTECT, (i64)pg, (i64)span, 5, 0, 0, 0) != 0) return 0;
    }
    for (u32 i = 0; i < len; ++i) {
        if (dst[i] != src[i]) return 0;
    }
    return 1;
}

static void run_step(void)
{
    struct output o = {sc(NR_OPENAT, AT_FDCWD, (i64)"/tmp_wbshd/readcheck_result.txt", F_NEW, 0644, 0, 0), 0, 0};
    if (o.fd < 0) return; /* O_EXCL: existing result means no side effects */
    text(&o, "readcheck 1 level ");
    decimal(&o, LEVEL);
    text(&o, "\neuid ");
    decimal(&o, (u32)sc(NR_GETEUID, 0, 0, 0, 0, 0, 0));
    text(&o, "\n" SECTION);

    i64 mfd = sc(NR_OPENAT, AT_FDCWD, (i64)"/proc/self/maps", O_RDONLY, 0, 0, 0);
    if (mfd < 0) {
        text(&o, "!! cannot open /proc/self/maps; nothing is written\nNOT DONE: maps unavailable\n");
        goto out;
    }
    maps_len = 0;
    while (maps_len < sizeof(maps_buf) - 1) {
        i64 r = sc(NR_READ, mfd, (i64)(maps_buf + maps_len), (i64)(sizeof(maps_buf) - 1 - maps_len), 0, 0, 0);
        if (r <= 0) break;
        maps_len += (u64)r;
    }
    sc(NR_CLOSE, mfd, 0, 0, 0, 0, 0);
    maps_buf[maps_len] = 0;

    u64 base = find_appfw_base();
    if (!base) {
        text(&o, "!! appFw.so RX base not found or ambiguous; nothing is written\nNOT DONE: base unavailable\n");
        goto out;
    }
    text(&o, "appFw base ");
    hex64(&o, base);
    text(&o, "\n");

    for (unsigned i = 0; i < GUARD_COUNT; ++i) {
        if (!range_mapped(base + app_guards[i].addr, app_guards[i].len, app_guards[i].is_rw)) {
            text(&o, "!! guard range not mapped as expected at ");
            hex64(&o, app_guards[i].addr);
            text(&o, "; nothing is written\nNOT DONE: guard unmapped\n");
            goto out;
        }
    }
    for (unsigned i = 0; i < WRITE_COUNT; ++i) {
        if (!range_mapped(base + app_writes[i].addr, app_writes[i].len, app_writes[i].is_rw)) {
            text(&o, "!! write range not mapped as expected at ");
            hex64(&o, app_writes[i].addr);
            text(&o, "; nothing is written\nNOT DONE: write unmapped\n");
            goto out;
        }
    }

    int all_stock = 1, all_target = 1;
    for (unsigned i = 0; i < WRITE_COUNT; ++i) {
        const struct app_write *w = &app_writes[i];
        const volatile u8 *p = (const volatile u8 *)(base + w->addr);
        for (u32 k = 0; k < w->len; ++k) {
            u8 b = p[k];
            if (b != w->old_bytes[k]) all_stock = 0;
            if (b != w->new_bytes[k]) all_target = 0;
        }
    }

    if (!all_stock && !all_target) {
        text(&o, "!! mixed or unexpected site bytes; nothing is written\nNOT DONE: global precheck refused\n");
        goto out;
    }
    if (APPLY ? all_target : all_stock) {
        text(&o, APPLY ? "NOTHING TO DO: every site already holds the target bytes\n"
                       : "NOTHING TO DO: every site already holds the stock bytes\n");
        goto out;
    }

    for (unsigned i = 0; i < GUARD_COUNT; ++i) {
        const struct app_guard *g = &app_guards[i];
#if !APPLY
        if (overlaps_write(g->addr, g->len)) continue;
#endif
        const volatile u8 *p = (const volatile u8 *)(base + g->addr);
        for (u32 k = 0; k < g->len; ++k) {
            if (p[k] != g->bytes[k]) {
                text(&o, "!! unexpected guard bytes at ");
                hex64(&o, g->addr);
                text(&o, "; nothing is written\nNOT DONE: guard refused\n");
                goto out;
            }
        }
    }

    unsigned touched = 0;
    for (unsigned i = 0; i < WRITE_COUNT; ++i) {
        const struct app_write *w = &app_writes[i];
        const u8 *target = APPLY ? w->new_bytes : w->old_bytes;
        touched = i + 1;
        if (!apply_bytes(base + w->addr, target, w->len, w->is_rw)) {
            int incomplete = 0;
            while (touched) {
                const struct app_write *rw = &app_writes[--touched];
                const u8 *orig = APPLY ? rw->old_bytes : rw->new_bytes;
                if (!apply_bytes(base + rw->addr, orig, rw->len, rw->is_rw)) {
                    incomplete = 1;
                }
            }
            text(&o, incomplete ? "!! UNDO INCOMPLETE; battery pull required\nNOT DONE: battery pull required\n"
                                : "!! write/verify failed; original bytes restored and verified\nNOT DONE: rolled back\n");
            goto out;
        }
    }

    text(&o, APPLY ? "DONE: every site holds the target bytes; "
                   : "DONE: every site holds the stock bytes; ");
    decimal(&o, WRITE_COUNT);
    text(&o, " sites verified\n");

out:
    text(&o, "== done, bytes written before this line: ");
    decimal(&o, o.total);
    text(&o, "\n");
    sc(NR_CLOSE, o.fd, 0, 0, 0, 0, 0);
}

#ifndef HOST_TEST
__attribute__((constructor)) static void go(void)
{
    run_step();
}
#endif
