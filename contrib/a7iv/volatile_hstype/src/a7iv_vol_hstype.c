/* SPDX-License-Identifier: GPL-3.0-only */
/* Freestanding AArch64 apply/putback helper for A7 IV 6.02 volatile HsTypeToIndex
 * and drop-in volatile og57cp (LEVEL=16 apply, LEVEL=17 put back).
 * Zero writes to 0x0143c9b8 / BKID 0x00030072.
 * OFFLINE-EMULATED ONLY -- not yet tested on physical hardware.
 */
#include "../expected_sites_vol_hstype_a7iv.h"

#if LEVEL == 16
#define SECTION "== level 16: apply the words of " DESIGN_NAME "\n"
#define APPLY 1
#elif LEVEL == 17
#define SECTION "== level 17: put back the words of " DESIGN_NAME "\n"
#define APPLY 0
#else
#error "Build with LEVEL=16 or LEVEL=17"
#endif

typedef unsigned long u64;
typedef unsigned int u32;
typedef unsigned char u8;

enum {
    PAGE = 4096,
    LINE = 64,
    OPENAT = 56,
    CLOSE = 57,
    WRITE = 64,
    GETEUID = 175,
    MUNMAP = 215,
    MMAP = 222
};

extern u64 alloc(u32, u32 *) __asm__("_Z9dmm_allocjPj");
extern u64 release(u32) __asm__("_Z8dmm_freej");
extern u32 sen_dma_transfer(u32, u64, u64, u32);

#ifdef HOST_TEST
extern long sc(long, long, long, long, long, long, long);
static void barrier(void) {}
#else
static long sc(long n, long a, long b, long c, long d, long e, long f)
{
    register long x8 asm("x8") = n;
    register long x0 asm("x0") = a;
    register long x1 asm("x1") = b;
    register long x2 asm("x2") = c;
    register long x3 asm("x3") = d;
    register long x4 asm("x4") = e;
    register long x5 asm("x5") = f;
    asm volatile("svc #0"
                 : "+r"(x0)
                 : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                 : "memory");
    return x0;
}
static void barrier(void) { asm volatile("dsb sy" ::: "memory"); }
#endif

struct output {
    long fd;
    u64 total;
    int failed;
};

static void text(struct output *o, const char *s)
{
    u64 n = 0;
    while (s[n]) ++n;
    while (n && !o->failed) {
        long w = sc(WRITE, o->fd, (long)s, n, 0, 0, 0);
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

static void hex32(struct output *o, u32 a)
{
    char buf[] = "0x00000000";
    for (unsigned i = 10; i > 2;) {
        buf[--i] = "0123456789abcdef"[a & 15];
        a >>= 4;
    }
    text(o, buf);
}

static void note_addr(struct output *o, const char *msg, u32 a, const char *tail)
{
    text(o, msg);
    hex32(o, a);
    text(o, tail);
}

struct dma {
    u64 phys;
    volatile u8 *buf;
};

static __attribute__((noinline)) int read_page(struct dma *d, u32 page, u8 *capture, const u8 *compare)
{
    for (unsigned i = 0; i < PAGE; ++i)
        d->buf[i] = compare ? (u8)~compare[i] : 0xa5;
    barrier();
    u32 rc = sen_dma_transfer(0, page, d->phys, PAGE);
    barrier();
    if (rc) return 0;
    for (unsigned i = 0; i < PAGE; ++i) {
        u8 b = d->buf[i];
        if (compare && b != compare[i]) return 0;
        if (capture) capture[i] = b;
    }
    return 1;
}

static __attribute__((noinline)) int write_page(struct dma *d, u32 page, const u8 *image)
{
    for (unsigned i = 0; i < PAGE; ++i) d->buf[i] = image[i];
    barrier();
    u32 rc = sen_dma_transfer(1, d->phys, page, PAGE);
    barrier();
    return rc == 0;
}

#ifdef WITH_OG57CP_RAM
static __attribute__((noinline)) const u8 *read_span(struct dma *d, u32 addr, u32 len)
{
    u32 base = addr & ~(u32)(LINE - 1);
    u32 end = (addr + len + LINE - 1) & ~(u32)(LINE - 1);
    u32 n = end - base;
    if (n > PAGE) return 0;
    for (u32 i = 0; i < n; ++i) d->buf[i] = 0xee;
    barrier();
    u32 rc = sen_dma_transfer(0, base, d->phys, n);
    barrier();
    if (rc) return 0;
    return (const u8 *)(d->buf + (addr - base));
}

static __attribute__((noinline)) int write_ram_word(struct dma *d, u32 addr, const u8 *bytes)
{
    u32 base = addr & ~(u32)(LINE - 1);
    if (!read_span(d, base, LINE)) return 0;
    u32 off = addr - base;
    for (u32 i = 0; i < 4; ++i) d->buf[off + i] = bytes[i];
    barrier();
    u32 rc = sen_dma_transfer(1, d->phys, base, LINE);
    barrier();
    return rc == 0;
}

static int ram_word_state(struct dma *d, const struct ram_word *w)
{
    const u8 *from = APPLY ? w->stock : w->target;
    const u8 *to = APPLY ? w->target : w->stock;
    const u8 *p = read_span(d, w->addr, 4);
    if (!p) return 3;
    int is_from = 1, is_to = 1;
    for (u32 i = 0; i < 4; ++i) {
        if (p[i] != from[i]) is_from = 0;
        if (p[i] != to[i]) is_to = 0;
    }
    return is_to ? 1 : is_from ? 0 : 2;
}
#endif

static int validate_guards(const struct guard *g, unsigned n, const u32 *pages, unsigned npages)
{
    for (unsigned i = 0; i < n; ++i) {
        if (g[i].len == 0 || g[i].len > 16 || g[i].page >= npages) return 0;
        if ((g[i].addr & ~(u32)(PAGE - 1)) != pages[g[i].page]) return 0;
        if ((g[i].addr & (PAGE - 1)) > PAGE - g[i].len) return 0;
    }
    return 1;
}

static int validate(struct output *o)
{
    for (unsigned i = 0; i < CODE_SITE_COUNT; ++i) {
        if (code_sites[i].page >= CODE_PAGE_COUNT || (code_sites[i].addr & 1U) ||
            (code_sites[i].addr & (PAGE - 1)) > PAGE - 4 ||
            (code_sites[i].addr & ~(u32)(PAGE - 1)) != code_pages[code_sites[i].page])
            goto invalid;
        for (unsigned j = 0; j < i; ++j) {
            u32 diff = code_sites[i].addr > code_sites[j].addr
                           ? code_sites[i].addr - code_sites[j].addr
                           : code_sites[j].addr - code_sites[i].addr;
            if (diff < 4) goto invalid;
        }
    }
    if (!validate_guards(code_anchors, CODE_ANCHOR_COUNT, code_pages, CODE_PAGE_COUNT)) goto invalid;
    if (!validate_guards(nvram_guards, NVRAM_GUARD_COUNT, nvram_guard_pages, NVRAM_GUARD_PAGE_COUNT)) goto invalid;
    return 1;
invalid:
    text(o, "!! invalid site metadata; nothing is written\nNOT DONE: invalid patch plan\n");
    return 0;
}

static int check_guard_buf(const struct guard *g, const u8 *page_buf)
{
    unsigned off = g->addr & (PAGE - 1);
    for (unsigned i = 0; i < g->len; ++i) {
        if (page_buf[off + i] != g->bytes[i]) return 0;
    }
    return 1;
}

static u8 before_code[CODE_PAGE_COUNT][PAGE], expected_code[CODE_PAGE_COUNT][PAGE];
static u8 nvram_guard_buf[PAGE];

static void transact(struct output *o, struct dma *d)
{
    int code_stock = 1, code_target = 1;
    unsigned code_touched = 0;
#ifdef WITH_OG57CP_RAM
    u8 ram_done[RAM_WORD_COUNT];
    for (unsigned i = 0; i < RAM_WORD_COUNT; ++i) ram_done[i] = 0;
    unsigned ram_todo = 0;
    u8 ram_state[RAM_WORD_COUNT];
#endif

    for (unsigned p = 0; p < CODE_PAGE_COUNT; ++p) {
        if (!read_page(d, code_pages[p], before_code[p], 0) || !read_page(d, code_pages[p], 0, before_code[p])) {
            note_addr(o, "!! DMA precheck failed at ", code_pages[p], "; nothing is written\n");
            text(o, "NOT DONE: precheck failed\n");
            return;
        }
        for (unsigned i = 0; i < PAGE; ++i) expected_code[p][i] = before_code[p][i];
    }

    for (unsigned i = 0; i < CODE_ANCHOR_COUNT; ++i) {
        if (!check_guard_buf(&code_anchors[i], before_code[code_anchors[i].page])) {
            note_addr(o, "!! unexpected code anchor at ", code_anchors[i].addr, "; nothing is written\n");
            text(o, "NOT DONE: code anchor guard refused\n");
            return;
        }
    }

    for (unsigned j = 0; j < CODE_SITE_COUNT; ++j) {
        for (unsigned i = 0; i < 4; ++i) {
            unsigned offset = (code_sites[j].addr & (PAGE - 1)) + i;
            u8 b = before_code[code_sites[j].page][offset];
            code_stock &= (b == code_sites[j].stock[i]);
            code_target &= (b == code_sites[j].target[i]);
            expected_code[code_sites[j].page][offset] = APPLY ? code_sites[j].target[i] : code_sites[j].stock[i];
        }
    }

    if (!code_stock && !code_target) {
        text(o, "!! mixed or unexpected code site bytes; nothing is written\nNOT DONE: global precheck refused\n");
        return;
    }

    for (unsigned gp = 0; gp < NVRAM_GUARD_PAGE_COUNT; ++gp) {
        if (!read_page(d, nvram_guard_pages[gp], nvram_guard_buf, 0) ||
            !read_page(d, nvram_guard_pages[gp], 0, nvram_guard_buf)) {
            note_addr(o, "!! NVRAM guard DMA read failed at ", nvram_guard_pages[gp], "; nothing is written\n");
            text(o, "NOT DONE: NVRAM guard read failed\n");
            return;
        }
        for (unsigned i = 0; i < NVRAM_GUARD_COUNT; ++i) {
            if (nvram_guards[i].page == gp && !check_guard_buf(&nvram_guards[i], nvram_guard_buf)) {
                note_addr(o, "!! non-stock CamShadow/NVRAM word at ", nvram_guards[i].addr,
                          " (BKID 0x00030072 dirty?); nothing is written\n");
                text(o, "NOT DONE: NVRAM untouched guard refused\n");
                return;
            }
        }
    }

#ifdef WITH_OG57CP_RAM
    for (unsigned i = 0; i < RAM_GUARD_COUNT; ++i) {
        const u8 *p = read_span(d, ram_guards[i].addr, ram_guards[i].len);
        if (!p) {
            note_addr(o, "!! RAM guard read failed at ", ram_guards[i].addr, "; nothing is written\n");
            text(o, "NOT DONE: RAM guard read failed\n");
            return;
        }
        for (unsigned j = 0; j < ram_guards[i].len; ++j) {
            if (p[j] != ram_guards[i].bytes[j]) {
                note_addr(o, "!! unexpected RAM guard at ", ram_guards[i].addr, "; nothing is written\n");
                text(o, "NOT DONE: RAM guard refused\n");
                return;
            }
        }
    }
    text(o, "checks passed: the bytes beside the sites are as expected\n");
    for (unsigned i = 0; i < RAM_WORD_COUNT; ++i) {
        int st = ram_word_state(d, &ram_words[i]);
        if (st == 3) {
            note_addr(o, "!! RAM word read failed at ", ram_words[i].addr, "; nothing is written\n");
            text(o, "NOT DONE: RAM precheck failed\n");
            return;
        }
        if (st == 2) {
            note_addr(o, "!! unexpected RAM word at ", ram_words[i].addr, "; nothing is written\n");
            text(o, "NOT DONE: RAM foreign bytes refused\n");
            return;
        }
        ram_state[i] = (u8)st;
        if (st == 0) ram_todo++;
    }
    int code_todo = !(APPLY ? code_target : code_stock);
    for (unsigned j = 0; j < CODE_SITE_COUNT; ++j)
        note_addr(o, "site ", code_sites[j].addr, code_todo ? ": as expected\n" : ": already holds the target bytes\n");
    for (unsigned i = 0; i < RAM_WORD_COUNT; ++i)
        note_addr(o, "site ", ram_words[i].addr, ram_state[i] ? ": already holds the target bytes\n" : ": as expected\n");
    if (!code_todo && !ram_todo) {
        text(o, APPLY ? "NOTHING TO DO: every site already holds the target bytes\n"
                      : "NOTHING TO DO: every site already holds the stock bytes\n");
        return;
    }
#else
    text(o, "checks passed: the bytes beside the sites are as expected\n");
    int code_todo = !(APPLY ? code_target : code_stock);
    for (unsigned j = 0; j < CODE_SITE_COUNT; ++j)
        note_addr(o, "site ", code_sites[j].addr, code_todo ? ": as expected\n" : ": already holds the target bytes\n");
    if (!code_todo) {
        text(o, APPLY ? "NOTHING TO DO: every site already holds the target bytes\n"
                      : "NOTHING TO DO: every site already holds the stock bytes\n");
        return;
    }
#endif

#ifdef WITH_OG57CP_RAM
    if (code_todo)
#endif
    {
        for (unsigned p = 0; p < CODE_PAGE_COUNT; ++p) {
            if (!read_page(d, code_pages[p], 0, before_code[p])) {
                note_addr(o, "!! pre-write page comparison failed at ", code_pages[p],
                          code_touched ? "\n" : "; nothing is written\n");
                goto undo;
            }
            code_touched = p + 1;
            if (!write_page(d, code_pages[p], expected_code[p])) {
                note_addr(o, "!! DMA write failed at ", code_pages[p], "\n");
                goto undo;
            }
            if (!read_page(d, code_pages[p], 0, expected_code[p])) {
                note_addr(o, "!! full-page readback failed at ", code_pages[p], "\n");
                goto undo;
            }
        }
        for (unsigned j = 0; j < CODE_SITE_COUNT; ++j)
            note_addr(o, "site ", code_sites[j].addr, ": written and read back\n");
    }

#ifdef WITH_OG57CP_RAM
    for (unsigned i = 0; i < RAM_WORD_COUNT; ++i) {
        int st = ram_word_state(d, &ram_words[i]);
        if (st == 1) continue;
        if (st != 0) {
            note_addr(o, "!! RAM word changed before write at ", ram_words[i].addr, "\n");
            goto undo;
        }
        ram_done[i] = 1;
        if (!write_ram_word(d, ram_words[i].addr, APPLY ? ram_words[i].target : ram_words[i].stock) ||
            ram_word_state(d, &ram_words[i]) != 1) {
            note_addr(o, "!! RAM word write/readback failed at ", ram_words[i].addr, "\n");
            goto undo;
        }
        note_addr(o, "site ", ram_words[i].addr, ": written and read back\n");
    }
    text(o, APPLY ? "DONE: every site holds the target bytes (4 code + 4 RAM words; zero 0x0143c9b8 writes)\n"
                  : "DONE: every site holds the stock bytes (4 code + 4 RAM words; zero 0x0143c9b8 writes)\n");
#else
    text(o, APPLY ? "DONE: every site holds the target bytes (4 code sites, 1 page; zero 0x0143c9b8 writes)\n"
                  : "DONE: every site holds the stock bytes (4 code sites, 1 page; zero 0x0143c9b8 writes)\n");
#endif
    return;

undo:;
    int incomplete = 0;
    int ram_touched = 0;
#ifdef WITH_OG57CP_RAM
    for (unsigned i = RAM_WORD_COUNT; i > 0; --i) {
        unsigned idx = i - 1;
        if (!ram_done[idx]) continue;
        ram_touched = 1;
        if (!write_ram_word(d, ram_words[idx].addr, APPLY ? ram_words[idx].stock : ram_words[idx].target) ||
            ram_word_state(d, &ram_words[idx]) != 0) {
            incomplete = 1;
            note_addr(o, "!! UNDO INCOMPLETE at ", ram_words[idx].addr, "\n");
        }
    }
#endif
    unsigned count = code_touched;
    while (code_touched) {
        unsigned p = --code_touched;
        int wrote = write_page(d, code_pages[p], before_code[p]);
        int verified = read_page(d, code_pages[p], 0, before_code[p]);
        if (!wrote || !verified) {
            incomplete = 1;
            note_addr(o, "!! UNDO INCOMPLETE at ", code_pages[p], "\n");
        }
    }
    text(o, incomplete ? "NOT DONE: battery pull required\n"
                       : (count || ram_touched)
                             ? "NOT DONE: a step failed; every site this run touched was put back\n"
                             : "NOT DONE: no CP write attempted\n");
}

static void run_step(void)
{
    struct output o = {sc(OPENAT, -100, (long)"/tmp_wbshd/readcheck_result.txt", 0xc1, 0644, 0, 0), 0, 0};
    if (o.fd < 0) return;
    text(&o, "readcheck 1 level ");
    decimal(&o, LEVEL);
    text(&o, "\neuid ");
    decimal(&o, (u32)sc(GETEUID, 0, 0, 0, 0, 0, 0));
    text(&o, "\n" SECTION);
    if (!o.failed && validate(&o)) {
        u32 h = 0;
        u64 phys = alloc(PAGE, &h);
        if (!phys) {
            text(&o, "!! DMA allocation failed; nothing is written\nNOT DONE: allocation\n");
        } else {
            if (!(phys & 63) && phys >= 0x400000000UL && phys <= 0x500000000UL - PAGE) {
                long fd = sc(OPENAT, -100, (long)"/dev/mem", 0x101002, 0, 0, 0);
                if (fd >= 0) {
                    u64 lead = phys & (PAGE - 1);
                    u64 len = (lead + PAGE + PAGE - 1) & ~(u64)(PAGE - 1);
                    long map = sc(MMAP, 0, len, 3, 1, fd, phys - lead);
                    if (map >= 0) {
                        struct dma d = {phys, (volatile u8 *)map + lead};
                        transact(&o, &d);
                        sc(MUNMAP, map, len, 0, 0, 0, 0);
                    } else {
                        text(&o, "!! DMA buffer mapping failed; nothing is written\nNOT DONE: mmap\n");
                    }
                    sc(CLOSE, fd, 0, 0, 0, 0, 0);
                } else {
                    text(&o, "!! cannot open /dev/mem; nothing is written\nNOT DONE: buffer unavailable\n");
                }
            } else {
                text(&o, "!! invalid DMA buffer address; nothing is written\nNOT DONE: DMM address\n");
            }
            release(h);
            text(&o, "buffer released\n");
        }
    }
    text(&o, "== done, bytes written before this line: ");
    decimal(&o, o.total);
    text(&o, "\n");
    sc(CLOSE, o.fd, 0, 0, 0, 0, 0);
}

#ifdef HOST_TEST
int main(void)
{
    run_step();
    return 0;
}
#else
__attribute__((constructor)) static void entry(void)
{
    run_step();
}
#endif
