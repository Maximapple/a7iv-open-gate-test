/*
 * ff4k60_58k50_cp_words.c: freestanding AArch64 DMA helper for A7 IV 6.02
 * cpapp-b.bin RAM-word/span designs (levels 16 apply / 17 put back).
 *
 * OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
 *
 * 100% volatile RAM-only (zero flash, NVRAM, BKID 0x00030072, or Backup writes).
 * Reads/writes only verified 64-byte coprocessor cache lines via libsencore.so
 * DMA (_Z9dmm_allocjPj, _Z8dmm_freej, sen_dma_transfer) and its own DMM buffer
 * via /dev/mem, with guard checks, read-back verification, and reverse undo.
 */

#ifndef LEVEL
#define LEVEL 16
#endif
#if LEVEL != 16 && LEVEL != 17
#error "LEVEL must be 16 or 17"
#endif
#ifndef WORDS_H
#error "Define WORDS_H=\"expected_words_...h\""
#endif

typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long u64;
typedef long i64;

#include WORDS_H

extern u64 cam_dmm_alloc(u32 size, u32 *handle) __asm__("_Z9dmm_allocjPj");
extern u64 cam_dmm_free(u32 handle) __asm__("_Z8dmm_freej");
extern u32 sen_dma_transfer(u32 dir, u64 src, u64 dst, u32 size);

#ifndef TEST_ROOT
#define TEST_ROOT ""
#endif
#define RESULT_PATH TEST_ROOT "/tmp_wbshd/readcheck_result.txt"
#define TOTAL_CAP   (256 * 1024)

#define NR_openat   56
#define NR_close    57
#define NR_write    64
#define NR_geteuid  175
#define NR_munmap   215
#define NR_mmap     222

#define AT_FDCWD    (-100)
#define F_NEW       (1 | 0x40 | 0x80)
#define F_RDWR_SYNC (2 | 0x101000)

#define CP_PAGE 4096U
#define RAM_LO  0x400000000UL
#define RAM_HI  0x500000000UL
#define CP_LO   0x108000UL
#define CP_HI   0x10000000UL

#define N_GUARDS (sizeof ram_guards / sizeof ram_guards[0])

#ifdef USE_SPANS
#define N_SITES  (sizeof ram_spans / sizeof ram_spans[0])
#if LEVEL == 16
#define BLOB_FROM(s) (&stock_blob[(s)->offset])
#define BLOB_TO(s)   (&changed_blob[(s)->offset])
#define VERB         "apply"
#else
#define BLOB_FROM(s) (&changed_blob[(s)->offset])
#define BLOB_TO(s)   (&stock_blob[(s)->offset])
#define VERB         "put back"
#endif
#else
#define N_SITES  (sizeof ram_words / sizeof ram_words[0])
#if LEVEL == 16
#define FROM(s) ((s)->stock)
#define TO(s)   ((s)->changed)
#define VERB    "apply"
#else
#define FROM(s) ((s)->changed)
#define TO(s)   ((s)->stock)
#define VERB    "put back"
#endif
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
static i64 sys_write(int fd, const void *b, u64 n) { return sc(NR_write, fd, (i64)b, (i64)n, 0, 0, 0); }
static i64 sys_close(int fd) { return sc(NR_close, fd, 0, 0, 0, 0, 0); }
static i64 sys_geteuid(void) { return sc(NR_geteuid, 0, 0, 0, 0, 0, 0); }
static i64 sys_munmap(void *p, u64 len) { return sc(NR_munmap, (i64)p, (i64)len, 0, 0, 0, 0); }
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

static void puthex(const u8 *b, u64 n)
{
    static const char hx[] = "0123456789abcdef";
    char c[2];
    for (u64 i = 0; i < n; i++) {
        c[0] = hx[b[i] >> 4];
        c[1] = hx[b[i] & 0xf];
        put_raw(c, 2);
    }
}

static void put32(const char *what, u32 v)
{
    u8 b[4] = { (u8)(v >> 24), (u8)(v >> 16), (u8)(v >> 8), (u8)v };
    puts_(what);
    puts_(" 0x");
    puthex(b, 4);
}

static u64 l16_phys;
static u8 *l16_buf;

__attribute__((noinline)) static const u8 *cp_read(u64 addr, u32 len)
{
    u64 base = addr & ~63UL, end = (addr + len + 63) & ~63UL;
    if (addr < CP_LO || addr + len > CP_HI || end - base > CP_PAGE) return 0;
    u32 n = (u32)(end - base);
    for (u32 i = 0; i < n; i++) l16_buf[i] = 0xee;
    if (sen_dma_transfer(0, base, l16_phys, n)) return 0;
    return l16_buf + (addr - base);
}

#ifdef USE_SPANS
__attribute__((noinline)) static int site_write_at(u64 i, int to_target)
{
    const struct ram_span *s = &ram_spans[i];
    const u8 *bytes = to_target ? BLOB_TO(s) : BLOB_FROM(s);
    u64 start = s->address, end = start + s->len;
    for (u64 line = start & ~63UL; line < end; line += 64UL) {
        if (!cp_read(line, 64)) return 1;
        u64 lo = start > line ? start : line;
        u64 hi = end < line + 64UL ? end : line + 64UL;
        for (u64 a = lo; a < hi; a++)
            l16_buf[a - line] = bytes[a - start];
        if (sen_dma_transfer(1, l16_phys, line, 64) != 0) return 1;
    }
    return 0;
}

static int site_state_at(u64 i)
{
    const struct ram_span *s = &ram_spans[i];
    const u8 *from_b = BLOB_FROM(s);
    const u8 *to_b = BLOB_TO(s);
    const u8 *p = cp_read(s->address, s->len);
    if (!p) return 3;
    int from = 1, to = 1;
    for (u32 j = 0; j < s->len; j++) {
        if (p[j] != from_b[j]) from = 0;
        if (p[j] != to_b[j]) to = 0;
    }
    return to ? 1 : from ? 0 : 2;
}

static u32 site_addr_at(u64 i) { return ram_spans[i].address; }
#else
__attribute__((noinline)) static int site_write_at(u64 i, int to_target)
{
    const struct ram_word *s = &ram_words[i];
    const u8 *bytes = to_target ? TO(s) : FROM(s);
    u64 start = s->address, end = start + 4UL;
    for (u64 line = start & ~63UL; line < end; line += 64UL) {
        if (!cp_read(line, 64)) return 1;
        u64 lo = start > line ? start : line;
        u64 hi = end < line + 64UL ? end : line + 64UL;
        for (u64 a = lo; a < hi; a++)
            l16_buf[a - line] = bytes[a - start];
        if (sen_dma_transfer(1, l16_phys, line, 64) != 0) return 1;
    }
    return 0;
}

static int site_state_at(u64 i)
{
    const struct ram_word *s = &ram_words[i];
    const u8 *p = cp_read(s->address, 4);
    if (!p) return 3;
    int from = 1, to = 1;
    for (u32 j = 0; j < 4; j++) {
        if (p[j] != FROM(s)[j]) from = 0;
        if (p[j] != TO(s)[j]) to = 0;
    }
    return to ? 1 : from ? 0 : 2;
}

static u32 site_addr_at(u64 i) { return ram_words[i].address; }
#endif

static void say_site(const char *what, u32 addr)
{
    put32(what, addr);
    puts_(": ");
}

static void level16(void)
{
    static u8 done[N_SITES];
    const struct ram_guard *volatile guards = ram_guards;
    u32 handle = 0;
    puts_("== level "); putnum(LEVEL); puts_(": " VERB " the words of " WORDS_DESIGN "\n");
    l16_phys = cam_dmm_alloc(CP_PAGE, &handle);
    if (!l16_phys) { puts_("!! buffer allocation failed; nothing is written\n"); return; }
    if ((l16_phys & 0x3f) || l16_phys < RAM_LO || l16_phys + CP_PAGE > RAM_HI) {
        puts_("!! buffer address is not 64-byte aligned inside system RAM; nothing is written\n");
        cam_dmm_free(handle);
        return;
    }
    i64 fd = sys_open(TEST_ROOT "/dev/mem", F_RDWR_SYNC, 0);
    if (fd < 0) {
        puts_("!! /dev/mem open failed "); putnum(fd); puts_("; nothing is written\n");
        cam_dmm_free(handle);
        return;
    }
    u64 lead = l16_phys & 0xfff, maplen = (lead + CP_PAGE + 0xfff) & ~0xfffUL;
    i64 m = sys_mmap_rw((int)fd, maplen, l16_phys - lead);
    if (m == -1) {
        puts_("!! mmap of the buffer failed; nothing is written\n");
        sys_close((int)fd);
        cam_dmm_free(handle);
        return;
    }
    l16_buf = (u8 *)m + lead;

    for (u64 k = 0; k < N_GUARDS; k++) {
        const struct ram_guard *g = &guards[k];
        const u8 *p = cp_read(g->address, g->len);
        if (!p) { put32("!! the bytes at", g->address); puts_(" could not be read; nothing is written\n"); goto out; }
        for (u32 j = 0; j < g->len; j++) {
            if (p[j] != g->bytes[j]) {
                put32("!! the bytes at", g->address);
                puts_(" are not as expected; nothing is written\n");
                goto out;
            }
        }
    }
    puts_("checks passed: the bytes beside the sites are as expected\n");
    puts_("pass 1: read every site; nothing is written unless all are as expected\n");
    u32 todo = 0;
    for (u64 i = 0; i < N_SITES; i++) {
        say_site("site", site_addr_at(i));
        int st = site_state_at(i);
        if (st == 3) { puts_("!! read failed; nothing is written\n"); goto out; }
        if (st == 0) { puts_("as expected\n"); todo++; }
        else if (st == 1) puts_("already holds the target bytes\n");
        else { puts_("!! holds neither the earlier nor the new bytes; nothing is written\n"); goto out; }
    }
    if (!todo) { puts_("NOTHING TO DO: every site already holds the target bytes\n"); goto out; }

    puts_("pass 2: write, and read each site back\n");
    int failed = 0;
    for (u64 k = 0; k < N_SITES && !failed; k++) {
        u64 i = (LEVEL == 16) ? k : (N_SITES - 1 - k);
        int st = site_state_at(i);
        if (st == 3) { say_site("site", site_addr_at(i)); puts_("!! read failed\n"); failed = 1; break; }
        if (st == 1) continue;
        say_site("site", site_addr_at(i));
        if (st != 0) { puts_("!! no longer holds the bytes it held in pass 1\n"); failed = 1; break; }
        done[i] = 1;
        if (site_write_at(i, 1)) { puts_("!! write failed\n"); failed = 1; break; }
        if (site_state_at(i) != 1) { puts_("!! not as written on read-back\n"); failed = 1; break; }
        puts_("written and read back\n");
    }
    if (!failed) {
        puts_("pass 3: read every site once more\n");
        for (u64 i = 0; i < N_SITES; i++) {
            if (site_state_at(i) != 1) { say_site("site", site_addr_at(i)); puts_("!! does not hold the target bytes\n"); failed = 1; }
        }
    }
    if (!failed) { puts_("DONE: every site holds the target bytes (" VERB ")\n"); goto out; }

    puts_("undo: every site this run touched gets its earlier bytes back\n");
    int left = 0;
    for (u64 k = 0; k < N_SITES; k++) {
        u64 i = (LEVEL == 16) ? (N_SITES - 1 - k) : k;
        if (!done[i]) continue;
        say_site("undo", site_addr_at(i));
        if (site_write_at(i, 0) || site_state_at(i) != 0) { puts_("!! NOT PUT BACK\n"); left++; }
        else puts_("put back and read back\n");
    }
    puts_(left ? "!! UNDO INCOMPLETE. Cold boot the camera (battery out) before anything else.\n"
               : "NOT DONE: a step failed; every site this run touched was put back\n");
out:
    sys_munmap((void *)m, maplen);
    sys_close((int)fd);
    cam_dmm_free(handle);
    puts_("buffer released\n");
}

__attribute__((constructor)) static void ff4k60_58k50_cp_words_ctor(void)
{
    i64 fd = sys_open(RESULT_PATH, F_NEW, 0600);
    if (fd < 0) return;
    out_fd = (int)fd;
    out_total = 0;
    puts_("readcheck 1 level ");
    putnum(LEVEL);
    puts_("\neuid ");
    putnum(sys_geteuid());
    puts_("\n");
    level16();
    puts_("== done, bytes written before this line: ");
    putnum((i64)out_total);
    puts_("\n");
    if (out_fd >= 0) sys_close(out_fd);
    out_fd = -1;
}
