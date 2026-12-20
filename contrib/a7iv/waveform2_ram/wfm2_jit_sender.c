/*
 * wfm2_jit_sender.c — Live USB libJit RAM-only apply/putback wrapper for
 * `waveform2_a7iv_v1` on Sony ILCE-7M4 (A7 IV) firmware 6.02.
 *
 * Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
 *
 * Strictly 100% RAM-only:
 *   - ZERO flash writes, ZERO /setting, ZERO Backup.bin, ZERO /cert, ZERO UXC edits.
 *   - Writes status ONLY to /tmp_wbshd/readcheck_result.txt (O_CREAT | O_EXCL).
 *   - AP: maps 20 KB inside the unmapped 64 KB ELF gap [0x050BC000..0x050CC000)
 *     between appFw.so PH[0] and PH[1] (W^X: relays + .text/.rodata RX, .data/.bss RW),
 *     populates g_wfm2_ap_env with live ASLR pointers, and patches 5 hooks via
 *     COW mprotect(RWX) + dc cvau / ic ivau + mprotect(RX).
 *   - CP: uses verified libsencore.so dmm_alloc / dmm_free / sen_dma_transfer through
 *     a 4 KB /dev/mem O_SYNC bounce buffer (64 B aligned lines). Checks ALL guards
 *     before writing a single byte; full reverse rollback on any failure.
 *   - Hardware caveat: after writing CP payload (0x00BA4000) and MMU unlock stub
 *     (0x00108F40), physical Cortex-A9 hardware must execute wfm2_cp_mmu_stub to
 *     flip 0x00BA4000 from XN=1 to XN=0 before CP hooks execute there.
 */
#include <stdint.h>

#ifndef WFM2_MODE
#error "Compile with -DWFM2_MODE=1 (apply) or -DWFM2_MODE=0 (putback)"
#endif

typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t  i64;

#include "wfm2_jit_payload.h"

#define RESULT_PATH     "/tmp_wbshd/readcheck_result.txt"
#define AT_FDCWD        (-100)
#define O_RDONLY        0
#define O_WRONLY        1
#define O_RDWR          2
#define O_CREAT         0100
#define O_EXCL          0200
#define O_SYNC_A64      0x101000
#define F_NEW           (O_WRONLY | O_CREAT | O_EXCL)

#define PROT_NONE       0
#define PROT_READ       1
#define PROT_WRITE      2
#define PROT_EXEC       4
#define MAP_SHARED      0x01
#define MAP_PRIVATE     0x02
#define MAP_FIXED       0x10
#define MAP_ANONYMOUS   0x20

#define NR_openat       56
#define NR_close        57
#define NR_read         63
#define NR_write        64
#define NR_munmap       215
#define NR_mmap         222
#define NR_mprotect     226

#define MAPPED(p)       ((u64)(p) < (u64)(-4096L) && (u64)(p) != 0)
#define DMM_BUF_SIZE    4096u
#define CP_POOL_LO      0x430400000ULL
#define CP_POOL_HI      0x500000000ULL

typedef u64 (*dmm_alloc_fn)(u32 size, u32 *out_handle);
typedef void (*dmm_free_fn)(u32 handle);
typedef u32 (*sen_xfer_fn)(u32 dir, u64 src, u64 dst, u32 size);

static i64 sc6(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f) {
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

static i64 sys_open(const char *p, int fl, int md) { return sc6(NR_openat, AT_FDCWD, (i64)p, fl, md, 0, 0); }
static i64 sys_close(int fd) { return sc6(NR_close, fd, 0, 0, 0, 0, 0); }
static i64 sys_read(int fd, void *b, u64 n) { return sc6(NR_read, fd, (i64)b, (i64)n, 0, 0, 0); }
static i64 sys_write(int fd, const void *b, u64 n) { return sc6(NR_write, fd, (i64)b, (i64)n, 0, 0, 0); }
static i64 sys_mmap(u64 addr, u64 len, int prot, int flags, int fd, u64 off) {
    return sc6(NR_mmap, (i64)addr, (i64)len, prot, flags, fd, (i64)off);
}
static i64 sys_munmap(u64 addr, u64 len) { return sc6(NR_munmap, (i64)addr, (i64)len, 0, 0, 0, 0); }
static i64 sys_mprotect(u64 addr, u64 len, int prot) { return sc6(NR_mprotect, (i64)addr, (i64)len, prot, 0, 0, 0); }

static int out_fd = -1;
static char maps_buf[262144];
static u64 maps_len = 0;

static void put_buf(const char *s, u64 n) {
    if (out_fd >= 0 && n > 0) (void)sys_write(out_fd, s, n);
}
static void puts_(const char *s) {
    u64 n = 0;
    while (s[n]) n++;
    put_buf(s, n);
}
static void put_hex64(u64 v) {
    static const char hx[] = "0123456789abcdef";
    char b[18];
    b[0] = '0'; b[1] = 'x';
    for (int i = 0; i < 16; i++) b[2 + i] = hx[(v >> (60 - 4 * i)) & 0xf];
    put_buf(b, 18);
}

static void mem_copy(void *dst, const void *src, u64 n) {
    volatile u8 *d = (volatile u8 *)dst;
    const u8 *s = (const u8 *)src;
    for (u64 i = 0; i < n; i++) d[i] = s[i];
}
static void mem_zero(void *dst, u64 n) {
    volatile u8 *d = (volatile u8 *)dst;
    for (u64 i = 0; i < n; i++) d[i] = 0;
}
static int mem_eq(const volatile u8 *a, const u8 *b, u64 n) {
    for (u64 i = 0; i < n; i++) if (a[i] != b[i]) return 0;
    return 1;
}
static int mem_is_zero(const volatile u8 *a, u64 n) {
    for (u64 i = 0; i < n; i++) if (a[i] != 0) return 0;
    return 1;
}

static u64 parse_hex(const char **pp) {
    u64 v = 0;
    const char *p = *pp;
    for (;;) {
        char c = *p;
        if (c >= '0' && c <= '9') v = (v << 4) | (u64)(c - '0');
        else if (c >= 'a' && c <= 'f') v = (v << 4) | (u64)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v = (v << 4) | (u64)(c - 'A' + 10);
        else break;
        p++;
    }
    *pp = p;
    return v;
}

static int ends_with(const char *s, u64 n, const char *suf) {
    u64 m = 0;
    while (suf[m]) m++;
    if (n < m) return 0;
    for (u64 i = 0; i < m; i++) if (s[n - m + i] != suf[i]) return 0;
    return 1;
}

static u64 find_lib_base(const char *suffix) {
    const char *p = maps_buf, *end = maps_buf + maps_len;
    while (p < end) {
        const char *line = p, *q = p;
        while (p < end && *p != '\n') p++;
        u64 n = (u64)(p - line);
        if (p < end) p++;
        u64 lo = parse_hex(&q); if (*q != '-') continue; q++;
        (void)parse_hex(&q); if (*q != ' ') continue; q++;
        if (q[0] == 'r' && q[2] == 'x' && ends_with(line, n, suffix)) {
            while (q < line + n && *q != ' ') q++;
            while (q < line + n && *q == ' ') q++;
            if (parse_hex(&q) == 0) return lo;
        }
    }
    return 0;
}

static int range_mapped_lib(u64 va, u64 len, const char *suffix) {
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
            if (!ends_with(line, n, suffix)) return 0;
            if (q[0] != 'r' || q[2] != 'x') return 0;
            cur = hi;
            hit = 1;
            break;
        }
        if (!hit) return 0;
    }
    return 1;
}

/*
 * Check the 20 KB ELF alignment gap [va, va + len) between appFw.so PH[0] and PH[1]:
 *   0  = completely unmapped
 *   1  = anonymous PROT_NONE reservation (off == 0, no path)
 *   2  = already mapped RW/RX anonymous (candidate for idempotency / putback)
 *  -1  = occupied by a file-backed or foreign mapping -> REFUSE
 */
static int check_ap_gap(u64 va, u64 len) {
    u64 stop = va + len;
    int saw_none = 0, saw_active = 0;
    const char *p = maps_buf, *end = maps_buf + maps_len;
    while (p < end) {
        const char *line = p, *q = p;
        while (p < end && *p != '\n') p++;
        u64 n = (u64)(p - line);
        if (p < end) p++;
        u64 lo = parse_hex(&q); if (*q != '-') continue; q++;
        u64 hi = parse_hex(&q); if (*q != ' ') continue; q++;
        if (hi <= va || lo >= stop) continue;
        /* Check permissions + offset + dev/inode + optional path */
        char pr = q[0], pw = q[1], px = q[2];
        while (q < line + n && *q != ' ') q++;
        while (q < line + n && *q == ' ') q++;
        u64 off = parse_hex(&q);
        while (q < line + n && *q == ' ') q++;
        /* skip dev */
        while (q < line + n && *q != ' ') q++;
        while (q < line + n && *q == ' ') q++;
        u64 ino = parse_hex(&q);
        while (q < line + n && *q == ' ') q++;
        int has_path = (q < line + n && *q != ' ' && *q != '\n');
        if (off != 0 || ino != 0 || has_path) return -1;
        if (pr == '-' && pw == '-' && px == '-') {
            saw_none = 1;
        } else if (pr == 'r' && (px == 'x' || pw == 'w')) {
            saw_active = 1;
        } else {
            return -1;
        }
    }
    if (saw_active) return 2;
    if (saw_none) return 1;
    return 0;
}

static void sync_icache(u64 addr, u64 len) {
    u64 cur = addr & ~63UL;
    u64 end = addr + len;
    while (cur < end) {
        __asm__ volatile("dc cvau, %0\n\tdsb ish\n\tic ivau, %0" :: "r"(cur) : "memory");
        cur += 64;
    }
    __asm__ volatile("dsb ish\n\tisb" ::: "memory");
}

static int write_rx_word(u64 addr, u32 word) {
    u64 lo = addr & ~0xfffUL;
    u64 hi = (addr + 4 + 0xfffUL) & ~0xfffUL;
    if (sys_mprotect(lo, hi - lo, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) return 0;
    volatile u32 *p = (volatile u32 *)addr;
    *p = word;
    sync_icache(addr, 4);
    if (sys_mprotect(lo, hi - lo, PROT_READ | PROT_EXEC) != 0) return 0;
    return (*p == word);
}

static void build_relay_stub(u8 out[16], u64 target) {
    u32 ins0 = 0x58000050u; /* ldr x16, #8 */
    u32 ins1 = 0xd61f0200u; /* br  x16     */
    mem_copy(out + 0, &ins0, 4);
    mem_copy(out + 4, &ins1, 4);
    mem_copy(out + 8, &target, 8);
}

#if WFM2_MODE == 1
static void fill_ap_env(u64 env_va, u64 appfw_base) {
    volatile u32 *e32 = (volatile u32 *)env_va;
    volatile u64 *e64 = (volatile u64 *)env_va;
    e32[0] = WFM2_AP_ENV_MAGIC;
    e32[1] = WFM2_AP_ENV_VERSION;
    e32[2] = 0u; /* enable_waveform = 0 (ON) */
    e32[3] = 0u; /* enable_level_hist = 0 (OFF) */
    for (u32 i = 0; i < 15u; i++) {
        e64[2 + i] = appfw_base + WFM2_AP_ENV_OFFSETS[i];
    }
}
#endif

static int verify_ap_gap_applied(u64 appfw_base) {
    u64 relay_base = appfw_base + WFM2_AP_RELAY_VA;
    u64 body_base  = appfw_base + WFM2_AP_BODY_VA;
    u8 stub[16];
    for (u32 i = 0; i < WFM2_AP_HOOK_COUNT; i++) {
        u64 tgt = body_base + WFM2_AP_HOOKS[i].vec_off;
        build_relay_stub(stub, tgt);
        if (!mem_eq((const volatile u8 *)(relay_base + (u64)i * 16u), stub, 16)) return 0;
    }
    if (!mem_eq((const volatile u8 *)body_base, WFM2_AP_BIN, WFM2_AP_TEXT_RO_LEN)) return 0;
    volatile u32 *e32 = (volatile u32 *)(body_base + WFM2_AP_ENV_OFF);
    if (e32[0] != WFM2_AP_ENV_MAGIC || e32[1] != WFM2_AP_ENV_VERSION) return 0;
    volatile u64 *e64 = (volatile u64 *)(body_base + WFM2_AP_ENV_OFF);
    for (u32 i = 0; i < 15u; i++) {
        if (e64[2 + i] != appfw_base + WFM2_AP_ENV_OFFSETS[i]) return 0;
    }
    return 1;
}

static int cp_read_lines(sen_xfer_fn xfer, u64 phys, volatile u8 *bounce,
                         u64 cp_va, u8 *dst, u32 total_bytes) {
    u32 off = 0;
    while (off < total_bytes) {
        u32 chunk = total_bytes - off;
        if (chunk > DMM_BUF_SIZE) chunk = DMM_BUF_SIZE;
        if (xfer(0, cp_va + off, phys, chunk) != 0) return 0;
        mem_copy(dst + off, (const void *)bounce, chunk);
        off += chunk;
    }
    return 1;
}

static int cp_write_lines_verify(sen_xfer_fn xfer, u64 phys, volatile u8 *bounce,
                                 u64 cp_va, const u8 *src, u32 total_bytes) {
    u32 off = 0;
    while (off < total_bytes) {
        u32 chunk = total_bytes - off;
        if (chunk > DMM_BUF_SIZE) chunk = DMM_BUF_SIZE;
        mem_copy((void *)bounce, src + off, chunk);
        if (xfer(1, phys, cp_va + off, chunk) != 0) return 0;
        if (xfer(0, cp_va + off, phys, chunk) != 0) return 0;
        if (!mem_eq(bounce, src + off, chunk)) return 0;
        off += chunk;
    }
    return 1;
}

static void run_step(void) {
    /* Refusal #1: exclusive result file creation prevents double execution */
    i64 rfd = sys_open(RESULT_PATH, F_NEW, 0600);
    if (rfd < 0) return;
    out_fd = (int)rfd;

    puts_("waveform2_a7iv_v1 live USB ");
    puts_(WFM2_MODE ? "apply" : "putback");
    puts_(" for ILCE-7M4 6.02 (OFFLINE-EMULATED ONLY; RAM-only; zero flash)\n");

    int ok = 1;
    int mem_fd = -1;
    u32 dmm_handle = 0;
    u64 dmm_phys = 0;
    u64 dmm_map = 0;
    u64 dmm_map_len = 0;
    dmm_free_fn fn_free = 0;
    sen_xfer_fn fn_xfer = 0;

    /* Scratch buffers (static BSS inside .so — zero heap/stack overflow risk) */
    static u8 cp_pay_orig[WFM2_CP_PAY_PADDED];
    static u8 cp_pay_want[WFM2_CP_PAY_PADDED];
    static u8 cp_stub_orig[WFM2_CP_STUB_DMA_LEN];
    static u8 cp_stub_want[WFM2_CP_STUB_DMA_LEN];
    static u8 cp_rw_orig[WFM2_CP_RW_LEN];
    static u8 cp_rw_zero[WFM2_CP_RW_LEN];
    static u8 cp_hook_orig[WFM2_CP_HOOK_COUNT][64];
    static u8 cp_hook_want[WFM2_CP_HOOK_COUNT][64];

    /* Read /proc/self/maps */
    i64 mfd = sys_open("/proc/self/maps", O_RDONLY, 0);
    if (mfd >= 0) {
        u64 total = 0;
        while (total < sizeof(maps_buf) - 1) {
            i64 r = sys_read((int)mfd, maps_buf + total, sizeof(maps_buf) - 1 - total);
            if (r <= 0) break;
            total += (u64)r;
        }
        maps_buf[total] = 0;
        maps_len = total;
        sys_close((int)mfd);
    }

    /* Refusal #2 & #3: locate appFw.so and libsencore.so */
    u64 appfw_base = find_lib_base("/appFw.so");
    u64 sen_base   = find_lib_base("/libsencore.so");
    if (!appfw_base) { puts_("!! REFUSE missing appFw.so mapping\n"); ok = 0; }
    if (ok && !sen_base) { puts_("!! REFUSE missing libsencore.so mapping\n"); ok = 0; }
    puts_("appFw.so "); put_hex64(appfw_base);
    puts_(" libsencore.so "); put_hex64(sen_base); puts_("\n");

    /* Refusal #4: verify libsencore.so function prologues (first32) */
    if (ok) {
        if (!range_mapped_lib(sen_base + WFM2_SEN_ALLOC_OFF, 32, "/libsencore.so") ||
            !range_mapped_lib(sen_base + WFM2_SEN_FREE_OFF,  32, "/libsencore.so") ||
            !range_mapped_lib(sen_base + WFM2_SEN_XFER_OFF,  32, "/libsencore.so") ||
            !mem_eq((const volatile u8 *)(sen_base + WFM2_SEN_ALLOC_OFF), WFM2_SEN_ALLOC_F32, 32) ||
            !mem_eq((const volatile u8 *)(sen_base + WFM2_SEN_FREE_OFF),  WFM2_SEN_FREE_F32,  32) ||
            !mem_eq((const volatile u8 *)(sen_base + WFM2_SEN_XFER_OFF),  WFM2_SEN_XFER_F32,  32)) {
            puts_("!! REFUSE libsencore.so prologue mismatch\n");
            ok = 0;
        }
    }

    /* Refusal #5: verify all 5 AP hook pages are mapped r-x in appFw.so */
    if (ok) {
        for (u32 i = 0; i < WFM2_AP_HOOK_COUNT; i++) {
            if (!range_mapped_lib(appfw_base + WFM2_AP_HOOKS[i].va, 4, "/appFw.so")) {
                puts_("!! REFUSE AP hook unmapped or non-RX\n");
                ok = 0;
                break;
            }
        }
    }

    /* Refusal #6: verify 20 KB gap [0x050BC000..0x050C1000) is free or ours */
    int gap_st = -1;
    if (ok) {
        gap_st = check_ap_gap(appfw_base + WFM2_AP_RELAY_VA, WFM2_AP_MAP_SIZE);
        if (gap_st < 0) {
            puts_("!! REFUSE AP gap occupied by foreign/file-backed mapping\n");
            ok = 0;
        } else if (gap_st == 2 && !verify_ap_gap_applied(appfw_base)) {
            puts_("!! REFUSE AP gap contains unrecognized active mapping\n");
            ok = 0;
        }
    }

    /* Refusal #7: verify AP hook guards (stock / applied / idempotent) */
    int ap_before = 1, ap_after = 1;
    if (ok) {
        for (u32 i = 0; i < WFM2_AP_HOOK_COUNT; i++) {
            u32 cur = *(const volatile u32 *)(appfw_base + WFM2_AP_HOOKS[i].va);
            u32 wb = WFM2_MODE ? WFM2_AP_HOOKS[i].old_word : WFM2_AP_HOOKS[i].new_word;
            u32 wa = WFM2_MODE ? WFM2_AP_HOOKS[i].new_word : WFM2_AP_HOOKS[i].old_word;
            if (cur != wb) ap_before = 0;
            if (cur != wa) ap_after  = 0;
        }
        if (WFM2_MODE) {
            if (gap_st != 2) ap_after = 0;
            if (gap_st == 2 && !ap_after) {
                puts_("!! REFUSE AP gap already active with mismatched hooks\n");
                ok = 0;
            }
        } else {
            if (gap_st == 2) ap_after = 0;
            if (gap_st != 2 && !ap_after) {
                puts_("!! REFUSE AP putback expects active gap mapping\n");
                ok = 0;
            }
        }
        if (ok && !ap_before && !ap_after) {
            puts_("!! REFUSE AP hook guard mismatch\n");
            ok = 0;
        }
    }

    /* Refusal #8, #9, #10: allocate 4 KB DMM bounce buffer + map /dev/mem O_SYNC */
    volatile u8 *bounce = 0;
    if (ok) {
        dmm_alloc_fn fn_alloc = (dmm_alloc_fn)(sen_base + WFM2_SEN_ALLOC_OFF);
        fn_free = (dmm_free_fn)(sen_base + WFM2_SEN_FREE_OFF);
        fn_xfer = (sen_xfer_fn)(sen_base + WFM2_SEN_XFER_OFF);
        dmm_phys = fn_alloc(DMM_BUF_SIZE, &dmm_handle);
        if (!dmm_phys || (dmm_phys & 0x3fu) || dmm_phys < CP_POOL_LO || dmm_phys + DMM_BUF_SIZE > CP_POOL_HI) {
            puts_("!! REFUSE dmm_alloc failed or out of pool\n");
            ok = 0;
        }
    }
    if (ok) {
        mem_fd = (int)sys_open("/dev/mem", O_RDWR | O_SYNC_A64, 0);
        if (mem_fd < 0) {
            puts_("!! REFUSE /dev/mem open failed\n");
            ok = 0;
        }
    }
    if (ok) {
        u64 lead = dmm_phys & 0xfffu;
        dmm_map_len = (lead + DMM_BUF_SIZE + 0xfffu) & ~0xfffUL;
        i64 m = sys_mmap(0, dmm_map_len, PROT_READ | PROT_WRITE, MAP_SHARED, mem_fd, dmm_phys - lead);
        if (!MAPPED(m)) {
            puts_("!! REFUSE /dev/mem mmap failed\n");
            ok = 0;
        } else {
            dmm_map = (u64)m;
            bounce = (volatile u8 *)(dmm_map + lead);
        }
    }

    /* Refusal #11, #12, #13: read & verify ALL CP regions before writing a single byte */
    int cp_before = 1, cp_after = 1;
    if (ok) {
        if (!cp_read_lines(fn_xfer, dmm_phys, bounce, WFM2_CP_PAY_VA, cp_pay_orig, WFM2_CP_PAY_PADDED) ||
            !cp_read_lines(fn_xfer, dmm_phys, bounce, WFM2_CP_STUB_DMA_VA, cp_stub_orig, WFM2_CP_STUB_DMA_LEN) ||
            !cp_read_lines(fn_xfer, dmm_phys, bounce, WFM2_CP_RW_VA, cp_rw_orig, WFM2_CP_RW_LEN)) {
            puts_("!! REFUSE CP DMA read failed\n");
            ok = 0;
        }
        for (u32 i = 0; ok && i < WFM2_CP_HOOK_COUNT; i++) {
            u64 line_va = WFM2_CP_HOOKS[i].va & ~63ULL;
            if (!cp_read_lines(fn_xfer, dmm_phys, bounce, line_va, cp_hook_orig[i], 64)) {
                puts_("!! REFUSE CP hook DMA read failed\n");
                ok = 0;
            }
        }
    }
    if (ok) {
        mem_zero(cp_rw_zero, WFM2_CP_RW_LEN);
        /* Build expected payload/stub/hook buffers */
        mem_zero(cp_pay_want, WFM2_CP_PAY_PADDED);
        if (WFM2_MODE) mem_copy(cp_pay_want, WFM2_CP_BIN, WFM2_CP_BIN_LEN);

        mem_copy(cp_stub_want, cp_stub_orig, WFM2_CP_STUB_DMA_LEN);
        if (WFM2_MODE) mem_copy(cp_stub_want + WFM2_CP_STUB_OFF, WFM2_CP_STUB_BIN, WFM2_CP_STUB_LEN);
        else           mem_zero(cp_stub_want + WFM2_CP_STUB_OFF, WFM2_CP_STUB_LEN);

        /* Check leading/trailing zero guards around stub (0x00108F20..0x00108F40 & 0x00108FA0..0x00109000) */
        int stub_pad_ok = mem_is_zero(cp_stub_orig + WFM2_CP_STUB_PAD_LO_OFF, WFM2_CP_STUB_PAD_LO_LEN) &&
                          mem_is_zero(cp_stub_orig + WFM2_CP_STUB_PAD_HI_OFF, WFM2_CP_STUB_PAD_HI_LEN);
        int pay_is_zero = mem_is_zero(cp_pay_orig, WFM2_CP_PAY_PADDED);
        int pay_is_new  = mem_eq(cp_pay_orig, WFM2_CP_BIN, WFM2_CP_BIN_LEN) &&
                          mem_is_zero(cp_pay_orig + WFM2_CP_BIN_LEN, WFM2_CP_PAY_PADDED - WFM2_CP_BIN_LEN);
        int stub_is_zero = stub_pad_ok && mem_is_zero(cp_stub_orig + WFM2_CP_STUB_OFF, WFM2_CP_STUB_LEN);
        int stub_is_new  = stub_pad_ok && mem_eq(cp_stub_orig + WFM2_CP_STUB_OFF, WFM2_CP_STUB_BIN, WFM2_CP_STUB_LEN);
        int rw_is_zero   = mem_is_zero(cp_rw_orig, WFM2_CP_RW_LEN);

        if (WFM2_MODE) {
            if (!pay_is_zero || !stub_is_zero || !rw_is_zero) cp_before = 0;
            if (!pay_is_new  || !stub_is_new)                 cp_after  = 0;
        } else {
            if (!pay_is_new  || !stub_is_new)                 cp_before = 0;
            if (!pay_is_zero || !stub_is_zero)                cp_after  = 0;
        }

        for (u32 i = 0; i < WFM2_CP_HOOK_COUNT; i++) {
            u32 lo = (u32)(WFM2_CP_HOOKS[i].va & 63u);
            u32 cur;
            mem_copy(&cur, cp_hook_orig[i] + lo, 4);
            u32 wb = WFM2_MODE ? WFM2_CP_HOOKS[i].old_word : WFM2_CP_HOOKS[i].new_word;
            u32 wa = WFM2_MODE ? WFM2_CP_HOOKS[i].new_word : WFM2_CP_HOOKS[i].old_word;
            if (cur != wb) cp_before = 0;
            if (cur != wa) cp_after  = 0;
            mem_copy(cp_hook_want[i], cp_hook_orig[i], 64);
            mem_copy(cp_hook_want[i] + lo, &wa, 4);
        }

        if (ap_after && cp_after) {
            puts_("VERDICT NOTHING TO DO (already in target state)\n== done\n");
            goto cleanup;
        }
        if (!cp_before) {
            if (WFM2_MODE && (!pay_is_zero || !stub_is_zero || !rw_is_zero))
                puts_("!! REFUSE CP cave not pure zero\n");
            else
                puts_("!! REFUSE CP hook/cave guard mismatch\n");
            ok = 0;
        }
        if (ok && !ap_before) {
            puts_("!! REFUSE AP/CP mixed state; nothing written\n");
            ok = 0;
        }
    }

    /* Atomic write phase with full reverse rollback (Refusals #14 & #15) */
    if (ok) {
        u32 cp_hooks_done = 0, ap_hooks_done = 0;
        int cp_rw_done = 0, cp_pay_done = 0, cp_stub_done = 0;
        u64 relay_base = appfw_base + WFM2_AP_RELAY_VA;

#if WFM2_MODE == 1
        int ap_gap_mapped = 0;
        u64 body_base  = appfw_base + WFM2_AP_BODY_VA;
        u64 data_base  = body_base  + WFM2_AP_DATA_OFF;
        /* 1. CP state, payload, MMU stub (set done flag BEFORE write so rollback also restores a failed/corrupted site) */
        if (ok) {
            cp_rw_done = 1;
            if (!cp_write_lines_verify(fn_xfer, dmm_phys, bounce, WFM2_CP_RW_VA, cp_rw_zero, WFM2_CP_RW_LEN)) ok = 0;
        }
        if (ok) {
            cp_pay_done = 1;
            if (!cp_write_lines_verify(fn_xfer, dmm_phys, bounce, WFM2_CP_PAY_VA, cp_pay_want, WFM2_CP_PAY_PADDED)) ok = 0;
        }
        if (ok) {
            cp_stub_done = 1;
            if (!cp_write_lines_verify(fn_xfer, dmm_phys, bounce, WFM2_CP_STUB_DMA_VA, cp_stub_want, WFM2_CP_STUB_DMA_LEN)) ok = 0;
        }
        /* 2. Map AP 20 KB gap (W^X: relays RX, .text/.rodata RX, .data/.bss RW) */
        if (ok) {
            i64 rm = sys_mmap(relay_base, WFM2_AP_MAP_SIZE, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
            if (!MAPPED(rm) || (u64)rm != relay_base) {
                puts_("!! AP gap mmap failed\n");
                ok = 0;
            } else {
                ap_gap_mapped = 1;
                u8 stub[16];
                for (u32 i = 0; i < WFM2_AP_HOOK_COUNT; i++) {
                    build_relay_stub(stub, body_base + WFM2_AP_HOOKS[i].vec_off);
                    mem_copy((void *)(relay_base + (u64)i * 16u), stub, 16);
                }
                mem_copy((void *)body_base, WFM2_AP_BIN, WFM2_AP_TEXT_RO_LEN);
                mem_zero((void *)data_base, 0x1000u);
                mem_copy((void *)data_base, WFM2_AP_BIN + WFM2_AP_DATA_OFF, WFM2_AP_DATA_LEN);
                fill_ap_env(body_base + WFM2_AP_ENV_OFF, appfw_base);
                sync_icache(relay_base, 0x1000u);
                sync_icache(body_base, WFM2_AP_DATA_OFF);
                if (sys_mprotect(relay_base, WFM2_AP_DATA_OFF + 0x1000u, PROT_READ | PROT_EXEC) != 0) {
                    puts_("!! AP gap mprotect(RX) failed\n");
                    ok = 0;
                }
            }
        }
        /* 3. Patch 5 CP hooks */
        for (u32 i = 0; ok && i < WFM2_CP_HOOK_COUNT; i++) {
            u64 line_va = WFM2_CP_HOOKS[i].va & ~63ULL;
            cp_hooks_done++;
            if (!cp_write_lines_verify(fn_xfer, dmm_phys, bounce, line_va, cp_hook_want[i], 64)) {
                puts_("!! CP hook write/readback failed; rolling back\n");
                ok = 0;
                break;
            }
        }
        /* 4. Patch 5 AP hooks via COW mprotect(RWX) + I-cache sync + mprotect(RX) */
        for (u32 i = 0; ok && i < WFM2_AP_HOOK_COUNT; i++) {
            ap_hooks_done++;
            if (!write_rx_word(appfw_base + WFM2_AP_HOOKS[i].va, WFM2_AP_HOOKS[i].new_word)) {
                puts_("!! AP hook mprotect/write/readback failed; rolling back\n");
                ok = 0;
                break;
            }
        }
        if (!ok) {
            while (ap_hooks_done > 0) {
                ap_hooks_done--;
                (void)write_rx_word(appfw_base + WFM2_AP_HOOKS[ap_hooks_done].va,
                                    WFM2_AP_HOOKS[ap_hooks_done].old_word);
            }
            while (cp_hooks_done > 0) {
                cp_hooks_done--;
                u64 line_va = WFM2_CP_HOOKS[cp_hooks_done].va & ~63ULL;
                (void)cp_write_lines_verify(fn_xfer, dmm_phys, bounce, line_va, cp_hook_orig[cp_hooks_done], 64);
            }
            if (ap_gap_mapped) (void)sys_munmap(relay_base, WFM2_AP_MAP_SIZE);
            if (cp_stub_done)  (void)cp_write_lines_verify(fn_xfer, dmm_phys, bounce, WFM2_CP_STUB_DMA_VA, cp_stub_orig, WFM2_CP_STUB_DMA_LEN);
            if (cp_pay_done)   (void)cp_write_lines_verify(fn_xfer, dmm_phys, bounce, WFM2_CP_PAY_VA, cp_pay_orig, WFM2_CP_PAY_PADDED);
            if (cp_rw_done)    (void)cp_write_lines_verify(fn_xfer, dmm_phys, bounce, WFM2_CP_RW_VA, cp_rw_orig, WFM2_CP_RW_LEN);
        }
#else
        /* Putback order: restore hooks FIRST, then unmap AP gap and zero CP caves! */
        for (u32 i = 0; ok && i < WFM2_AP_HOOK_COUNT; i++) {
            ap_hooks_done++;
            if (!write_rx_word(appfw_base + WFM2_AP_HOOKS[i].va, WFM2_AP_HOOKS[i].old_word)) {
                puts_("!! AP hook restore failed; rolling back\n");
                ok = 0;
                break;
            }
        }
        for (u32 i = 0; ok && i < WFM2_CP_HOOK_COUNT; i++) {
            u64 line_va = WFM2_CP_HOOKS[i].va & ~63ULL;
            cp_hooks_done++;
            if (!cp_write_lines_verify(fn_xfer, dmm_phys, bounce, line_va, cp_hook_want[i], 64)) {
                puts_("!! CP hook restore failed; rolling back\n");
                ok = 0;
                break;
            }
        }
        if (ok) {
            cp_stub_done = 1;
            if (!cp_write_lines_verify(fn_xfer, dmm_phys, bounce, WFM2_CP_STUB_DMA_VA, cp_stub_want, WFM2_CP_STUB_DMA_LEN)) ok = 0;
        }
        if (ok) {
            cp_pay_done = 1;
            if (!cp_write_lines_verify(fn_xfer, dmm_phys, bounce, WFM2_CP_PAY_VA, cp_pay_want, WFM2_CP_PAY_PADDED)) ok = 0;
        }
        if (ok) {
            cp_rw_done = 1;
            if (!cp_write_lines_verify(fn_xfer, dmm_phys, bounce, WFM2_CP_RW_VA, cp_rw_zero, WFM2_CP_RW_LEN)) ok = 0;
        }
        if (ok && sys_munmap(relay_base, WFM2_AP_MAP_SIZE) != 0) {
            puts_("!! AP gap munmap failed\n");
            ok = 0;
        }
        if (!ok) {
            if (cp_rw_done)   (void)cp_write_lines_verify(fn_xfer, dmm_phys, bounce, WFM2_CP_RW_VA, cp_rw_orig, WFM2_CP_RW_LEN);
            if (cp_pay_done)  (void)cp_write_lines_verify(fn_xfer, dmm_phys, bounce, WFM2_CP_PAY_VA, cp_pay_orig, WFM2_CP_PAY_PADDED);
            if (cp_stub_done) (void)cp_write_lines_verify(fn_xfer, dmm_phys, bounce, WFM2_CP_STUB_DMA_VA, cp_stub_orig, WFM2_CP_STUB_DMA_LEN);
            while (cp_hooks_done > 0) {
                cp_hooks_done--;
                u64 line_va = WFM2_CP_HOOKS[cp_hooks_done].va & ~63ULL;
                (void)cp_write_lines_verify(fn_xfer, dmm_phys, bounce, line_va, cp_hook_orig[cp_hooks_done], 64);
            }
            while (ap_hooks_done > 0) {
                ap_hooks_done--;
                (void)write_rx_word(appfw_base + WFM2_AP_HOOKS[ap_hooks_done].va,
                                    WFM2_AP_HOOKS[ap_hooks_done].new_word);
            }
        }
#endif
    }

    puts_(ok ? "VERDICT READY (written and read back)\n" : "VERDICT NOT READY (see above)\n");
    puts_("== done\n");

cleanup:
    if (dmm_map) (void)sys_munmap(dmm_map, dmm_map_len);
    if (mem_fd >= 0) (void)sys_close(mem_fd);
    if (dmm_handle && fn_free) fn_free(dmm_handle);
    sys_close((int)rfd);
    out_fd = -1;
}

__attribute__((constructor)) static void wfm2_jit_ctor(void) {
    run_step();
}
