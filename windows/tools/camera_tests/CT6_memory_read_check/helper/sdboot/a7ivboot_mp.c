/* SPDX-License-Identifier: GPL-3.0-only */
/* Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>; Copyright (C) 2026 Maximapple (contributor; see NOTICE) */
/* a7ivboot_mp: freestanding AArch64 outside-im.elf main-processor step engine for A7 IV 6.02 (LEVEL 18/19/20).
 * Reads/writes kernel av-cam.bin via /dev/mem (AVCAM_PHYS) and im.elf's libmpr.so via /proc/<pid>/maps + /proc/<pid>/mem.
 * Guarded pass-before-write with atomic reverse rollback on any failure. */
#include "a7ivboot_out.h"
#include MP_H

#ifndef AVCAM_PHYS
#define AVCAM_PHYS 0x401000000UL
#endif
#ifndef TEST_ROOT
#define TEST_ROOT ""
#endif

#define N_AV (sizeof mp_av / sizeof mp_av[0])
#define N_LM (sizeof mp_lm / sizeof mp_lm[0])

static char app_maps[48], app_mem[48];
static i64 app_pid;

static int parse_hex_u64(const char *s, u64 *out, u64 *adv)
{
    u64 v = 0, i = 0;
    for (; s[i]; i++) {
        char c = s[i];
        u8 d;
        if (c >= '0' && c <= '9') d = (u8)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (u8)(10 + c - 'a');
        else if (c >= 'A' && c <= 'F') d = (u8)(10 + c - 'A');
        else break;
        v = (v << 4) | d;
    }
    if (!i) return 0;
    *out = v;
    *adv = i;
    return 1;
}

static int app_find(void)
{
    static u8 d[4096];
    static char one[16];
    static const char want[] = "im.elf";
    char p[48], c[24];
    int count = 0;
    i64 fd = sys_open(TEST_ROOT "/proc", O_RDONLY | O_DIRECTORY, 0), n;
    if (fd < 0) return 0;
    while ((n = sc(NR_getdents64, fd, (i64)d, sizeof d, 0, 0, 0)) > 0)
        for (i64 q = 0; q < n; ) {
            u16 reclen = *(const u16 *)(d + q + 16);
            if (reclen == 0) break;
            const char *nm = (const char *)d + q + 19;
            u64 len = 0; int digits = 1;
            for (; nm[len]; len++) if (nm[len] < '0' || nm[len] > '9') digits = 0;
            if (digits && len > 0 && len < 12) {
                if (join(p, sizeof p, TEST_ROOT "/proc/", nm) && join(p + slen(p), sizeof p - slen(p), "", "/comm")) {
                    i64 cf = sys_open(p, O_RDONLY, 0);
                    if (cf >= 0) {
                        i64 r = sys_read(cf, c, sizeof c - 1);
                        sys_close(cf);
                        if (r > 0 && c[r - 1] == '\n') r--;
                        if (r == (i64)(sizeof want - 1) && same((const u8 *)c, (const u8 *)want, (u64)r)) {
                            if (!count) for (u64 k = 0; k <= len; k++) one[k] = nm[k];
                            count++;
                        }
                    }
                }
            }
            q += reclen;
        }
    sys_close(fd);
    if (count != 1) return count > 1 ? -1 : 0;
    app_pid = 0;
    for (u64 k = 0; one[k]; k++) app_pid = app_pid * 10 + (one[k] - '0');
    if (!join(app_maps, sizeof app_maps, TEST_ROOT "/proc/", one) || !join(app_maps + slen(app_maps), sizeof app_maps - slen(app_maps), "", "/maps")) return 0;
    if (!join(app_mem, sizeof app_mem, TEST_ROOT "/proc/", one) || !join(app_mem + slen(app_mem), sizeof app_mem - slen(app_mem), "", "/mem")) return 0;
    return 1;
}

static int ends_with(const char *s, u64 slen_v, const char *suf)
{
    u64 m = slen(suf);
    if (slen_v < m) return 0;
    return same((const u8 *)s + slen_v - m, (const u8 *)suf, m);
}

static int find_libmpr(u64 *lo_out, u64 *hi_out, char perms[8])
{
    static u8 buf[4096];
    static char line[512];
    i64 fd = sys_open(app_maps, O_RDONLY, 0);
    if (fd < 0) return 0;
    u64 n = 0; int found = 0;
    for (;;) {
        i64 r = sys_read(fd, buf, sizeof buf);
        if (r <= 0) break;
        for (i64 k = 0; k < r; k++) {
            char ch = (char)buf[k];
            if (ch == '\n' || n + 1 >= sizeof line) {
                line[n] = 0;
                u64 lo = 0, hi = 0, off = 0, a = 0, adv = 0;
                if (parse_hex_u64(line + a, &lo, &adv)) {
                    a += adv;
                    if (line[a] == '-') {
                        a++;
                        if (parse_hex_u64(line + a, &hi, &adv)) {
                            a += adv;
                            if (line[a] == ' ') {
                                a++;
                                u64 pi = 0;
                                while (line[a] && line[a] != ' ' && pi < 7) perms[pi++] = line[a++];
                                perms[pi] = 0;
                                if (line[a] == ' ') {
                                    a++;
                                    if (parse_hex_u64(line + a, &off, &adv) && off == 0 && ends_with(line, n, "/libmpr.so")) {
                                        *lo_out = lo; *hi_out = hi; found = 1;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
                n = 0;
            } else {
                line[n++] = ch;
            }
        }
        if (found) break;
    }
    sys_close(fd);
    return found;
}

static int app_get(int pm, u64 addr, u8 *out, u32 len)
{
    return sc(NR_pread64, pm, (i64)out, (i64)len, (i64)addr, 0, 0) == (i64)len;
}

__attribute__((unused)) static int app_put(int pm, u64 addr, const u8 *in, u32 len)
{
    u8 back[16];
    if (len > 16 || sc(NR_pwrite64, pm, (i64)in, (i64)len, (i64)addr, 0, 0) != (i64)len) return 0;
    return app_get(pm, addr, back, len) && same(back, in, len);
}

__attribute__((unused)) static void av_write(volatile u8 *av, u64 rel, const u8 *src, u32 len)
{
    for (u32 k = 0; k < len; k++) av[rel + k] = src[k];
}

static int av_verify(const volatile u8 *av, u64 rel, const u8 *want, u32 len)
{
    for (u32 k = 0; k < len; k++) if (av[rel + k] != want[k]) return 0;
    return 1;
}

static int av_verify_both(const volatile u8 *av, int av_fd, u64 off, u64 rel, const u8 *want, u32 len)
{
    u8 kbuf[16];
    if (!av_verify(av, rel, want, len)) return 0;
    if (len > sizeof kbuf || sc(NR_pread64, av_fd, (i64)kbuf, (i64)len, (i64)((u64)AVCAM_PHYS + off), 0, 0) != (i64)len) return 0;
    return same(kbuf, want, len);
}

static void run(void)
{
    const char *verb = LEVEL == 18 ? "read-only" : LEVEL == 19 ? "apply" : "put back";
    if (!out_begin("main-processor sites of " MP_DESIGN)) return;
    put("== level "); putn(LEVEL); put(": "); put(verb); put(" the main-processor sites of " MP_DESIGN "\n");

    int app_ok = app_find();
    if (app_ok != 1) {
        put("!! not exactly one process is named im.elf (see above)");
        put(LEVEL == 18 ? "\n== level 18 verdict: NOT READY: see the lines above\n" : "; nothing is written\n");
        out_end();
        return;
    }
    put("outside build: im.elf is process "); putn(app_pid); put("\n");

    u64 lo = 0, hi = 0; char perms[8] = {0};
    if (!find_libmpr(&lo, &hi, perms)) {
        put("!! libmpr.so is not in the camera application's list of mappings");
        put(LEVEL == 18 ? "\n== level 18 verdict: NOT READY: see the lines above\n" : "; nothing is written\n");
        out_end();
        return;
    }
    if (perms[0] != 'r') {
        put("!! the mapping of libmpr.so is not readable; nothing is written\n");
        out_end();
        return;
    }

    /* Read-write without O_SYNC: for memory the kernel holds in its linear map this gives an
     * ordinary cached mapping matching c2boot_mp_gen.c / zvboot_mp_gen.c (O_SYNC causes cache-type mismatch). */
    i64 av_fd = sys_open(TEST_ROOT "/dev/mem", LEVEL == 18 ? O_RDONLY : O_RDWR, 0);
    if (av_fd < 0) {
        put("!! /dev/mem open failed "); putn(av_fd);
        put(LEVEL == 18 ? "\n== level 18 verdict: NOT READY: see the lines above\n" : "; nothing is written\n");
        out_end();
        return;
    }
    i64 av_map = sc(NR_mmap, 0, (i64)MP_AV_BYTES, LEVEL == 18 ? PROT_READ : (PROT_READ | PROT_WRITE), MAP_SHARED, av_fd, (i64)(AVCAM_PHYS + MP_AV_FIRST));
    if (av_map < 0 && (u64)av_map > (u64)-4096L) {
        put("!! mmap of the av-cam.bin tables failed\n");
        sys_close((int)av_fd);
        out_end();
        return;
    }
    volatile u8 *av = (volatile u8 *)av_map;

    i64 pm_fd = sys_open(app_mem, LEVEL == 18 ? O_RDONLY : O_RDWR, 0);
    if (pm_fd < 0) {
        put("!! the camera application's memory file could not be opened "); putn(pm_fd); put("\n");
        sc(NR_munmap, av_map, (i64)MP_AV_BYTES, 0, 0, 0, 0);
        sys_close((int)av_fd);
        out_end();
        return;
    }

#if LEVEL == 18
    u32 stock_n = 0, target_n = 0, other_n = 0, bad_g = 0;
    for (u64 i = 0; i < N_AV; i++) {
        const struct mp_site *e = &mp_av[i];
        u64 rel = e->off - MP_AV_FIRST;
        if (e->len > 16 || e->off < MP_AV_FIRST || rel + e->len > MP_AV_BYTES) { bad_g++; continue; }
        if (e->kind == 0) { if (!av_verify_both(av, (int)av_fd, e->off, rel, e->stock, e->len)) bad_g++; }
        else {
            if (av_verify_both(av, (int)av_fd, e->off, rel, e->stock, e->len)) stock_n++;
            else if (av_verify_both(av, (int)av_fd, e->off, rel, e->changed, e->len)) target_n++;
            else other_n++;
        }
    }
    for (u64 i = 0; i < N_LM; i++) {
        const struct mp_site *e = &mp_lm[i];
        u8 got[16];
        if (e->len > 16 || e->off + e->len > hi - lo || !app_get((int)pm_fd, lo + e->off, got, e->len)) { other_n++; continue; }
        if (e->kind == 0) { if (!same(got, e->stock, e->len)) bad_g++; }
        else {
            if (same(got, e->stock, e->len)) stock_n++;
            else if (same(got, e->changed, e->len)) target_n++;
            else other_n++;
        }
    }
    put("av-cam.bin + libmpr.so: stock="); putn((i64)stock_n); put(" target="); putn((i64)target_n);
    put(" other="); putn((i64)other_n); put(" bad_guards="); putn((i64)bad_g); put("\n");
    if (!bad_g && !other_n && !target_n && stock_n > 0)
        put("== level 18 verdict: READY: all sites hold stock bytes\n");
    else if (!bad_g && !other_n && !stock_n && target_n > 0)
        put("== level 18 verdict: APPLIED: all sites hold target bytes\n");
    else
        put("== level 18 verdict: NOT READY: see the lines above\n");
#else
    static u8 do_av[N_AV], do_lm[N_LM], done_av[N_AV], done_lm[N_LM];
    u32 n_todo = 0;
    for (u64 i = 0; i < N_AV; i++) {
        const struct mp_site *e = &mp_av[i];
        u64 rel = e->off - MP_AV_FIRST;
        const u8 *want = LEVEL == 19 ? e->changed : e->stock;
        const u8 *other = LEVEL == 19 ? e->stock : e->changed;
        if (e->len > 16 || e->off < MP_AV_FIRST || rel + e->len > MP_AV_BYTES) {
            put("!! av site outside mapped window; nothing is written\n"); goto cleanup;
        }
        if (e->kind == 0) {
            if (!av_verify_both(av, (int)av_fd, e->off, rel, e->stock, e->len)) {
                put("!! av guard at "); putx(e->off); put(" mismatch; nothing is written\n"); goto cleanup;
            }
            do_av[i] = 0;
        } else if (av_verify_both(av, (int)av_fd, e->off, rel, want, e->len)) {
            do_av[i] = 0;
        } else if (av_verify_both(av, (int)av_fd, e->off, rel, other, e->len)) {
            do_av[i] = 1; n_todo++;
        } else {
            put("!! av site at "); putx(e->off); put(" holds unexpected bytes; nothing is written\n"); goto cleanup;
        }
    }
    for (u64 i = 0; i < N_LM; i++) {
        const struct mp_site *e = &mp_lm[i];
        const u8 *want = LEVEL == 19 ? e->changed : e->stock;
        const u8 *other = LEVEL == 19 ? e->stock : e->changed;
        u8 got[16];
        if (e->len > 16 || e->off + e->len > hi - lo || !app_get((int)pm_fd, lo + e->off, got, e->len)) {
            put("!! lm site unreadable; nothing is written\n"); goto cleanup;
        }
        if (e->kind == 0) {
            if (!same(got, e->stock, e->len)) {
                put("!! lm guard at "); putx(e->off); put(" mismatch; nothing is written\n"); goto cleanup;
            }
            do_lm[i] = 0;
        } else if (same(got, want, e->len)) {
            do_lm[i] = 0;
        } else if (same(got, other, e->len)) {
            do_lm[i] = 1; n_todo++;
        } else {
            put("!! lm site at "); putx(e->off); put(" holds unexpected bytes; nothing is written\n"); goto cleanup;
        }
    }
    put("checks passed: every guard is as in the file, every site holds one of the two sets of bytes\n");
    if (!n_todo) {
        put("NOTHING TO DO: every site already holds the target bytes\n");
        goto cleanup;
    }

    int failed = 0;
    for (u64 i = 0; i < N_AV; i++) {
        if (!do_av[i]) continue;
        const struct mp_site *e = &mp_av[i];
        const u8 *want = LEVEL == 19 ? e->changed : e->stock;
        u64 rel = e->off - MP_AV_FIRST;
        av_write(av, rel, want, e->len);
        done_av[i] = 1;
        if (!av_verify_both(av, (int)av_fd, e->off, rel, want, e->len)) { failed = 1; break; }
    }
    if (!failed) {
        for (u64 i = 0; i < N_LM; i++) {
            if (!do_lm[i]) continue;
            const struct mp_site *e = &mp_lm[i];
            const u8 *want = LEVEL == 19 ? e->changed : e->stock;
            if (!app_put((int)pm_fd, lo + e->off, want, e->len)) { failed = 1; break; }
            done_lm[i] = 1;
        }
    }
    if (failed) {
        int uok = 1;
        for (u64 i = N_LM; i > 0; i--) {
            if (!done_lm[i - 1]) continue;
            const struct mp_site *e = &mp_lm[i - 1];
            const u8 *orig = LEVEL == 19 ? e->stock : e->changed;
            if (!app_put((int)pm_fd, lo + e->off, orig, e->len)) uok = 0;
        }
        for (u64 i = N_AV; i > 0; i--) {
            if (!done_av[i - 1]) continue;
            const struct mp_site *e = &mp_av[i - 1];
            const u8 *orig = LEVEL == 19 ? e->stock : e->changed;
            u64 rel = e->off - MP_AV_FIRST;
            av_write(av, rel, orig, e->len);
            if (!av_verify_both(av, (int)av_fd, e->off, rel, orig, e->len)) uok = 0;
        }
        put(uok ? "NOT DONE: a step failed; every site this run touched was put back\n" : "!! UNDO INCOMPLETE\n");
    } else {
        put("DONE: every site holds the target bytes ("); put(verb); put(")\n");
    }

cleanup:
    (void)0;
#endif
    sys_close((int)pm_fd);
    sc(NR_munmap, av_map, (i64)MP_AV_BYTES, 0, 0, 0, 0);
    sys_close((int)av_fd);
    out_end();
}

__attribute__((constructor)) static void a7ivboot_mp_init(void) { run(); }
