/* SPDX-License-Identifier: GPL-3.0-only */
/* Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>; Copyright (C) 2026 Maximapple (contributor; see NOTICE) */
/* A7 IV 6.02 start-up loader: RAM result-file helper shared by a7ivboot_put, a7ivboot_ctl, and a7ivboot_mp. */
#ifndef A7IVBOOT_OUT_H
#define A7IVBOOT_OUT_H
#include "a7ivboot_sys.h"

#ifndef LEVEL
#error "build with -DLEVEL=<step level number>"
#endif
#define RESULT_PATH "/tmp_wbshd/readcheck_result.txt"
#define STAGE "/tmp_wbshd/a7ivboot"         /* RAM: staged loader files */
#define FLASH "/etc/a7ivboot"               /* flash (nflasha10): installed loader folder */
#define PRELOAD "/etc/ld.so.preload"
#define PRELOAD_TEXT FLASH "/a7ivboot_hook.so\n"
#define RUN_LOG "/tmp_wbshd/a7ivboot.log"
#define OUT_CAP (1024 * 1024)

static int out_fd = -1;
static u64 out_total;

static void put(const char *s)
{
    u64 n = slen(s);
    if (out_fd < 0 || out_total + n > OUT_CAP) return;
    if (sys_write(out_fd, s, n) != (i64)n) { sys_close(out_fd); out_fd = -1; return; }
    out_total += n;
}
__attribute__((unused)) static void putn(i64 v)
{
    char t[24]; u64 k = 0;
    if (v < 0) { t[k++] = '-'; v = -v; }
    utoa((u64)v, t + k);
    put(t);
}
__attribute__((unused)) static void putx(u64 v)
{
    char b[19]; u64 k = 0;
    put("0x");
    if (!v) { put("0"); return; }
    while (v) { u8 d = (u8)(v & 0xf); b[k++] = (char)(d < 10 ? '0' + d : 'a' + d - 10); v >>= 4; }
    while (k) { char c[2] = { b[--k], 0 }; put(c); }
}
__attribute__((unused)) static void puttext(const u8 *b, u64 n)
{
    char t[2]; t[1] = 0;
    for (u64 i = 0; i < n; i++) { t[0] = (b[i] == '\n' || (b[i] >= 32 && b[i] < 127)) ? (char)b[i] : '.'; put(t); }
}

static int out_begin(const char *title)
{
    i64 fd = sys_open(RESULT_PATH, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return 0;
    out_fd = (int)fd;
#define OUT_STR2(x) #x
#define OUT_STR(x) OUT_STR2(x)
    put("readcheck 1 level " OUT_STR(LEVEL) "\neuid "); putn(sc(NR_geteuid, 0, 0, 0, 0, 0, 0)); put("\n== level " OUT_STR(LEVEL) ": "); put(title); put("\n");
    return 1;
}
static void out_end(void)
{
    put("== done, bytes written before this line: "); putn((i64)out_total); put("\n");
    if (out_fd >= 0) sys_close(out_fd);
    out_fd = -1;
}

__attribute__((unused)) static i64 slurp(const char *path, u8 *buf, u64 cap)
{
    i64 fd = sys_open(path, O_RDONLY, 0), r;
    u64 n = 0;
    if (fd < 0) return -1;
    while ((r = sys_read(fd, buf + n, cap - n)) > 0) n += (u64)r;
    if (r == 0 && n == cap) { u8 one; if (sys_read(fd, &one, 1) > 0) { sys_close(fd); return -2; } }
    sys_close(fd);
    return r < 0 ? -1 : (i64)n;
}

#endif
