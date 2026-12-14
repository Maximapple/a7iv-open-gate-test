/* SPDX-License-Identifier: GPL-3.0-only */
/* Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>; Copyright (C) 2026 Maximapple (contributor; see NOTICE) */
/* A7 IV 6.02 start-up hook (AGENTS.md Rules D & E):
 * ONLY tries the atomic O_CREAT|O_EXCL RAM claim, double-forks, checks compiled-in SHA-256 manifest,
 * and execs static freestanding /etc/a7ivboot/a7ivboot_helper. All Rules A/B/C/D checks sit inside a7ivboot_helper. */
#include "a7ivboot_sys.h"
#include "a7ivboot_manifest.h"

#ifndef HOOK_DIR
#define HOOK_DIR "/etc/a7ivboot"
#endif
#ifndef RUN_DIR
#define RUN_DIR "/tmp_wbshd"
#endif
#define STATS "/sys/kernel/debug/suspend_stats"
#define LOG RUN_DIR "/a7ivboot.log"
#define HELPER HOOK_DIR "/a7ivboot_helper"
#define MAX_FILE (256 * 1024)

static void say(const char *a, const char *b)
{
    i64 fd = sys_open(LOG, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd < 0) return;
    sys_write(fd, "hook: ", 6);
    sys_write(fd, a, slen(a));
    sys_write(fd, b, slen(b));
    sys_write(fd, "\n", 1);
    sys_close(fd);
}

static u64 power_on_number(void)
{
    static const char want[] = "success: ";
    char b[32];
    u64 v = 0, k = sizeof want - 1;
    i64 fd = sys_open(STATS, O_RDONLY, 0);
    if (fd < 0) return 0;
    i64 n = sys_read(fd, b, sizeof b);
    sys_close(fd);
    if (n < (i64)k + 1) return 0;
    for (u64 i = 0; i < k; i++) if (b[i] != want[i]) return 0;
    if (b[k] < '0' || b[k] > '9') return 0;
    for (; k < (u64)n && b[k] >= '0' && b[k] <= '9'; k++) {
        if (v > 100000000UL) return 0;
        v = v * 10 + (u64)(b[k] - '0');
    }
    return v;
}

static int installed_as_built(void)
{
    char path[160];
    u8 got[32];
    for (u64 i = 0; i < sizeof a7ivboot_files / sizeof a7ivboot_files[0]; i++) {
        const struct a7ivboot_file *f = &a7ivboot_files[i];
        if (!join(path, sizeof path, HOOK_DIR "/", f->name)) return 0;
        if (sha_file(path, MAX_FILE, got) != (i64)f->size || !same(got, f->sha256, 32)) {
            say("not this build's file, nothing started: ", f->name);
            return 0;
        }
    }
    return 1;
}

static void helper(const char *number) __attribute__((noreturn));
static void helper(const char *number)
{
    for (int fd = 0; fd < 1024; fd++) sys_close(fd);
    if (sys_open("/dev/null", O_RDWR, 0) == 0) {
        sc(NR_dup3, 0, 1, 0, 0, 0, 0);
        sc(NR_dup3, 0, 2, 0, 0, 0, 0);
    }
    sc(NR_setsid, 0, 0, 0, 0, 0, 0);
    if (installed_as_built()) {
        const char *argv[] = { HELPER, HOOK_DIR, number, A7IVBOOT_BUILD, 0 };
        const char *envp[] = { "PATH=/sbin:/bin:/usr/sbin:/usr/bin", "HOME=/", 0 };
        sc(NR_execve, (i64)HELPER, (i64)argv, (i64)envp, 0, 0, 0);
        say("a7ivboot_helper could not be started; power-on ", number);
    }
    sc(NR_exit_group, 0, 0, 0, 0, 0, 0);
    for (;;) { }
}

__attribute__((constructor)) static void a7ivboot_hook(void)
{
    char name[64], number[24];
    u64 n = power_on_number();
    utoa(n, number);
    if (!join(name, sizeof name, RUN_DIR "/a7ivboot.g", number)) return;
#ifdef BROKEN_CLAIM
    /* Emulation-only test build for AGENTS.md section 5.3: Rule D deliberately broken so every program wins. */
    i64 fd = sys_open(name, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return;
#else
    i64 fd = sys_open(name, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return;
#endif
    sys_close(fd);
    i64 pid = sc(NR_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (pid == 0) {
        if (sc(NR_clone, SIGCHLD, 0, 0, 0, 0, 0) == 0) helper(number);
        sc(NR_exit_group, 0, 0, 0, 0, 0, 0);
    }
    if (pid > 0) sc(NR_wait4, pid, 0, 0, 0, 0, 0);
}
