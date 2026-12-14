/* SPDX-License-Identifier: GPL-3.0-only */
/* Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>; Copyright (C) 2026 Maximapple (contributor; see NOTICE) */
/* a7ivboot_put: stage one piece of one loader file to /tmp_wbshd/a7ivboot (RAM disk only; zero flash writes). */
#include "a7ivboot_out.h"
#include PUT_H

#define CHUNK (sizeof put_bytes)
static u8 back[PUT_TOTAL > 0 ? PUT_TOTAL : 1];

__attribute__((constructor)) static void a7ivboot_put(void)
{
    if (!out_begin("bring " PUT_NAME " to the RAM disk (" STAGE "), a piece of the start-up loader; no flash is written")) return;
    const char *part = STAGE "/" PUT_NAME ".part", *final = STAGE "/" PUT_NAME;
    i64 r = sys_mkdir(STAGE, 0700);
    if (r < 0 && r != -EEXIST) { put("!! the folder " STAGE " could not be made ("); putn(r); put("); nothing is written\n"); out_end(); return; }
    if (PUT_OFFSET) {
        i64 have = slurp(part, back, sizeof back);
        if (have != (i64)PUT_OFFSET) {
            put("!! this is the piece from byte "); putn((i64)PUT_OFFSET); put(", and the file on the RAM disk holds "); putn(have);
            put(" bytes (-1: none): send the pieces in order; nothing is written\n");
            out_end(); return;
        }
    }
    i64 fd = sys_open(part, PUT_OFFSET ? (O_WRONLY | O_APPEND) : (O_WRONLY | O_CREAT | O_TRUNC), 0700);
    if (fd < 0) { put("!! the file could not be opened for writing ("); putn(fd); put("); nothing is written\n"); out_end(); return; }
    i64 w = sys_write(fd, put_bytes, CHUNK);
    sys_close(fd);
    i64 have = slurp(part, back, sizeof back);
    if (w != (i64)CHUNK || have != (i64)(PUT_OFFSET + CHUNK) || !same(back + PUT_OFFSET, put_bytes, CHUNK)) {
        sys_unlink(part);
        put("NOT DONE: the piece did not read back as sent (written "); putn(w); put(", file "); putn(have); put(" bytes); the unfinished file was removed\n");
        out_end(); return;
    }
    if (PUT_OFFSET + CHUNK < PUT_TOTAL) {
        put("DONE: " PUT_NAME ": bytes "); putn((i64)PUT_OFFSET); put(" to "); putn((i64)(PUT_OFFSET + CHUNK)); put(" of "); putn((i64)PUT_TOTAL);
        put(" are on the RAM disk; the next piece is still to come\n");
    } else {
        r = sc(NR_renameat, AT_FDCWD, (i64)part, AT_FDCWD, (i64)final, 0, 0);
        if (r < 0) { put("NOT DONE: the finished file could not be given its name ("); putn(r); put(")\n"); out_end(); return; }
        put("DONE: " PUT_NAME " is on the RAM disk, whole ("); putn((i64)PUT_TOTAL); put(" bytes, read back and compared)\n");
    }
    out_end();
}
