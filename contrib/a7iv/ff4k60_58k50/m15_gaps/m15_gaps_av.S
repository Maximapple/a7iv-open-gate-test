
.text
.balign 4

/* Hook A: allow SRC0 resize for 3824x2160 -> {1280x720, 1920x1080} at <= 60 fps */
.global hook_src0_can_resize
.type hook_src0_can_resize, %function
hook_src0_can_resize:
    ldr  w9, [x0]
    mov  w10, #3824
    cmp  w9, w10
    b.ne .La_stock
    ldr  w8, [x0, #4]
    mov  w10, #2160
    cmp  w8, w10
    b.ne .La_stock
    ldr  w10, [x1]
    ldr  w11, [x1, #4]
    cmp  w10, #1280
    b.ne .La_chk1080
    cmp  w11, #720
    b.eq .La_fps
    b    .La_stock
.La_chk1080:
    cmp  w10, #1920
    b.ne .La_stock
    cmp  w11, #1080
    b.ne .La_stock
.La_fps:
    ldr  w13, [x0, #0x10]
    cbz  w13, .La_ok
    ldr  w12, [x0, #0xc]
    udiv w12, w12, w13
    cmp  w12, #60
    b.hi .La_stock
.La_ok:
    mov  w0, #1
    ret
.La_stock:
    b    src0_a_ret

/* Hook B: treat 3824x2160 input width as 3840 for 4-px aligned 1280x720 / 1920x1080 */
.global hook_src0_rc_size
.type hook_src0_rc_size, %function
hook_src0_rc_size:
    ldrh w9, [x19, #0x2fe]
    mov  w10, #3824
    cmp  w9, w10
    b.ne 1f
    mov  w10, #2160
    cmp  w8, w10
    b.ne 1f
    mov  w9, #3840
1:
    b    src0_b_ret

/* Hook C: redirect SRC0 alloc from pool 0x488 -> 0x487 when out <= 1920x1080 */
.global hook_src0_rc_alloc
.type hook_src0_rc_alloc, %function
hook_src0_rc_alloc:
    ldr  w2, [x19, #0x2c8]
    cmp  w2, #0x488
    b.ne 1f
    ldr  w9, [x20, #0x98]
    cmp  w9, #1920
    b.hi 1f
    ldr  w9, [x20, #0x9c]
    cmp  w9, #1080
    b.hi 1f
    mov  w2, #0x487
1:
    b    src0_c_ret

/* Hook D: redirect SRC0 completion pool 0x488 -> 0x487 when out <= 1920x1080 */
.global hook_src0_rc_comp
.type hook_src0_rc_comp, %function
hook_src0_rc_comp:
    ldr  w8, [x23, #0x98]
    ldr  w9, [x19, #0x2c8]
    cmp  w9, #0x488
    b.ne 1f
    cmp  w8, #1920
    b.hi 1f
    ldr  w9, [x23, #0x9c]
    cmp  w9, #1080
    b.hi 1f
    mov  w9, #0x487
    str  w9, [x19, #0x2c8]
1:
    b    src0_d_ret
.section .note.GNU-stack,"",%progbits
