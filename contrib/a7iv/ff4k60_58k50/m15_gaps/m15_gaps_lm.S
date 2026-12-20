
.text
.balign 4

.global hook_comb8_res
.type hook_comb8_res, %function
hook_comb8_res:
    cmp  w19, #8
    b.ne 1f
    mov  w19, #2
    b    comb8_res_ret
1:
    ldrb w19, [x0, w19, uxtw]
    b    comb8_res_ret

.global hook_mpf_pql_hevc
.type hook_mpf_pql_hevc, %function
hook_mpf_pql_hevc:
    cmp  w3, #2
    b.ne 2f
    cmp  w2, #4
    b.eq 1f
    cmp  w2, #5
    b.ne 2f
    mov  w0, #0x2e
    str  w0, [x4]
    ret
1:
    mov  w0, #0x2c
    str  w0, [x4]
    ret
2:
    adrp x0, mpf_hevc_tbl
    add  x0, x0, :lo12:mpf_hevc_tbl
    mov  w1, #0xc
    b    mpf_pql_loop

.global hook_vct_enum
.type hook_vct_enum, %function
hook_vct_enum:
    ldrh w0, [x19, #0x3c]
    cmp  w0, #0x780
    b.ne .L_ve_stock
    ldrh w1, [x19, #0x3e]
    cmp  w1, #0x438
    b.ne .L_ve_stock
    ldr  w9, [x19, #8]
    ldr  w10, [x19, #0x14]
    cmp  w10, #4
    b.eq .L_ve_l4
    cmp  w10, #5
    b.ne .L_ve_stock
    cmp  w9, #1
    b.eq .L_ve_9c
    cmp  w9, #2
    b.ne .L_ve_stock
    mov  w20, #0x9d
    b    vct_enum_ret
.L_ve_9c:
    mov  w20, #0x9c
    b    vct_enum_ret
.L_ve_l4:
    cmp  w9, #1
    b.eq .L_ve_9a
    cmp  w9, #2
    b.ne .L_ve_stock
    mov  w20, #0x9b
    b    vct_enum_ret
.L_ve_9a:
    mov  w20, #0x9a
    b    vct_enum_ret
.L_ve_stock:
    b    vct_enum_stock

.global hook_vct_str
.type hook_vct_str, %function
hook_vct_str:
    ldr  w9, [x0]
    sub  w10, w9, #0x9a
    cmp  w10, #3
    b.hi .L_vs_stock
    cbz  w10, .L_vs_9a
    cmp  w10, #1
    b.eq .L_vs_9b
    cmp  w10, #2
    b.eq .L_vs_9c
    adr  x1, .Ls9d
    b    .L_vs_call
.L_vs_9a:
    adr  x1, .Ls9a
    b    .L_vs_call
.L_vs_9b:
    adr  x1, .Ls9b
    b    .L_vs_call
.L_vs_9c:
    adr  x1, .Ls9c
.L_vs_call:
    mov  x0, x19
    bl   vct_str_ctor
    b    vct_str_ret
.L_vs_stock:
    stp  x1, xzr, [x8]
    b    vct_str_stock

.balign 4
.Ls9a: .asciz "HEVC_1920_1080_M10P@L4MT"
.Ls9b: .asciz "HEVC_1920_1080_M42210P@L4HT"
.Ls9c: .asciz "HEVC_1920_1080_M10P@L41MT"
.Ls9d: .asciz "HEVC_1920_1080_M42210P@L41HT"
.balign 4
.section .note.GNU-stack,"",%progbits
