.syntax unified
.arch armv7-a
.thumb

/* 4-byte-aligned skip-push bridges for mod4==2 entry stubs (0x0A94A34, 0x0A94A80) */
.section .text.k60_mlut_lookname_skip_push,"ax",%progbits
.global k60_mlut_lookname_skip_push
.type k60_mlut_lookname_skip_push,%function
.thumb_func
k60_mlut_lookname_skip_push:
    pop {r7, lr}
    b.w k60_mlut_lookname

.section .text.k60_mlut_user_lut_skip_push,"ax",%progbits
.global k60_mlut_user_lut_skip_push
.type k60_mlut_user_lut_skip_push,%function
.thumb_func
k60_mlut_user_lut_skip_push:
    pop {r7, lr}
    b.w k60_mlut_user_lut

/* Hook at 0x0A95200 (mod4=0, BL sub_A95030):
 * Calls sub_A95030(r0, r1, r2); if r0 == 0, invokes k60_mlut_frame_apply(&v13, r8=ch, r5=a1). */
.section .text.k60_mlut_frame_bridge,"ax",%progbits
.global k60_mlut_frame_bridge
.type k60_mlut_frame_bridge,%function
.thumb_func
k60_mlut_frame_bridge:
    push {r4, lr}
    ldr r4, 1f
    blx r4
    cmp r0, #0
    bne 2f
    add r0, sp, #0x38
    mov r1, r8
    mov r2, r5
    bl k60_mlut_frame_apply
    movs r0, #0
2:
    pop {r4, pc}
    .balign 4
1:  .word 0x00A95031

/* Hook at 0x0A97E74 (mod4=0, push {r4, r6, r7, lr}; add r7, sp, #8):
 * Calls k60_mlut_preserve_bits(a1=r0, ch=r1), replays replaced 4 bytes, jumps to 0x00A97E78. */
.section .text.k60_mlut_preserve_entry_bridge,"ax",%progbits
.global k60_mlut_preserve_entry_bridge
.type k60_mlut_preserve_entry_bridge,%function
.thumb_func
k60_mlut_preserve_entry_bridge:
    push {r0, r1, r2, r3, r4, lr}
    bl k60_mlut_preserve_bits
    pop {r0, r1, r2, r3, r4, lr}
    push {r4, r6, r7, lr}
    add r7, sp, #8
    b.w rom_sub_A97E78

/* Hook at 0x0A97EA0 (mod4=0, BL sub_A939E0): r0=a1+0x264, r1=ch */
.section .text.k60_mlut_preserve_e8e_bridge,"ax",%progbits
.global k60_mlut_preserve_e8e_bridge
.type k60_mlut_preserve_e8e_bridge,%function
.thumb_func
k60_mlut_preserve_e8e_bridge:
    push {r0, r1, r2, r3, r4, lr}
    bl k60_mlut_preserve_bits_sub
    pop {r0, r1, r2, r3, r4, lr}
    b.w rom_sub_A939E0

/* Hook at 0x0A64B04 (mod4=0, sub_A64B04 entry: push {r4, r6, r7, lr}; add r7, sp, #8):
 * Intercepts 'LUT1' (0x4C555431) and 'L3DC' (0x4C334443) in Task 160; forwards others to 0x00A64B08. */
.section .text.k60_mlut_uipc_bridge,"ax",%progbits
.global k60_mlut_uipc_bridge
.type k60_mlut_uipc_bridge,%function
.thumb_func
k60_mlut_uipc_bridge:
    ldr r1, [r0]
    ldr r2, 1f
    cmp r1, r2
    bne 10f
    b.w k60_mlut_uipc_ctl
10:
    ldr r2, 2f
    cmp r1, r2
    bne 20f
    b.w k60_mlut_config_enable
20:
    push {r4, r6, r7, lr}
    add r7, sp, #8
    b.w rom_sub_A64B08
    .balign 4
1:  .word 0x4C555431
2:  .word 0x4C334443
