/*
 * Optional one-shot ARM-mode MMU unlock stub for RAM-only Waveform V2 on A7 IV 6.02.
 * Placed in executable early boot page @ 0x00108F40..0x00108FA0 (mapped attr=0x02:
 * XN=0, AP=RW/NO, uncached C=0/B=0/S=1 by boot code 0x001084B8).
 * Bracketed by 32 B pure-zero leading guard (0x00108F20..0x00108F40) and 96 B
 * pure-zero trailing guard (0x00108FA0..0x00109000).
 * Zero overlap with hdmi32/hdmi32_pro (0x00B10E60..0x00B10F20), ddxbase
 * (0x00B10F40..0x00B10FDC), desqueeze_af, ibisroll, lensaf, or lut3d_a7iv_cp_v1.
 *
 * Calls stock SOLID mmu_map:
 *   mmu_map(ctx=0x0147A2A8, va=0x00BA4000, size=0x1000, pa=0x00BA4000,
 *           attr=0x0F (RX, XN=0), tlbi=1, domain_or_ttb=-1)
 *
 * After mmu_map returns, 0x00BA4000..0x00BA5000 is mapped RX across all 4 TTBs with
 * dsb sy + TLBIMVAIS completed. Instruction cache lines covering 0x00BA4000..0x00BA5000
 * are invalidated before returning.
 *
 * OFFLINE-EMULATED ONLY — not yet tested on physical Cortex-A9 MPCore hardware.
 */
.syntax unified
.arch armv7-a
.arm

.section .text.wfm2_cp_mmu_unlock_stub,"ax",%progbits
.balign 4
.global wfm2_cp_mmu_unlock_stub
.type wfm2_cp_mmu_unlock_stub,%function
wfm2_cp_mmu_unlock_stub:
    push    {r4, lr}
    sub     sp, sp, #16
    movw    r0, #0x000f         /* attr = 0x0F (RX, XN=0, cacheable) */
    movs    r1, #1              /* tlbi = 1 */
    mvn     r2, #0              /* ttb = -1 (update all 4 secondary TTBs) */
    str     r0, [sp, #0]
    str     r1, [sp, #4]
    str     r2, [sp, #8]
    movw    r0, #0xa2a8
    movt    r0, #0x0147         /* ctx = 0x0147A2A8 */
    movw    r1, #0x4000
    movt    r1, #0x00ba         /* va = 0x00BA4000 */
    mov     r2, #0x1000         /* size = 0x1000 */
    mov     r3, r1              /* pa = 0x00BA4000 */
    ldr     r4, 1f
    blx     r4
    /* Invalidate I-cache & BTB after making 0x00BA4000 executable. */
    movs    r1, #0
    mcr     p15, 0, r1, c7, c5, 0   /* ICIALLU */
    mcr     p15, 0, r1, c7, c5, 6   /* BPIALL */
    dsb     sy
    isb     sy
    add     sp, sp, #16
    pop     {r4, pc}
    .balign 4
1:  .word   0x005821c8          /* stock mmu_map (ARM) */

.section .note.GNU-stack,"",%progbits
