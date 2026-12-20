/*
 * RAM-only, position-independent AArch64 hooks for Waveform V2 & Histogram Level Overlay
 * on Sony ILCE-7M4 (6.02). Zero hardcoded ASLR bases, zero PH[28..29] flash edits,
 * zero LSE atomics, zero undefined symbols.
 *
 * Hook sites on A7 IV 6.02 appFw.so (reached via 5x16 B indirect relays @ 0x050BC000
 * in the unmapped 64 KB ELF gap [0x050BC000..0x050CC000) between PH[0] and PH[1]):
 *   - 0x035C1490 (BL -> br x16): wfm2_ap_on_notify       (preserves LR = 0x035C1494)
 *   - 0x018856FC (B  -> br x16): wfm2_ap_setup_entry     (cont = env.native_setup_cont)
 *   - 0x018857D4 (B  -> br x16): wfm2_ap_update_entry    (cont = env.native_update_cont)
 *   - 0x0218538C (B  -> br x16): wfm2_evf_hist_disp_hook (5-col table, x1 == 30)
 *   - 0x02195FE4 (B  -> br x16): wfm2_lcd_hist_disp_hook (8-col table, w1 == 5)
 */
.text

/* Fixed entry vector table at offset 0x00 of flat image for easy loader discovery. */
.section .text.wfm2_entry_vec, "ax", %progbits
.balign 8
.global wfm2_entry_vec
wfm2_entry_vec:
    b   wfm2_ap_on_notify         /* +0x00 */
    b   wfm2_ap_setup_entry       /* +0x04 */
    b   wfm2_ap_update_entry      /* +0x08 */
    b   wfm2_evf_hist_disp_hook   /* +0x0C */
    b   wfm2_lcd_hist_disp_hook   /* +0x10 */
    b   wfm2_ap_get_env           /* +0x14 */
.size wfm2_entry_vec, . - wfm2_entry_vec

.section .text.wfm2_ap_get_env, "ax", %progbits
.balign 4
.global wfm2_ap_get_env
.type wfm2_ap_get_env, %function
wfm2_ap_get_env:
    adrp    x0, g_wfm2_ap_env
    add     x0, x0, :lo12:g_wfm2_ap_env
    ret
.size wfm2_ap_get_env, . - wfm2_ap_get_env

/* EVF DISP Histogram visibility column on A7 IV 6.02 @ 0x0218538C.
 * Epilogue @ 0x021852C0 is `mov w0, w2; ret`, so returning directly in w0 is safe.
 */
.section .text.wfm2_evf_hist_disp_hook, "ax", %progbits
.balign 4
.global wfm2_evf_hist_disp_hook
.type wfm2_evf_hist_disp_hook, %function
wfm2_evf_hist_disp_hook:
    cmp     x1, #30
    b.ne    .Lwfm2_evf_hist_stock
    adrp    x9, g_wfm2_ap_env
    add     x9, x9, :lo12:g_wfm2_ap_env
    ldr     w9, [x9, #0x0c]      /* env.enable_level_hist */
    cmp     w9, #1
    b.ne    .Lwfm2_evf_hist_stock
    mov     w0, #1
    ret
.Lwfm2_evf_hist_stock:
    add     x1, x0, x1
    ldrb    w0, [x1, #3]
    ret
.size wfm2_evf_hist_disp_hook, . - wfm2_evf_hist_disp_hook

/* LCD DISP Histogram visibility column on A7 IV 6.02 @ 0x02195FE4.
 * Epilogue @ 0x02195F20 is `mov w0, w2; ret`, so returning directly in w0 is safe.
 */
.section .text.wfm2_lcd_hist_disp_hook, "ax", %progbits
.balign 4
.global wfm2_lcd_hist_disp_hook
.type wfm2_lcd_hist_disp_hook, %function
wfm2_lcd_hist_disp_hook:
    cmp     w1, #5
    b.ne    .Lwfm2_lcd_hist_stock
    adrp    x9, g_wfm2_ap_env
    add     x9, x9, :lo12:g_wfm2_ap_env
    ldr     w9, [x9, #0x0c]      /* env.enable_level_hist */
    cmp     w9, #1
    b.ne    .Lwfm2_lcd_hist_stock
    mov     w0, #1
    ret
.Lwfm2_lcd_hist_stock:
    add     x1, x0, x1, lsl #3
    ldrb    w0, [x1, #3]
    ret
.size wfm2_lcd_hist_disp_hook, . - wfm2_lcd_hist_disp_hook

/* view_histogram_data::setup(this) @ 0x018856FC.
 * geom_idx [this_data - 0x468]: 0..4 LiveView -> V2; 5..8 Playback Y/R/G/B -> stock.
 */
.section .text.wfm2_ap_setup_entry, "ax", %progbits
.balign 4
.global wfm2_ap_setup_entry
.type wfm2_ap_setup_entry, %function
wfm2_ap_setup_entry:
    sub     x9, x0, #0x468
    ldr     w9, [x9]
    cmp     w9, #4
    b.ls    wfm2_ap_setup_dispatch
    adrp    x16, g_wfm2_ap_env
    add     x16, x16, :lo12:g_wfm2_ap_env
    ldr     x16, [x16, #0x20]    /* env.native_setup_cont */
    stp     x29, x30, [sp, #-0x50]!
    br      x16
.size wfm2_ap_setup_entry, . - wfm2_ap_setup_entry

.section .text.wfm2_native_setup_trampoline, "ax", %progbits
.balign 4
.global wfm2_native_setup_trampoline
.type wfm2_native_setup_trampoline, %function
wfm2_native_setup_trampoline:
    adrp    x16, g_wfm2_ap_env
    add     x16, x16, :lo12:g_wfm2_ap_env
    ldr     x16, [x16, #0x20]    /* env.native_setup_cont */
    stp     x29, x30, [sp, #-0x50]!
    br      x16
.size wfm2_native_setup_trampoline, . - wfm2_native_setup_trampoline

/* view_histogram_data::update(this) @ 0x018857D4. */
.section .text.wfm2_ap_update_entry, "ax", %progbits
.balign 4
.global wfm2_ap_update_entry
.type wfm2_ap_update_entry, %function
wfm2_ap_update_entry:
    sub     x9, x0, #0x468
    ldr     w9, [x9]
    cmp     w9, #4
    b.ls    wfm2_ap_update_dispatch
    adrp    x16, g_wfm2_ap_env
    add     x16, x16, :lo12:g_wfm2_ap_env
    ldr     x16, [x16, #0x28]    /* env.native_update_cont */
    ldr     x1, [x0, #0x210]
    br      x16
.size wfm2_ap_update_entry, . - wfm2_ap_update_entry

.section .text.wfm2_native_update_trampoline, "ax", %progbits
.balign 4
.global wfm2_native_update_trampoline
.type wfm2_native_update_trampoline, %function
wfm2_native_update_trampoline:
    adrp    x16, g_wfm2_ap_env
    add     x16, x16, :lo12:g_wfm2_ap_env
    ldr     x16, [x16, #0x28]    /* env.native_update_cont */
    ldr     x1, [x0, #0x210]
    br      x16
.size wfm2_native_update_trampoline, . - wfm2_native_update_trampoline

.section .note.GNU-stack, "", %progbits
