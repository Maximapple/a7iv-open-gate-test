/*
 * AP 6.02 additive volatile RAM-only M12/M15 UI expansion companion
 * (menu 1567 / page 1589, items 5593..5600, ROW_COUNT=8) for Sony ILCE-7M4 (6.02).
 *
 * Stacked cleanly on top of extfmt_a7iv_v1 (keeping pinned extfmt .so files
 * untouched). Placed in disjoint post-dlopen .rela.dyn slack (0x16F0000..0x16F4000).
 *
 * Adds two UI selectors reusing the existing 0x5002 CP/AV-CAM pipelines:
 *   - n=6 (item 5599, 0x0200FFF7): "XAVC HS 3.5K HD"
 *       fmt=8 (XAVC S HD), wire=0xA8 (3504x1972 -> 1920x1080 oversampled),
 *       100/120p blocked (131..135), main-stream movieRecParam comb rewrite
 *       1->6 (HEVC 1080p 4:2:0 10b) / 3->8 (HEVC 1080p 4:2:2 10b via m15_gaps)
 *       with proxy fields (+0x1A6/+0x1A8/+0x1AC) strictly untouched.
 *   - n=7 (item 5600, 0x0200FFF8): "XAVC S 4K Full"
 *       fmt=7 (XAVC S 4K), wire=0xA6 (3504x1971 -> 3840x2160 uncropped FF),
 *       rate PRM 0x530 (ext_native_s4k_rate / ext_stage_s4k_rate / 0x7FEAF70),
 *       item restr ext_native_s4k_item_restr (0x1C83754). H.264 comb=0/2 unchanged.
 *
 * OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
 * Zero flash / NAND / NVRAM / Backup.bin / /log/ext_fmt.bin writes.
 */
#include <stdint.h>

#pragma GCC visibility push(hidden)
typedef uint32_t u32;
typedef uint64_t u64;
#define H    __attribute__((visibility("hidden")))
#define INIT
#define DISP
#define CB
#define WIRE

enum {
    RAW_PAGE    = 1589,
    MENU        = 1567,
    ITEM_OFF    = 5593,
    ITEM_FULL   = 5594,
    ITEM_OG     = 5595,
    ITEM_FHD    = 5596,
    ITEM_58K_4K = 5597,
    ITEM_58K_HD = 5598,
    ITEM_HS_FHD = 5599,
    ITEM_S_FULL = 5600,
    ROW_COUNT   = 8,
    ARROW_ID    = 0x0200871FU,
};

typedef struct {
    u32 ready;
    u32 reserved;
    u32 selected;
    u32 preference;
    u64 mpr_og_flag;
    u64 page[24];
    u64 rows[ROW_COUNT][16];
} State;

_Static_assert(__builtin_offsetof(State, selected) == 8 &&
               __builtin_offsetof(State, preference) == 12 &&
               sizeof(State) <= 4096,
               "State layout / 4KB mmap page capacity");

extern State * volatile ext_state_slot H; /* 0x8F5FFE0 (8 B in mapped PT_LOAD[1] slack) */
extern const u64 ext_page_template[24] H, ext_row_template[16] H;
extern unsigned char ext_pages[], ext_items[], ext_parents[], ext_raw_ui[],
    ext_ui_raw[], ext_indices[], ext_inverse[] H;
extern unsigned char ext_layout0[], ext_layout1[], ext_layout2[], ext_layout3[] H;
extern unsigned char ext_image_base[] H;
extern u32 ext_format_value H;
extern const volatile u32 ext_hs_rate_value H, ext_s4k_rate_value H,
    ext_hd_rate_value H, ext_sihd_rate_value H;
extern u32 ext_exposure_mode H;
extern u32 ext_direct_rec H;
extern u32 ext_still_movie_switch H;
extern u32 ext_video_standard H;
extern u32 ext_lang_value H;
extern u64 ext_mpr_got_slot H;
extern unsigned char ext_service[] H;

extern u64  ext_factory_init(void) H;
extern u64  ext_factory_display(void *, u32, u32 *) H;
extern void ext_insert_page(void *, const void *, const void *) H;
extern void ext_insert_item(void *, const void *, const void *) H;
extern void ext_insert_parent(void *, const void *, const void *) H;
extern void ext_insert_raw_ui(void *, const void *, const void *) H;
extern void ext_insert_ui_raw(void *, const void *, const void *) H;
extern void ext_insert_index(void *, const void *, const void *) H;
extern void ext_insert_inverse(void *, const void *, const void *) H;
extern u32  ext_native_format(void) H;
extern u32  ext_native_hs4k_rate(void) H;
extern u32  ext_native_s4k_rate(void) H;
extern u32  ext_native_shd_rate(void) H;
extern u32  ext_native_sihd_rate(void) H;
extern u32  ext_native_page_restr(void) H;
extern u32  ext_native_item_restr(void) H;
extern u32  ext_native_s4k_item_restr(void) H;
extern u32  ext_native_shd_item_restr(void) H;
extern u32  ext_native_sihd_item_restr(void) H;
extern void ext_request(void *, u32) H;
extern void ext_request_rate(void *, u32) H;
extern void ext_stage_hd_rate(u32) H, ext_stage_hs_rate(u32) H,
    ext_stage_s4k_rate(u32) H, ext_stage_sihd_rate(u32) H;
extern void ext_enqueue_movie_format(const u32 *) H;
extern void ext_enqueue_apsc(const u32 *) H;
extern const u32 *ext_current_menu_id_ptr(void) H;
extern void *ext_dlsym(void *, const char *) H;
extern int  ext_native_set_movie_rec_param(const unsigned char *) H;

CB u32 ext_available(void);
CB u32 ext_get(void);
CB void ext_stage(u32 value);
INIT void ext_confirm(u32 item);
CB u32 ext_screen_749(void);
CB u32 ext_sync_libmpr_og(u32 enable);
WIRE u32 ext_active_movie(void);
WIRE u32 ext_active_movie_or_restore(void);
WIRE int ext_set_movie_rec_param(const unsigned char *rec_param);

static inline __attribute__((always_inline)) State *ext_state_peek(void) {
    return __atomic_load_n(&ext_state_slot, __ATOMIC_ACQUIRE);
}

WIRE static long sc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
    return x0;
}

WIRE static State *ext_state_ensure(void) {
    State *s = ext_state_peek();
    if (s) return s;
    long m = sc6(222, 0, 4096, 3, 0x22, -1, 0);
    if ((u64)m >= 0xfffffffffffff000ULL) return 0;
    State *cand = (State *)m;
    State *exp = 0;
    if (!__atomic_compare_exchange_n(&ext_state_slot, &exp, cand, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        sc6(215, m, 4096, 0, 0, 0, 0);
        return exp;
    }
    return cand;
}

DISP const u32 *ext_dlg_menu_id_ptr(void) {
    static const u32 file_format_menu = 34U;
    const u32 *p = ext_current_menu_id_ptr();
    return (*p == MENU) ? &file_format_menu : p;
}

/* Verify relocated libmpr.so (0xD2B74 -> bl 0x9C7C0) & stock PH1.p_memsz >= 0x1649A8 */
CB u32 ext_sync_libmpr_og(u32 enable) {
    State *s = ext_state_ensure();
    if (!s) return 0U;
    u64 flag_va = s->mpr_og_flag;
    if (!flag_va) {
        u64 p = ext_mpr_got_slot;
        u64 app_base = (u64)ext_image_base;
        if (!p || p == app_base + 0x8F61ED8ULL || p == app_base + 0x1714D60ULL) {
            static const char sym[] = "_ZN3mpr16SetMovieRecParamERKNS_13movieRecParamE";
            p = (u64)ext_dlsym((void *)0, sym);
        }
        if (p < 0xF2EA0ULL) return 0U;
        u64 mpr_base = p - 0xF2EA0ULL;
        if (*(const u32 *)(mpr_base + 0xD2B74ULL) != 0x97FF2713U) return 0U;
        if (*(const u32 *)(mpr_base + 0x78ULL) != 1U) return 0U;
        if ((*(const u32 *)(mpr_base + 0x7CULL) & 2U) == 0U) return 0U;
        if (*(const u64 *)(mpr_base + 0x88ULL) != 0x2FA448ULL) return 0U;
        if (*(const u64 *)(mpr_base + 0xA0ULL) < 0x1649A8ULL) return 0U;
        flag_va = mpr_base + 0x45EE80ULL;
        s->mpr_og_flag = flag_va;
    }
    *(volatile u32 *)flag_va = enable ? 1U : 0U;
    return 1U;
}

WIRE static u32 ext_is_movie_mode(void) {
    u32 exp = ext_exposure_mode;
    return ext_still_movie_switch != 0U && ext_direct_rec != 0U &&
           exp <= 15U && (((0x83E0U >> exp) & 1U) != 0U);
}

static inline __attribute__((always_inline)) u32 ext_base_format(u32 sel) {
    if (sel == 5U) return 10U;
    if (sel == 3U || sel == 6U) return 8U;
    if (sel == 7U) return 7U;
    return 6U;
}

static inline __attribute__((always_inline)) u32 ext_rate_val(u32 sel) {
    if (sel == 5U) return ext_sihd_rate_value;
    if (sel == 3U || sel == 6U) return ext_hd_rate_value;
    if (sel == 7U) return ext_s4k_rate_value;
    return ext_hs_rate_value;
}

static inline __attribute__((always_inline)) u32 ext_matches(u32 sel, u32 fmt) {
    if (sel >= 4U && sel <= 5U)
        return (ext_video_standard & 1U) && fmt == ext_base_format(sel) &&
               ext_rate_val(sel) == 1U;
    return sel >= 1U && sel < ROW_COUNT && fmt == ext_base_format(sel) &&
           ext_rate_val(sel) == (ext_video_standard & 1U);
}

WIRE static u32 ext_restore_profile(u32 fmt) {
    State *s = ext_state_peek();
    if (!s) return 0U;
    u32 sel = s->preference;
    if (!ext_matches(sel, fmt)) sel = 0U;
    if (sel == 2U && !ext_sync_libmpr_og(1U)) sel = 0U;
    if (sel != 2U && s->mpr_og_flag) ext_sync_libmpr_og(0U);
    s->selected = sel;
    return sel;
}

WIRE static u32 ext_selected_active(void) {
    State *s = ext_state_peek();
    if (!s) return 0U;
    u32 sel = s->selected;
    return ext_matches(sel, ext_format_value) ? sel : 0U;
}

WIRE u32 ext_active_movie(void) {
    return ext_is_movie_mode() ? ext_selected_active() : 0U;
}

WIRE u32 ext_active_movie_or_restore(void) {
    if (!ext_is_movie_mode()) return 0U;
    State *s = ext_state_peek();
    if (s && !s->selected && s->preference && s->ready == 1U)
        ext_restore_profile(ext_format_value);
    return ext_active_movie();
}

CB u32 ext_available(void) { return 1U; }
CB u32 ext_always_blocked(void) { return 1U; }
CB u32 ext_58k_hs_restr(void) { return !(ext_video_standard & 1U) || ext_native_item_restr(); }
CB u32 ext_58k_hd_restr(void) { return !(ext_video_standard & 1U) || ext_native_sihd_item_restr(); }
static inline __attribute__((always_inline)) u32 ext_read_rate(u32 sel) {
    if (sel == 5U) return ext_native_sihd_rate();
    if (sel == 3U || sel == 6U) return ext_native_shd_rate();
    if (sel == 7U) return ext_native_s4k_rate();
    return ext_native_hs4k_rate();
}
CB u32 ext_screen_749(void) { return 749U; }
CB void ext_stage(u32 value) { (void)value; }

CB u32 ext_get(void) {
    State *s = ext_state_peek();
    if (!s || !ext_is_movie_mode()) return 0U;
    u32 fmt = ext_native_format();
    u32 sel = s->selected;
    return ext_matches(sel, fmt) ? sel : 0U;
}

CB static void ext_resync_cp(u32 force_format) {
    u32 msg[4] = {0x71U, 1U, 0U, 0U};
    ext_enqueue_apsc(msg);
    if (force_format) {
        msg[0] = 0xF3U;
        ext_enqueue_movie_format(msg);
    }
}

INIT void ext_confirm(u32 item) {
    State *s = ext_state_peek();
    u32 n = item - ITEM_OFF;
    if (!s || s->ready != 1U || !ext_is_movie_mode() || n == 0U || n >= ROW_COUNT) return;
    const u32 *row = (const u32 *)s->rows[n];
    if (row[0] != item || row[1] != item || row[13] != n) return;
    if (n == 4U) {
        if (ext_58k_hs_restr()) return;
    } else if (n == 5U) {
        if (ext_58k_hd_restr()) return;
    } else if (n == 3U || n == 6U) {
        if (ext_native_shd_item_restr()) return;
    } else if (n == 7U) {
        if (ext_native_s4k_item_restr()) return;
    } else {
        if (ext_native_item_restr()) return;
    }

    u32 old_sel = s->selected, old_pref = s->preference;
    u32 target_fmt = ext_base_format(n);
    if (n == 2U && !ext_sync_libmpr_og(old_sel == 2U)) return;
    s->ready = 2U;
    s->selected = 0U;
    ext_sync_libmpr_og(0U);

    void *object = ext_service;
    ext_request(&object, target_fmt);
    if (ext_native_format() != target_fmt) goto rejected;
    u32 target_rate = ext_video_standard & 1U;
    u32 old_rate = ext_read_rate(n);
    if (old_rate != target_rate) {
        if (n == 5U) ext_stage_sihd_rate(target_rate);
        else if (n == 3U || n == 6U) ext_stage_hd_rate(target_rate);
        else if (n == 7U) ext_stage_s4k_rate(target_rate);
        else ext_stage_hs_rate(target_rate);
        ext_request_rate(&object, target_rate);
    }
    if (ext_read_rate(n) != target_rate || (n == 2U && !ext_sync_libmpr_og(1U))) goto rejected;
    s->selected = s->preference = n;
    s->ready = 1U;
    ext_resync_cp(1U);
    return;

rejected:
    s->preference = old_pref;
    if (old_sel) ext_restore_profile(ext_native_format());
    s->ready = 1U;
    if (old_sel) ext_resync_cp(1U);
}

CB void ext_file_format_confirm(void *svc, u32 fmt) {
    State *s = ext_state_peek();
    u32 was_ext = s ? s->selected : 0U;
    u32 old_fmt = ext_native_format();
    if (s && (s->selected || s->preference)) {
        s->selected = 0U;
        s->preference = 0U;
        ext_sync_libmpr_og(0U);
    }
    ext_request(svc, fmt);
    if (was_ext && old_fmt == fmt && ext_is_movie_mode())
        ext_resync_cp(1U);
}

WIRE void ext_prepare_format_input(u32 *req) {
    State *s = ext_state_peek();
    if (!s) return;
    if (!ext_active_movie_or_restore() &&
        (s->ready == 2U || !ext_selected_active()))
        return;
    req[1] = 4U;
    req[2] = 2U;
    req[3] = (ext_video_standard & 1U) ? 18U : 20U;
    req[4] = 1U;
    req[5] = 0U;
    req[6] = 0x4C4C4655U;
    req[7] = 0U;
}

WIRE static void ext_before_set_movie_rec_param(const unsigned char *rec_param) {
    (void)rec_param;
    State *s = ext_state_ensure();
    if (!s || s->ready == 2U) return;
    u32 movie = ext_is_movie_mode();
    u32 old = s->selected;
    u32 sel = ext_restore_profile(movie ? ext_format_value : 0U);
    if (old != sel && movie) ext_resync_cp(1U);
}

/*
 * Intercept SetMovieRecParam(const movieRecParam *x0):
 * For XAVC HS 3.5K HD (selected==6, fmt==8), copy 0x1D5 B onto the stack and
 * rewrite ONLY main-stream VideoParamComb at +0x178 (1->6, 3->8).
 * Proxy fields (+0x1A6, +0x1A8, +0x1AC) stay strictly untouched.
 */
WIRE int ext_set_movie_rec_param(const unsigned char *rec_param) {
    ext_before_set_movie_rec_param(rec_param);
    State *s = ext_state_peek();
    if (s && ext_is_movie_mode() && s->selected == 6U && ext_format_value == 8U) {
        unsigned char copy[0x1E0] __attribute__((aligned(16)));
        for (u32 i = 0; i < 0x1D5U; ++i) copy[i] = rec_param[i];
        for (u32 i = 0x1D5U; i < 0x1E0U; ++i) copy[i] = 0U;
        u32 comb = *(const u32 *)(copy + 0x178U);
        if (comb == 1U) *(u32 *)(copy + 0x178U) = 6U;
        else if (comb == 3U) *(u32 *)(copy + 0x178U) = 8U;
        return ext_native_set_movie_rec_param(copy);
    }
    return ext_native_set_movie_rec_param(rec_param);
}

__asm__(".section .text.ext_callbacks,\"ax\"\n"
        ".global ext_restriction\n.hidden ext_restriction\next_restriction:\n"
        "uxth w0,w0\n"
        "mov w1,4232\ncmp w0,w1\nb.eq 7f\n"
        "add w1,w1,1\ncmp w0,w1\nb.eq 8f\n"
        "add w1,w1,1\ncmp w0,w1\nb.eq 9f\n"
        "add w1,w1,1\ncmp w0,w1\nb.eq 10f\n"
        "mov w1,4231\ncmp w0,w1\nb.eq 1f\n"
        "cmp w0,117\nb.eq 4f\n"
        "sub w1,w0,131\ncmp w1,4\nb.hi 2f\n"
        "adrp x1,ext_exposure_mode\nldr w1,[x1,:lo12:ext_exposure_mode]\n"
        "cmp w1,15\nb.eq 5f\nsub w1,w1,5\ncmp w1,4\nb.hi 2f\n"
        "5: adrp x1,ext_state_slot\nldr x1,[x1,:lo12:ext_state_slot]\ncbz x1,2f\n"
        "ldr w1,[x1,8]\ncmp w1,3\nb.eq 6f\ncmp w1,6\nb.ne 2f\nb 6f\n"
        "4: adrp x1,ext_exposure_mode\nldr w1,[x1,:lo12:ext_exposure_mode]\n"
        "cmp w1,15\nb.eq 3f\nsub w1,w1,5\ncmp w1,4\nb.hi 2f\n"
        "3: adrp x1,ext_state_slot\nldr x1,[x1,:lo12:ext_state_slot]\ncbz x1,2f\n"
        "ldr w1,[x1,8]\ncmp w1,4\nb.eq 6f\nsub w1,w1,1\ncmp w1,1\nb.hi 2f\n"
        "6: adrp x0,ext_always_blocked\nadd x0,x0,:lo12:ext_always_blocked\nret\n"
        "7: adrp x0,ext_58k_hs_restr\nadd x0,x0,:lo12:ext_58k_hs_restr\nret\n"
        "8: adrp x0,ext_58k_hd_restr\nadd x0,x0,:lo12:ext_58k_hd_restr\nret\n"
        "9: adrp x0,ext_native_shd_item_restr\nadd x0,x0,:lo12:ext_native_shd_item_restr\nret\n"
        "10: adrp x0,ext_native_s4k_item_restr\nadd x0,x0,:lo12:ext_native_s4k_item_restr\nret\n"
        "2: b ext_native_restriction\n"
        "1: adrp x0,ext_native_item_restr\nadd x0,x0,:lo12:ext_native_item_restr\nret\n"

        ".global ext_main_val_text\n.hidden ext_main_val_text\next_main_val_text:\n"
        "cmp w0,34\nb.ne 1f\n"
        "adrp x2,ext_exposure_mode\nldr w2,[x2,:lo12:ext_exposure_mode]\n"
        "cmp w2,15\nb.eq 2f\nsub w2,w2,5\ncmp w2,4\nb.hi 1f\n"
        "2: adrp x2,ext_state_slot\nldr x2,[x2,:lo12:ext_state_slot]\ncbz x2,1f\n"
        "ldr w2,[x2,8]\ncbz w2,1f\n"
        "mov w0,0x871f\nmovk w0,0x0200,lsl 16\nret\n"
        "1: stp x29,x30,[sp,-0x20]!\nb ext_native_main_val_continue\n"

        ".global ext_format_interlock\n.hidden ext_format_interlock\next_format_interlock:\n"
        "str w20,[x0]\nldr w1,[x19,16]\ncmp w1,1324\nb.ne 1f\n"
        "adrp x2,ext_format_value\nadd x2,x2,:lo12:ext_format_value\n"
        "cmp x0,x2\nb.ne 1f\n"
        "adrp x3,ext_state_slot\nldr x3,[x3,:lo12:ext_state_slot]\ncbz x3,1f\n"
        "ldr w1,[x3,8]\ncbnz w1,2f\nldr w1,[x3,12]\ncbz w1,1f\n"
        "2: cmp w1,5\nb.ne 3f\nmov w1,10\nb 4f\n"
        "3: cmp w1,7\nb.eq 4f\n"
        "cmp w1,3\nb.eq 5f\n"
        "cmp w1,6\nb.eq 5f\n"
        "mov w1,6\nb 4f\n"
        "5: mov w1,8\n"
        "4: cmp w20,w1\nb.eq 1f\n"
        "str xzr,[x3,8]\n1: ret\n"

        ".global ext_hud_text\n.hidden ext_hud_text\next_hud_text:\n"
        "mov x3,x21\n"
        "adrp x4,ext_exposure_mode\nldr w4,[x4,:lo12:ext_exposure_mode]\n"
        "cmp w4,15\nb.eq 5f\nsub w4,w4,5\ncmp w4,4\nb.hi 9f\n"
        "5: adrp x4,ext_state_slot\nldr x4,[x4,:lo12:ext_state_slot]\ncbz x4,9f\n"
        "ldr w4,[x4,8]\ncbz w4,9f\n"
        "cmp w4,5\nb.eq 11f\ncmp w4,3\nb.eq 8f\ncmp w4,6\nb.eq 13f\ncmp w4,7\nb.eq 14f\n"
        "adrp x3,ext_format_value\nldr w3,[x3,:lo12:ext_format_value]\ncmp w3,6\nb.ne 10f\n"
        "cmp w4,4\nb.eq 12f\ncmp w4,1\nb.eq 6f\ncmp w4,2\nb.eq 7f\n"
        "10: mov x3,x21\nret\n"
        "8: adrp x3,ext_format_value\nldr w3,[x3,:lo12:ext_format_value]\ncmp w3,8\nb.ne 10b\n"
        "adr x3,.Lhud_fhd\nret\n"
        "13: adrp x3,ext_format_value\nldr w3,[x3,:lo12:ext_format_value]\ncmp w3,8\nb.ne 10b\n"
        "adr x3,.Lhud_hsfhd\nret\n"
        "14: adrp x3,ext_format_value\nldr w3,[x3,:lo12:ext_format_value]\ncmp w3,7\nb.ne 10b\n"
        "adr x3,.Lhud_sfull\nret\n"
        "6: adr x3,.Lhud_full\nret\n"
        "7: adr x3,.Lhud_og\n9: ret\n"
        "11: adrp x3,ext_format_value\nldr w3,[x3,:lo12:ext_format_value]\ncmp w3,10\nb.ne 10b\n"
        "adr x3,.Lhud_58hd\nret\n"
        "12: adr x3,.Lhud_58uhd\nret\n"
        ".Lhud_58hd: .asciz \"HD 5.8K\"\n"
        ".Lhud_58uhd: .asciz \"4K 5.8K\"\n"
        ".Lhud_full: .asciz \"4K FULL\"\n"
        ".Lhud_og: .asciz \"3.5K OG\"\n"
        ".Lhud_fhd: .asciz \"HD 3.5K\"\n"
        ".Lhud_hsfhd: .asciz \"HS 3.5K\"\n"
        ".Lhud_sfull: .asciz \"4K S FF\"\n"
        ".balign 4\n"

        ".global ext_set_string\n.hidden ext_set_string\next_set_string:\n"
        "mov w2,0xfff1\nmovk w2,0x0200,lsl 16\ncmp w1,w2\nb.eq 1f\n"
        "add w2,w2,1\ncmp w1,w2\nb.eq 2f\nadd w2,w2,1\ncmp w1,w2\nb.eq 3f\n"
        "add w2,w2,1\ncmp w1,w2\nb.eq 4f\nadd w2,w2,1\ncmp w1,w2\nb.eq 7f\n"
        "add w2,w2,1\ncmp w1,w2\nb.eq 8f\nadd w2,w2,1\ncmp w1,w2\nb.eq 9f\n"
        "add w2,w2,1\ncmp w1,w2\nb.eq 10f\nb ext_native_set_id\n"
        "1: adrp x2,ext_lang_value\nldr w2,[x2,:lo12:ext_lang_value]\n"
        "cmp w2,25\nb.eq 5f\ncmp w2,24\nb.eq 6f\n"
        "adr x1,.Lext_title\nb ext_native_set_text\n"
        "5: adr x1,.Lext_title_sc\nb ext_native_set_text\n"
        "6: adr x1,.Lext_title_tc\nb ext_native_set_text\n"
        "2: adr x1,.Lext_full\nb ext_native_set_text\n"
        "3: adr x1,.Lext_og\nb ext_native_set_text\n"
        "4: adr x1,.Lext_fhd\nb ext_native_set_text\n"
        "7: adr x1,.Lext_58k4k\nb ext_native_set_text\n"
        "8: adr x1,.Lext_58khd\nb ext_native_set_text\n"
        "9: adr x1,.Lext_hsfhd\nb ext_native_set_text\n"
        "10: adr x1,.Lext_sfull\nb ext_native_set_text\n"
        ".Lext_58k4k: .asciz \"XAVC HS 5.8Kto4K\"\n"
        ".Lext_58khd: .asciz \"XAVC HS 5.8KtoHD\"\n"
        ".Lext_title: .byte 0xee,0x99,0xa0\n.asciz \"Extended Format\"\n"
        ".Lext_title_sc: .byte 0xee,0x99,0xa0\n.asciz \"扩展格式\"\n"
        ".Lext_title_tc: .byte 0xee,0x99,0xa0\n.asciz \"擴展格式\"\n"
        ".Lext_full: .asciz \"XAVC HS 4K Full\"\n"
        ".Lext_og: .asciz \"XAVC HS 3.5K OG\"\n"
        ".Lext_fhd: .asciz \"XAVC S 3.5K HD\"\n"
        ".Lext_hsfhd: .asciz \"XAVC HS 3.5K HD\"\n"
        ".Lext_sfull: .asciz \"XAVC S 4K Full\"\n"
        ".balign 4\n"

        ".section .text.ext_wire,\"ax\"\n"
        ".global ext_list_populate\n.hidden ext_list_populate\next_list_populate:\n"
        "stp x29,x30,[sp,-16]!\nbl ext_native_list_items\ncbz w0,8f\n"
        "ldr x1,[x19,0x30]\nldr w2,[x1,0x40]\ncmp w2,0x35\nb.ne 8f\n"
        "ldr x1,[x1,0x48]\nadd x1,x1,0xd,lsl 12\nmov w2,9\nstr w2,[x1,0xf38]\n"
        "8: ldp x29,x30,[sp],16\nret\n"

        ".global ext_ctrl_select\n.hidden ext_ctrl_select\next_ctrl_select:\n"
        "ldr x2,[x0,0x80]\ncbz x2,12f\nmov x3,x2\nldr w5,[x2,8]\n"
        "9: ldr w4,[x2,12]\ncmp w4,w1\nb.eq 11f\n"
        "ldr w4,[x2,8]\ncmp w4,w5\nb.hs 10f\nmov w5,w4\nmov x3,x2\n"
        "10: ldr x2,[x2]\ncbnz x2,9b\nmov x2,x3\n"
        "11: ldr w1,[x2,8]\nb ext_native_set_cursor\n12: ret\n"

        ".global ext_format_input\n.hidden ext_format_input\next_format_input:\n"
        "stp x29,x30,[sp,-32]!\nstp x0,x1,[sp,16]\n"
        "bl ext_prepare_format_input\n"
        "ldp x0,x1,[sp,16]\nldp x29,x30,[sp],32\n"
        "stp x29,x30,[sp,-0x20]!\nb ext_native_format_wrapper_continue\n"

        ".global ext_format_wire\n.hidden ext_format_wire\next_format_wire:\n"
        "ldr w8,[x19,4]\ncmp w8,4\nb.ne 1f\n"
        "ldr w8,[x19,0x18]\nmov w9,0x4655\nmovk w9,0x4c4c,lsl 16\ncmp w8,w9\nb.ne 1f\n"
        "adrp x8,ext_state_slot\nldr x8,[x8,:lo12:ext_state_slot]\ncbz x8,1f\n"
        "ldr w8,[x8,8]\n"
        "sub w9,w8,1\ncmp w9,4\nb.hi 2f\n"
        "add w8,w8,0xa5\nb 3f\n"
        "2: cmp w8,6\nb.ne 4f\nmov w8,0xa8\nb 3f\n"
        "4: cmp w8,7\nb.ne 1f\nmov w8,0xa6\n"
        "3: strb w8,[x29,0x4b]\n"
        "1: ldrh w0,[x29,0x3a]\nb ext_native_format_wire_continue\n"

        ".global ext_apsc_wire\n.hidden ext_apsc_wire\next_apsc_wire:\n"
        "stp x0,x1,[sp,-32]!\nstp x2,x30,[sp,16]\n"
        "bl ext_active_movie_or_restore\nmov w9,w0\n"
        "ldp x2,x30,[sp,16]\nldp x0,x1,[sp],32\n"
        "cbz w9,1f\nmov w0,2\n1: cmp w0,1\nb ext_native_apsc_wire_continue\n"

        ".global ext_frame_size_wire\n.hidden ext_frame_size_wire\next_frame_size_wire:\n"
        "ldr w0,[x0,8]\nstp x0,x1,[sp,-32]!\nstp x2,x30,[sp,16]\n"
        "bl ext_active_movie_or_restore\nmov w9,w0\n"
        "ldp x2,x30,[sp,16]\nldp x0,x1,[sp],32\n"
        "cbz w9,1f\nmov w0,0\n1: b ext_native_frame_size_wire_continue\n"

        ".global ext_s35_value\n.hidden ext_s35_value\next_s35_value:\n"
        "str x30,[sp,-16]!\nbl ext_active_movie\nldr x30,[sp],16\n"
        "cbz w0,1f\nmov w0,2\nret\n"
        "1: stp x29,x30,[sp,-0x30]!\nb ext_native_s35_value_continue\n"

        ".global ext_s35_restr\n.hidden ext_s35_restr\next_s35_restr:\n"
        "str x30,[sp,-16]!\nbl ext_active_movie\nldr x30,[sp],16\n"
        "cbz w0,1f\nmov w0,1\nret\n"
        "1: stp x29,x30,[sp,-0x30]!\nb ext_native_s35_restr_continue\n"

        ".global ext_s35_set\n.hidden ext_s35_set\next_s35_set:\n"
        "stp x0,x30,[sp,-16]!\nbl ext_active_movie\nmov w9,w0\nldp x0,x30,[sp],16\n"
        "cbnz w9,1f\nstp x29,x30,[sp,-0x70]!\nb ext_native_s35_set_continue\n1: ret\n"

        ".global ext_s35_action\n.hidden ext_s35_action\next_s35_action:\n"
        "stp x0,x30,[sp,-16]!\nbl ext_active_movie\nmov w9,w0\nldp x0,x30,[sp],16\n"
        "cbnz w9,1f\nstp x29,x30,[sp,-0x30]!\nb ext_native_s35_action_continue\n1: ret\n"

        ".global ext_vdt_proxy_pin_fmt\n.hidden ext_vdt_proxy_pin_fmt\next_vdt_proxy_pin_fmt:\n"
        "bl ext_active_movie\ncmp w0,2\nldr w0,[x19,0x10]\nb.ne 2f\n"
        "cbnz w0,1f\nmov w0,1728\nstrh w0,[x29,0x60]\nmov w0,1152\nb ext_native_vdt_proxy_store_h\n"
        "1: cmp w0,1\nb.ne 2f\nmov w0,1152\nstrh w0,[x29,0x60]\nmov w0,768\nb ext_native_vdt_proxy_store_h\n"
        "2: b ext_native_vdt_proxy_continue\n"

        ".global ext_af_window_send\n.hidden ext_af_window_send\next_af_window_send:\n"
        "stp x0,x1,[sp,-32]!\nstp x2,x30,[sp,16]\n"
        "bl ext_active_movie\nmov w9,w0\nldp x2,x30,[sp,16]\nldp x0,x1,[sp],32\n"
        "cmp w9,2\nb.ne 1f\nmov w9,1\nstr w9,[x2,0x270]\n"
        "1: b ext_native_mp_send\n"
        ".previous\n");

INIT static void ext_register_menu(State *s) {
    u32 zero_ready = 0U;
    if (!__atomic_compare_exchange_n(&s->ready, &zero_ready, 2U, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return;
    volatile u64 page[2], rows[2 * ROW_COUNT];
    for (u32 i = 0; i < 24; ++i) s->page[i] = ext_page_template[i];
    for (u32 n = 0; n < ROW_COUNT; ++n) {
        for (u32 i = 0; i < 16; ++i) s->rows[n][i] = ext_row_template[i];
        u32 *r = (u32 *)s->rows[n];
        r[0] = r[1] = ITEM_OFF + n;
        r[2] = n ? (0x0200FFF1U + n) : ARROW_ID;
        r[13] = n;
        r[16] = 0x3B98U;
        for (u32 i = 68; i < 108; i += 2)
            *(uint16_t *)((unsigned char *)r + i) = n ? 1U : 0U;
        uint16_t rid = 4231U;
        if (n == 3U) rid = 106U;
        else if (n == 4U) rid = 4232U;
        else if (n == 5U) rid = 4233U;
        else if (n == 6U) rid = 4234U;
        else if (n == 7U) rid = 4235U;
        *(uint16_t *)((unsigned char *)r + 116) = rid;
        rows[2 * n] = ITEM_OFF + n;
        rows[2 * n + 1] = (u64)r;
    }
    u32 *p = (u32 *)s->page;
    p[0] = 0x0200FFF1U;
    p[6] = 0x02FF0004U; p[7] = 0x02FF0005U;
    p[21] = ROW_COUNT;
    s->page[11] = (u64)s->rows;
    s->page[14] = (u64)ext_available;
    s->page[15] = (u64)ext_get;
    s->page[16] = (u64)ext_stage;
    s->page[17] = (u64)ext_confirm;
    ((unsigned char *)p)[144] = 0;
    s->page[19] = (u64)ext_screen_749;
    s->page[20] = 0;
    s->page[21] = (u64)ext_native_page_restr;
    s->page[22] = 0;
    page[0] = RAW_PAGE; page[1] = (u64)s->page;
    u32 parents[2 * ROW_COUNT], indices[2 * ROW_COUNT];
    for (u32 n = 0; n < ROW_COUNT; ++n) {
        parents[2*n] = indices[2*n] = indices[2*n+1] = ITEM_OFF + n;
        parents[2*n+1] = MENU;
    }
    u32 forward[] = {RAW_PAGE, MENU}, reverse[] = {MENU, RAW_PAGE};
    ext_insert_page(ext_pages, (const void *)page, (const void *)(page + 2));
    ext_insert_item(ext_items, (const void *)rows, (const void *)(rows + 2 * ROW_COUNT));
    ext_insert_parent(ext_parents, parents, parents + 2 * ROW_COUNT);
    ext_insert_raw_ui(ext_raw_ui, forward, forward + 2);
    ext_insert_ui_raw(ext_ui_raw, reverse, reverse + 2);
    ext_insert_index(ext_indices, indices, indices + 2 * ROW_COUNT);
    ext_insert_inverse(ext_inverse, indices, indices + 2 * ROW_COUNT);
    __atomic_store_n(&s->ready, 1U, __ATOMIC_RELEASE);
}

INIT u64 ext_init(void) {
    u64 result = ext_factory_init();
    State *s = ext_state_ensure();
    if (s && !s->ready) ext_register_menu(s);
    return result;
}

DISP static void insert_layout(u32 *d) {
    if (d[1] > 8) return;
    u32 *target = 0, at = 0;
    for (u32 t = 0; t < d[1]; ++t) {
        u32 *tab = d + 2 + 1009 * t;
        if (tab[0] > 16) return;
        for (u32 g = 0; g < tab[0]; ++g) {
            u32 *group = tab + 1 + 63 * g;
            if (group[2] > 30) return;
            for (u32 i = 0; i < group[2]; ++i) {
                u32 id = group[3 + 2 * i];
                if (id == MENU) return;
                if (d[8074 + t] == 2 && group[1] == 0 && id == 34) {
                    if (target) return;
                    target = group; at = i + 1;
                }
            }
        }
    }
    if (!target || target[2] == 30) return;
    for (u32 i = target[2]; i > at; --i) {
        target[3 + 2 * i] = target[1 + 2 * i];
        target[4 + 2 * i] = target[2 + 2 * i];
    }
    target[3 + 2 * at] = MENU;
    ++target[2];
    u32 page = 0;
    for (u32 t = 0; t < d[1]; ++t) {
        u32 *tab = d + 2 + 1009 * t;
        for (u32 g = 0; g < tab[0]; ++g) {
            u32 *group = tab + 1 + 63 * g;
            for (u32 i = 0; i < group[2]; ++i) {
                if (i % 7 == 0) ++page;
                group[4 + 2 * i] = page;
            }
        }
    }
    d[0] = page;
}

DISP u64 ext_display(void *util, u32 type, u32 *out) {
    u64 result = ext_factory_display(util, type, out);
    State *s = ext_state_ensure();
    if (s && !s->ready) ext_register_menu(s);
    if (!type && s && s->ready == 1U && ext_is_movie_mode() &&
        ((void *)out == ext_layout0 || (void *)out == ext_layout1 ||
         (void *)out == ext_layout2 || (void *)out == ext_layout3))
        insert_layout(out);
    return result;
}
