/*
 * 0x5002 SplitEE static defect-pixel (DDX) projector & CP runtime hooks.
 *
 * Pure freestanding Thumb-2 C: zero .bss, zero .data, O(1) stack heapsort.
 */
#include "hs4k_ddx.h"

typedef uint32_t u32;
typedef uint16_t u16;
typedef uint8_t  u8;

#define DDX_END             0x3ffeffe0u
#define DDX_MAX_TABLE_BYTES 0x30000u
#define DDX_MAX_POINTS      16384u
#define DDX_DMA_LO          0x01000000u
#define DDX_DMA_HI          0x80000000u

extern void *k60_native_alloc(u32);
extern int   k60_native_free(void *);

static u32 phase(u32 p) { return (p / 4u) * 2u + (p & 1u); }

static void swap_u32(u32 *a, u32 *b) {
    u32 t = *a;
    *a = *b;
    *b = t;
}

static void sift_down(u32 *a, u32 root, u32 n) {
    while (root < n / 2u) {
        u32 child = root * 2u + 1u;
        if (child + 1u < n && a[child] < a[child + 1u]) ++child;
        if (a[root] >= a[child]) break;
        swap_u32(a + root, a + child);
        root = child;
    }
}

static void heapsort_u32(u32 *a, u32 n) {
    for (u32 i = n / 2u; i; i--) sift_down(a, i - 1u, n);
    for (u32 i = n; i > 1u; i--) {
        swap_u32(a, a + i - 1u);
        sift_down(a, 0, i - 1u);
    }
}

static u32 dma_upper_bound(u32 points) {
    u32 logical = ((points + 1u) * 4u + 7u) & ~7u;
    return (logical + 15u) & ~15u;
}

/* Zero-allocation validation & retained-point count for both SplitEE sides. */
static int ddx_count_sides(const u32 *src, u32 bytes, u32 *cnt_l, u32 *cnt_r) {
    *cnt_l = *cnt_r = 0;
    if ((bytes & 7u) || bytes > DDX_MAX_TABLE_BYTES ||
        (bytes && (!src || ((uintptr_t)src & 3u))))
        return -1;
    u32 cl = 0, cr = 0, previous = 0, have = 0, ended = (bytes == 0u);
    for (u32 i = 0; i < bytes / 4u; i++) {
        u32 v = src[i], block = v & 0xfffffff0u;
        if (v == DDX_END) { ended = 1u; continue; }
        if (ended || !(v & 15u) || (v & 0xc0000000u) || (have && block <= previous))
            return -2;
        previous = block;
        have = 1u;
        u32 y = (v >> 16) & 0x3fffu, bx = ((v >> 4) & 0xfffu) * 4u;
        if (y >= 4688u) return -2;
        for (u32 b = 0; b < 4u; b++) {
            if (!(v & (1u << b))) continue;
            if (bx + b >= 7032u) return -2;
            u32 x = phase(bx + b);
            if (x < 2024u) {
                if (++cl > DDX_MAX_POINTS) return -3;
            }
            if (x >= 1368u && x < 1368u + 2148u) {
                if (++cr > DDX_MAX_POINTS) return -3;
            }
        }
    }
    if (!ended) return -2;
    *cnt_l = cl;
    *cnt_r = cr;
    return 0;
}

__attribute__((noinline, used))
int k60_ddx_project(const u32 *src, u32 bytes, u32 side, u32 *scratch,
                    u32 scratch_words, u32 *dst, u32 capacity,
                    struct k60_ddx_table *meta) {
    meta->ptr = meta->logical = meta->dma = 0;
    if ((side != 1u && side != 2u) || (bytes & 7u) || bytes > DDX_MAX_TABLE_BYTES ||
        (bytes && (!src || ((uintptr_t)src & 3u))) || !scratch || !dst ||
        ((uintptr_t)scratch & 3u) || ((uintptr_t)dst & 15u))
        return -1;
    u32 count = 0, previous = 0, have = 0, ended = (bytes == 0u);
    u32 x0 = (side == 1u) ? 0u : 1368u;
    u32 width = (side == 1u) ? 2024u : 2148u;
    for (u32 i = 0; i < bytes / 4u; i++) {
        u32 v = src[i], block = v & 0xfffffff0u;
        if (v == DDX_END) { ended = 1u; continue; }
        if (ended || !(v & 15u) || (v & 0xc0000000u) || (have && block <= previous))
            return -2;
        previous = block;
        have = 1u;
        u32 y = (v >> 16) & 0x3fffu, bx = ((v >> 4) & 0xfffu) * 4u;
        if (y >= 4688u) return -2;
        for (u32 b = 0; b < 4u; b++) {
            if (!(v & (1u << b))) continue;
            if (bx + b >= 7032u) return -2;
            u32 x = phase(bx + b), py = phase(y);
            if (x < x0 || x >= x0 + width) continue;
            x -= x0;
            if (count >= scratch_words) return -3;
            scratch[count++] = (py << 16) | ((x >> 2) << 4) | (1u << (x & 3u));
        }
    }
    if (!ended) return -2;
    heapsort_u32(scratch, count);
    u32 n = 0;
    for (u32 i = 0; i < count; i++) {
        if (n && (scratch[n - 1u] & ~15u) == (scratch[i] & ~15u))
            scratch[n - 1u] |= scratch[i] & 15u;
        else
            scratch[n++] = scratch[i];
    }
    u32 logical = ((n + 1u) * 4u + 7u) & ~7u;
    u32 dma = (logical + 15u) & ~15u;
    if (dma > capacity || dma > DDX_MAX_TABLE_BYTES) return -4;
    for (u32 i = 0; i < dma / 4u; i++)
        dst[i] = (i < n) ? scratch[i] : DDX_END;
    meta->ptr = (u32)(uintptr_t)dst;
    meta->logical = logical;
    meta->dma = dma;
    return 0;
}

static int request_matches_5002_splitee(const struct k60_ddx_desc *d,
                                        const u8 *info,
                                        const struct k60_ddx_window *w) {
    if (info[0] != 2u || info[1] != 0x50u || info[2] || info[3]) return 0;
    u32 side = info[4];
    if (side != 1u && side != 2u) return 0;
    if (((d->key >> 8) & 0xfffu) != 300u || (d->key >> 20) != 300u ||
        d->len[0] || d->len[1])
        return 0;
    u32 x = (side == 1u) ? 0u : 1368u;
    u32 width = (side == 1u) ? 2024u : 2148u;
    return w->x == (int32_t)x && !w->y && w->w == width && w->h == 2344u;
}

__attribute__((noinline, used))
int k60_ddx_select(struct k60_ddx_desc *d, const u8 *info,
                   const struct k60_ddx_window *w,
                   const struct k60_ddx_context *ctx) {
    if (!ctx || ctx->ready != 1u || ctx->magic != K60_DDX_MAGIC) return 0;
    if (!request_matches_5002_splitee(d, info, w)) return 0;
    u32 side = info[4];
    u32 x = (side == 1u) ? 0u : 1368u;
    u32 width = (side == 1u) ? 2024u : 2148u;
    const struct k60_ddx_table *t = ctx->table[side - 1u];
    u32 sum = 0;
    for (u32 i = 0; i < 2u; i++) {
        if (!t[i].ptr || (t[i].ptr & 15u) || !t[i].logical || (t[i].logical & 7u) ||
            t[i].logical > DDX_MAX_TABLE_BYTES ||
            t[i].dma != ((t[i].logical + 15u) & ~15u) ||
            t[i].ptr < DDX_DMA_LO || t[i].ptr > DDX_DMA_HI - t[i].dma)
            return 0;
        sum += t[i].dma;
    }
    if (sum > DDX_MAX_TABLE_BYTES) return 0;
    /* Reserved private key indices 25/26 (native numIndex <= 25 -> 0..24).
     * Low byte preserves native generation counter MEMORY[0x1494372]. */
    u32 idx = 24u + side;
    d->key = (idx << 20) | (idx << 8) | (d->key & 255u);
    for (u32 i = 0; i < 2u; i++) {
        d->ptr[i] = t[i].ptr;
        d->len[i] = t[i].logical;
    }
    d->attr = 0x10u;
    d->x = (u16)x;
    d->y = 0u;
    d->w = (u16)width;
    d->h = 2344u;
    d->rm = 54u;
    return 1;
}

static __attribute__((noinline)) int object_ready(u32 a) {
    const volatile u32 *o = (const volatile u32 *)(uintptr_t)a;
    return o[0x20e8u / 4u] == 0u &&
           o[4] > 0u && o[4] <= 25u &&
           o[5] > 0u && o[5] <= 300u;
}

static int span_in_dma(u32 addr, u32 len) {
    return len <= 2u * DDX_MAX_TABLE_BYTES &&
           addr >= DDX_DMA_LO && addr <= DDX_DMA_HI - len;
}

static int spans_separate(u32 a, u32 na, u32 b, u32 nb) {
    return !na || !nb || a + na <= b || b + nb <= a;
}

/* Read native idx0 (ptr, logical_len) from factory/user DDX object. */
static __attribute__((noinline)) int read_idx0(u32 obj_addr, int allow_empty, u32 *out_ptr, u32 *out_len) {
    const volatile u32 *o = (const volatile u32 *)(uintptr_t)obj_addr;
    u32 ptr = o[2];              /* +0x008: base (idx0 uses base directly per 0x7DD994) */
    u32 off = o[2424u / 4u];     /* +0x978: dir[0].offset (must be 0 for idx0) */
    u32 len = o[2428u / 4u];     /* +0x97C: dir[0].length */
    if (off != 0u || (len & 7u) || len > DDX_MAX_TABLE_BYTES) return 0;
    if (len == 0u) {
        if (!allow_empty) return 0;
        *out_ptr = 0u;
        *out_len = 0u;
        return 1;
    }
    if ((ptr & 3u) || !span_in_dma(ptr, len)) return 0;
    *out_ptr = ptr;
    *out_len = len;
    return 1;
}

/* Read native idx0 (ptr, logical_len) from both factory & user DDX objects. */
static __attribute__((noinline)) int read_ddx_sources(u32 ptr[2], u32 len[2]) {
    if (!object_ready(K60_DDX_FACTORY_OBJ) || !object_ready(K60_DDX_USER_OBJ))
        return 1;
    if (!read_idx0(K60_DDX_FACTORY_OBJ, 0, &ptr[0], &len[0]) ||
        !read_idx0(K60_DDX_USER_OBJ, 1, &ptr[1], &len[1]))
        return 2;
    return 0;
}

/* Lazy one-shot cold-boot builder: projects factory/user idx0 into permanent
 * DMA-reachable CP heap, cleans L1+L2 D-cache via 0x56DED8, then publishes READY. */
static __attribute__((noinline)) void ddx_build_once(struct k60_ddx_runtime *rt) {
    u32 expected = K60_DDX_STATE_UNINIT;
    if (!__atomic_compare_exchange_n(&rt->build_state, &expected,
                                     K60_DDX_STATE_BUILDING, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return;

    u32 epoch0 = __atomic_load_n(&rt->inval_epoch, __ATOMIC_ACQUIRE);
    u32 err = 0;
    void *scratch_mem = 0;
    void *out_mem = 0;

    u32 ptr[2] = { 0, 0 }, len[2] = { 0, 0 };
    err = (u32)read_ddx_sources(ptr, len);
    if (err) goto fail;
    u32 fptr = ptr[0], flen = len[0], uptr = ptr[1], ulen = len[1];

    u32 fl_cnt = 0, fr_cnt = 0, ul_cnt = 0, ur_cnt = 0;
    if (ddx_count_sides((const u32 *)(uintptr_t)fptr, flen, &fl_cnt, &fr_cnt) != 0 ||
        ddx_count_sides((const u32 *)(uintptr_t)uptr, ulen, &ul_cnt, &ur_cnt) != 0) {
        err = 3u;
        goto fail;
    }

    u32 cap[2][2];
    cap[0][0] = dma_upper_bound(fl_cnt);
    cap[0][1] = dma_upper_bound(ul_cnt);
    cap[1][0] = dma_upper_bound(fr_cnt);
    cap[1][1] = dma_upper_bound(ur_cnt);
    if (cap[0][0] + cap[0][1] > DDX_MAX_TABLE_BYTES ||
        cap[1][0] + cap[1][1] > DDX_MAX_TABLE_BYTES) {
        err = 4u;
        goto fail;
    }

    u32 max_pts = fl_cnt;
    if (fr_cnt > max_pts) max_pts = fr_cnt;
    if (ul_cnt > max_pts) max_pts = ul_cnt;
    if (ur_cnt > max_pts) max_pts = ur_cnt;
    u32 scratch_words = max_pts ? max_pts : 1u;
    u32 total_cap = cap[0][0] + cap[0][1] + cap[1][0] + cap[1][1];

    scratch_mem = k60_native_alloc(scratch_words * 4u);
    out_mem = k60_native_alloc(total_cap + 16u);
    if (!scratch_mem || !out_mem) {
        err = 5u;
        goto fail;
    }
    u32 out_base = ((u32)(uintptr_t)out_mem + 15u) & ~15u;
    if (!span_in_dma(out_base, total_cap) ||
        !spans_separate(out_base, total_cap, fptr, flen) ||
        !spans_separate(out_base, total_cap, uptr, ulen)) {
        err = 6u;
        goto fail;
    }

    u32 cur = out_base;
    struct k60_ddx_table tmp[2][2];
    const u32 srcs[2] = { fptr, uptr };
    const u32 lens[2] = { flen, ulen };
    for (u32 s = 0; s < 2u; s++) {
        for (u32 k = 0; k < 2u; k++) {
            int rc = k60_ddx_project((const u32 *)(uintptr_t)srcs[k], lens[k],
                                     s + 1u, (u32 *)scratch_mem, scratch_words,
                                     (u32 *)(uintptr_t)cur, cap[s][k], &tmp[s][k]);
            if (rc != 0) {
                err = 0x10u | (u32)(-rc);
                goto fail;
            }
            cur += tmp[s][k].dma;
        }
    }
    u32 total_dma = cur - out_base;
    k60_native_free(scratch_mem);
    scratch_mem = 0;

    /* Re-verify source objects stayed stable across the entire build. */
    u32 ptr2[2] = { 0, 0 }, len2[2] = { 0, 0 };
    if (__atomic_load_n(&rt->inval_epoch, __ATOMIC_ACQUIRE) != epoch0 ||
        read_ddx_sources(ptr2, len2) != 0 ||
        ptr2[0] != fptr || len2[0] != flen || ptr2[1] != uptr || len2[1] != ulen) {
        err = 7u;
        goto fail;
    }

    /* Flush L1+L2 D-cache so DMAC (0x24D4EC) sees all 4 tables in RAM.
     * Note: 0x56DED8 is an ARM-mode entry (bit 0 MUST be 0 for BLX Thumb->ARM). */
    ((void (*)(u32, u32))0x56ded8u)(out_base, total_dma);

    rt->raw_alloc = (u32)(uintptr_t)out_mem;
    rt->dma_bytes = total_dma;
    rt->src_flen = flen;
    rt->src_ulen = ulen;
    rt->last_err = 0;
    for (u32 s = 0; s < 2u; s++)
        for (u32 k = 0; k < 2u; k++)
            rt->ctx.table[s][k] = tmp[s][k];
    rt->ctx.magic = K60_DDX_MAGIC;
    __asm__ volatile("dmb sy" ::: "memory");
    rt->ctx.ready = 1u;
    __asm__ volatile("dmb sy" ::: "memory");
    u32 building = K60_DDX_STATE_BUILDING;
    if (!__atomic_compare_exchange_n(&rt->build_state, &building,
                                     K60_DDX_STATE_READY, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        /* Invalidated concurrently while BUILDING; READY was never published. */
        err = 7u;
        rt->raw_alloc = 0;
        rt->dma_bytes = 0;
        goto fail;
    }
    return;

fail:
    if (scratch_mem) k60_native_free(scratch_mem);
    if (out_mem) k60_native_free(out_mem);
    rt->ctx.ready = 0;
    rt->last_err = err;
    __atomic_store_n(&rt->build_state, K60_DDX_STATE_DISABLED, __ATOMIC_RELEASE);
}

#ifdef K58_FRONTEND
/* 0x0882 1:1 SplitEE DDX: exact window-local crop from native idx0 (7032x4688).
 * Matches Sony factory compiler output for 0x0880 (idx11/12) and 0x0821 (idx22/23)
 * byte-for-byte; private key indices 27/28, attr=0, rm=1, zero scratch alloc. */
static int request_matches_0882_splitee(const struct k60_ddx_desc *d,
                                                      const u8 *info,
                                                      const struct k60_ddx_window *w) {
    if (info[0] != 0x82u || info[1] != 0x08u || info[2] || info[3]) return 0;
    u32 side = info[4];
    if (side != 1u && side != 2u) return 0;
    if (((d->key >> 8) & 0xfffu) != 300u || (d->key >> 20) != 300u ||
        d->len[0] || d->len[1])
        return 0;
    if (w->x < 0 || w->y < 0 || !w->w || !w->h || (w->x & 3) ||
        (u32)w->x + w->w > 7032u || (u32)w->y + w->h > 4688u)
        return 0;
    return 1;
}

static __attribute__((noinline, section(".text.k58_hooks")))
int k58_ddx_scan_or_emit(const u32 *src, u32 bytes, const struct k60_ddx_window *w,
                         u32 *dst, u32 capacity, struct k60_ddx_table *meta,
                         u32 *out_words) {
    if ((bytes & 7u) || bytes > DDX_MAX_TABLE_BYTES ||
        (bytes && (!src || ((uintptr_t)src & 3u))))
        return -1;
    if (dst && (((uintptr_t)dst & 15u) || !meta)) return -1;
    u32 x0 = (u32)w->x, y0 = (u32)w->y, x1 = x0 + w->w, y1 = y0 + w->h;
    u32 bx0 = x0 >> 2, bx_end = (x1 + 3u) >> 2;
    u32 tail_mask = (x1 & 3u) ? ((1u << (x1 & 3u)) - 1u) : 15u;
    u32 n = 0, previous = 0, have = 0, ended = (bytes == 0u);
    for (u32 i = 0; i < bytes / 4u; i++) {
        u32 v = src[i], block = v & 0xfffffff0u;
        if (v == DDX_END) { ended = 1u; continue; }
        if (ended || !(v & 15u) || (v & 0xc0000000u) || (have && block <= previous))
            return -2;
        previous = block;
        have = 1u;
        u32 y = (v >> 16) & 0x3fffu, bx = (v >> 4) & 0xfffu;
        if (y >= 4688u || bx * 4u >= 7032u) return -2;
        if (y < y0 || y >= y1 || bx < bx0 || bx >= bx_end) continue;
        u32 mask = v & 15u;
        if (bx + 1u == bx_end) mask &= tail_mask;
        if (!mask) continue;
        if (n >= DDX_MAX_POINTS) return -3;
        if (dst) {
            if ((n + 1u) * 4u > capacity) return -4;
            dst[n] = ((y - y0) << 16) | ((bx - bx0) << 4) | mask;
        }
        n++;
    }
    if (!ended) return -2;
    if (out_words) *out_words = n;
    if (dst) {
        u32 logical = ((n + 1u) * 4u + 7u) & ~7u;
        u32 dma = (logical + 15u) & ~15u;
        if (dma > capacity || dma > DDX_MAX_TABLE_BYTES) return -4;
        for (u32 i = n; i < dma / 4u; i++) dst[i] = DDX_END;
        meta->ptr = (u32)(uintptr_t)dst;
        meta->logical = logical;
        meta->dma = dma;
    }
    return 0;
}

static __attribute__((noinline)) void k58_ddx_build_side_once(struct k58_ddx_runtime *rt,
                                                  u32 side_idx,
                                                  const struct k60_ddx_window *w) {
    struct k58_ddx_side *s = &rt->side[side_idx];
    u32 expected = K60_DDX_STATE_UNINIT;
    if (!__atomic_compare_exchange_n(&s->build_state, &expected,
                                     K60_DDX_STATE_BUILDING, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return;

    u32 epoch0 = __atomic_load_n(&rt->inval_epoch, __ATOMIC_ACQUIRE);
    u32 err = 0;
    void *out_mem = 0;
    u32 ptr[2] = { 0, 0 }, len[2] = { 0, 0 }, cap[2] = { 0, 0 };
    err = (u32)read_ddx_sources(ptr, len);
    if (err) goto fail;
    for (u32 k = 0; k < 2u; k++) {
        u32 n = 0;
        if (k58_ddx_scan_or_emit((const u32 *)(uintptr_t)ptr[k], len[k], w, 0, 0, 0, &n) != 0) {
            err = 3u;
            goto fail;
        }
        cap[k] = dma_upper_bound(n);
    }
    u32 total_cap = cap[0] + cap[1];
    if (total_cap > DDX_MAX_TABLE_BYTES) { err = 4u; goto fail; }
    out_mem = k60_native_alloc(total_cap + 16u);
    if (!out_mem) { err = 5u; goto fail; }
    u32 out_base = ((u32)(uintptr_t)out_mem + 15u) & ~15u;
    if (!span_in_dma(out_base, total_cap) ||
        !spans_separate(out_base, total_cap, ptr[0], len[0]) ||
        !spans_separate(out_base, total_cap, ptr[1], len[1])) {
        err = 6u;
        goto fail;
    }
    struct k60_ddx_table tmp[2];
    u32 dst_cur = out_base;
    for (u32 k = 0; k < 2u; k++) {
        int rc = k58_ddx_scan_or_emit((const u32 *)(uintptr_t)ptr[k], len[k], w,
                                      (u32 *)(uintptr_t)dst_cur, cap[k], &tmp[k], 0);
        if (rc != 0) { err = 0x10u | (u32)(-rc); goto fail; }
        dst_cur += tmp[k].dma;
    }
    u32 total_dma = tmp[0].dma + tmp[1].dma;
    u32 ptr2[2] = { 0, 0 }, len2[2] = { 0, 0 };
    if (__atomic_load_n(&rt->inval_epoch, __ATOMIC_ACQUIRE) != epoch0 ||
        read_ddx_sources(ptr2, len2) != 0 ||
        ptr2[0] != ptr[0] || len2[0] != len[0] || ptr2[1] != ptr[1] || len2[1] != len[1]) {
        err = 7u;
        goto fail;
    }
    ((void (*)(u32, u32))0x56ded8u)(out_base, total_dma);
    s->raw_alloc = (u32)(uintptr_t)out_mem;
    s->dma_bytes = total_dma;
    s->win = *w;
    s->table[0] = tmp[0];
    s->table[1] = tmp[1];
    __asm__ volatile("dmb sy" ::: "memory");
    u32 building = K60_DDX_STATE_BUILDING;
    if (!__atomic_compare_exchange_n(&s->build_state, &building,
                                     K60_DDX_STATE_READY, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        err = 7u;
        s->raw_alloc = 0;
        s->dma_bytes = 0;
        goto fail;
    }
    return;

fail:
    if (out_mem) k60_native_free(out_mem);
    rt->last_err = err;
    __atomic_store_n(&s->build_state, K60_DDX_STATE_DISABLED, __ATOMIC_RELEASE);
}

static __attribute__((noinline)) void k58_ddx_try_select(struct k60_ddx_desc *d, const u8 *info,
                                             const struct k60_ddx_window *w) {
    if (!request_matches_0882_splitee(d, info, w) ||
        !object_ready(K60_DDX_FACTORY_OBJ) || !object_ready(K60_DDX_USER_OBJ))
        return;
    struct k58_ddx_runtime *rt = k58_ddx_runtime_ptr();
    if (!rt) return;
    u32 side = info[4];
    struct k58_ddx_side *s = &rt->side[side - 1u];
    u32 st = __atomic_load_n(&s->build_state, __ATOMIC_ACQUIRE);
    if (st == K60_DDX_STATE_UNINIT) {
        k58_ddx_build_side_once(rt, side - 1u, w);
        st = __atomic_load_n(&s->build_state, __ATOMIC_ACQUIRE);
    }
    if (st != K60_DDX_STATE_READY) return;
    if (s->win.x != w->x || s->win.y != w->y || s->win.w != w->w || s->win.h != w->h)
        return;
    u32 idx = 26u + side; /* private key indices 27/28 */
    d->key = (idx << 20) | (idx << 8) | (d->key & 255u);
    d->ptr[0] = s->table[0].ptr;
    d->len[0] = s->table[0].logical;
    d->ptr[1] = s->table[1].ptr;
    d->len[1] = s->table[1].logical;
    d->attr = 0u;
    d->x = (u16)w->x;
    d->y = (u16)w->y;
    d->w = w->w;
    d->h = w->h;
    d->rm = 1u;
    __atomic_fetch_add(&rt->select_hits, 1u, __ATOMIC_RELAXED);
}
#endif

u32 k60_ddx_load_hook(u32 cache, u32 hw, struct k60_ddx_desc *d,
                      struct k60_ddx_window *w, const u8 *info) {
    if (request_matches_5002_splitee(d, info, w) &&
        object_ready(K60_DDX_FACTORY_OBJ) && object_ready(K60_DDX_USER_OBJ)) {
        struct k60_ddx_runtime *rt = k60_ddx_runtime_ptr();
        if (rt) {
            u32 st = __atomic_load_n(&rt->build_state, __ATOMIC_ACQUIRE);
            if (st == K60_DDX_STATE_UNINIT) {
                ddx_build_once(rt);
                st = __atomic_load_n(&rt->build_state, __ATOMIC_ACQUIRE);
            }
            if (st == K60_DDX_STATE_READY &&
                k60_ddx_select(d, info, w, &rt->ctx))
                __atomic_fetch_add(&rt->select_hits, 1u, __ATOMIC_RELAXED);
        }
    }
#ifdef K58_FRONTEND
    else {
        k58_ddx_try_select(d, info, w);
    }
#endif
    return ((u32 (*)(u32, u32, struct k60_ddx_desc *, struct k60_ddx_window *))0x7d9473u)(
        cache, hw, d, w);
}

void k60_ddx_invalidate_obj(u32 obj) {
    if (obj != K60_DDX_FACTORY_OBJ && obj != K60_DDX_USER_OBJ) return;
    struct k60_ddx_runtime *rt = k60_ddx_runtime_ptr();
    if (!rt) return;
    __atomic_fetch_add(&rt->inval_epoch, 1u, __ATOMIC_SEQ_CST);
    rt->ctx.ready = 0u;
    /* Lock out until cold reset if tables are already BUILDING or READY;
     * pre-build boot loads leave build_state==UNINIT so first 5002 still builds.
     * Never free rt->raw_alloc here to avoid racing in-flight DMA. */
    u32 st = __atomic_load_n(&rt->build_state, __ATOMIC_ACQUIRE);
    if (st == K60_DDX_STATE_READY || st == K60_DDX_STATE_BUILDING)
        __atomic_store_n(&rt->build_state, K60_DDX_STATE_DISABLED, __ATOMIC_RELEASE);
#ifdef K58_FRONTEND
    struct k58_ddx_runtime *rt58 = k58_ddx_runtime_ptr();
    if (rt58) {
        __atomic_fetch_add(&rt58->inval_epoch, 1u, __ATOMIC_SEQ_CST);
        for (u32 i = 0; i < 2u; i++) {
            u32 st58 = __atomic_load_n(&rt58->side[i].build_state, __ATOMIC_ACQUIRE);
            if (st58 == K60_DDX_STATE_READY || st58 == K60_DDX_STATE_BUILDING)
                __atomic_store_n(&rt58->side[i].build_state, K60_DDX_STATE_DISABLED, __ATOMIC_RELEASE);
        }
    }
#endif
    __asm__ volatile("dmb sy" ::: "memory");
}
