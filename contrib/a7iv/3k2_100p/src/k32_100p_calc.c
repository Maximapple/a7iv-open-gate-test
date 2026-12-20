/* SPDX-License-Identifier: GPL-3.0-only */
/* Copyright (C) 2026 Maximapple (contributor; see NOTICE) */
/*
 * Pure freestanding 3.2K 100p PAL CMOS timing calculator, IMX710 129-row
 * register matrix builder, and encoder stride/alignment guard.
 *
 * Strictly RAM-only dry-run: zero flash writes, zero /setting access,
 * zero syscalls, zero libc dependencies.
 * OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
 */
#include "k32_100p_calc.h"

static uint64_t k32_udiv64(uint64_t num, uint64_t den) {
    if (den == 0u) return 0u;
    uint64_t q = 0u;
    uint64_t r = 0u;
    for (int i = 63; i >= 0; --i) {
        r = (r << 1) | ((num >> i) & 1u);
        if (r >= den) {
            r -= den;
            q |= (1ull << i);
        }
    }
    return q;
}

static uint32_t k32_gcd32(uint32_t a, uint32_t b) {
    while (b != 0u) {
        uint32_t t = a % b;
        a = b;
        b = t;
    }
    return a ? a : 1u;
}

static void k32_zero(void *p, uint32_t n) {
    uint8_t *b = (uint8_t *)p;
    for (uint32_t i = 0u; i < n; ++i) b[i] = 0u;
}

static uint32_t k32_rd32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint16_t k32_rd16_le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

uint32_t k32_compute_timing(const k32_timing_in *in, k32_timing_out *out) {
    if (!in || !out || !in->ref_hz || !in->h_int || !in->v || !in->mult || !in->target_fps)
        return K32_ERR_ARG;
    k32_zero(out, (uint32_t)sizeof(*out));

    uint32_t den = in->den ? in->den : 1u;
    int64_t num_s = (int64_t)in->h_int * (int64_t)den + (int64_t)in->step * (int64_t)in->count;
    if (num_s <= 0) return K32_ERR_ARG;
    uint32_t raw_num = (uint32_t)num_s;
    uint32_t g = k32_gcd32(raw_num, den);
    uint32_t h_num = raw_num / g;
    uint32_t h_den = den / g;

    out->h_bar_num = h_num;
    out->h_bar_den = h_den;
    out->exact_fraction_fits = (in->h_int >= 1u && (in->step == 0 || in->den <= K32_MAX_FRAC_DEN)) ? 1u : 0u;
    uint64_t vm = (uint64_t)in->v * (uint64_t)in->mult;
    uint64_t vm_q = k32_udiv64(vm, h_den);
    out->cycle_aligned = (vm == vm_q * h_den) ? 1u : 0u;

    /* T_line in nanoseconds: H_bar * 1e9 / f_ref */
    uint64_t t_line_ns = k32_udiv64((uint64_t)h_num * 1000000000ull, (uint64_t)h_den * (uint64_t)in->ref_hz);
    uint64_t total_ticks = (uint64_t)h_num * (uint64_t)in->v * (uint64_t)in->mult;
    uint64_t ref_scaled = (uint64_t)in->ref_hz * (uint64_t)h_den;
    uint64_t t_frame_us = k32_udiv64(total_ticks * 1000000ull, ref_scaled);
    uint64_t fps_x1000 = k32_udiv64(ref_scaled * 1000ull, total_ticks);
    /* ppm error = (F_actual / F_target - 1) * 1e6 */
    uint64_t actual_e6 = k32_udiv64(ref_scaled * 1000000ull, total_ticks);
    uint64_t target_e6 = (uint64_t)in->target_fps * 1000000ull;
    int64_t ppm_diff = (int64_t)actual_e6 - (int64_t)target_e6;
    int32_t ppm = (int32_t)((ppm_diff >= 0)
        ? (int64_t)k32_udiv64((uint64_t)ppm_diff, in->target_fps)
        : -(int64_t)k32_udiv64((uint64_t)(-ppm_diff), in->target_fps));

    out->t_line_ns = (uint32_t)t_line_ns;
    out->t_frame_us = (uint32_t)t_frame_us;
    out->fps_x1000 = (uint32_t)fps_x1000;
    out->fps_ppm_err = ppm;

    /* SGC mode-1 packed words verified against ILCE-7CM2 2.01 hardware records */
    out->period_word = ((in->h_int - 1u) << 16) | ((in->v - 1u) & 0xFFFFu);
    out->frac_step_ctrl = (in->h_int << 16) | ((uint32_t)in->step & 0xFFFFu);
    out->count_den = ((in->count & 0xFFFFu) << 16) | (in->den & 0xFFFFu);

    uint32_t shr_step = in->shr_step_h ? in->shr_step_h : 1u;
    out->shr_total_counts = in->v / shr_step;
    out->readout_units = in->readout_units;

    if (!out->exact_fraction_fits) return K32_ERR_FRAC_DEN;
    if (ppm > 50 || ppm < -50) return K32_ERR_FPS_MISMATCH;
    return K32_OK;
}

uint32_t k32_compute_rx_and_window(const k32_geom_in *in, k32_window_out *out) {
    if (!in || !out || !in->active_h || !in->v_total || !in->v_step)
        return K32_ERR_ARG;
    k32_zero(out, (uint32_t)sizeof(*out));

    uint32_t span = in->top_edge_4 + in->top_edge_16 + in->active_h + in->bot_edge_16 + in->bot_edge_2;
    uint32_t primary_sum = in->pre_edges_sum + span;
    uint32_t rx_count = primary_sum + in->aux_v_sum - 2u;
    int32_t rem = (int32_t)in->v_total - (int32_t)rx_count;
    uint32_t half_span = span / 2u;
    uint32_t off_from_center = in->v_step * (in->top_edge_4 + in->top_edge_16 + in->active_h / 2u);
    uint32_t win_start = (in->center_ref > off_from_center) ? (in->center_ref - off_from_center) : 0u;

    out->primary_v_sum = primary_sum;
    out->aux_v_sum = in->aux_v_sum;
    out->rx_v_count = rx_count;
    out->remaining_lines = rem;
    if (rem >= 0) {
        out->remaining_us = (int32_t)k32_udiv64((uint64_t)(uint32_t)rem * (uint64_t)in->t_line_ns, 1000ull);
    } else {
        out->remaining_us = -(int32_t)k32_udiv64((uint64_t)(uint32_t)(-rem) * (uint64_t)in->t_line_ns, 1000ull);
    }
    out->win_start = win_start;
    out->half_span = half_span;
    out->iif_rx_word = (in->rx_hdr_hi << 16) | (rx_count & 0xFFFFu);
    out->pre_overflow_risk = (rem < 0) ? 1u : 0u;
    out->hw_verified_height = (in->active_h == 1782u) ? 1u : 0u;
    out->readout_active_us = (uint32_t)k32_udiv64((uint64_t)in->active_h * (uint64_t)in->t_line_ns, 1000ull);

    if (rem < 0) return K32_ERR_V_UNDERFLOW;
    return K32_OK;
}

uint32_t k32_build_reg_matrix(const uint8_t *rom_base,
                              uint32_t cp_load_base,
                              uint32_t reg_table_va,
                              uint32_t col,
                              uint32_t win_start,
                              uint32_t half_span,
                              uint8_t regs_out[K32_REG_ROWS],
                              uint32_t *patched_out) {
    if (!rom_base || !regs_out || col >= 20u || reg_table_va < cp_load_base)
        return K32_ERR_ARG;
    const uint32_t table_off = reg_table_va - cp_load_base;
    uint32_t patched = 0u;
    uint8_t r0001 = 0u, r0581 = 0u;

    for (uint32_t i = 0u; i < K32_REG_ROWS; ++i) {
        const uint8_t *row = rom_base + table_off + 24u * i;
        uint32_t dst_va = k32_rd32_le(row);
        if (dst_va < cp_load_base + 2u) return K32_ERR_REG_GUARD;
        uint16_t addr = k32_rd16_le(rom_base + (dst_va - cp_load_base - 2u));
        uint8_t val = row[4u + col];
        uint8_t orig = val;

        if (addr == 0x0001u) r0001 = val;
        if (addr == 0x0581u) r0581 = val;

        switch (addr) {
        case 0x0005u: val = 0x05u; break;
        case 0x0006u: val = (uint8_t)(win_start & 0xFFu); break;
        case 0x0007u: val = (uint8_t)((win_start >> 8) & 0x3Fu); break;
        case 0x0008u: val = (uint8_t)(half_span & 0xFFu); break;
        case 0x0009u: val = (uint8_t)((half_span >> 8) & 0x3Fu); break;
        case 0x000Eu: val = 0x10u; break;
        case 0x0010u: val = 0x21u; break;
        case 0x0019u: val = 0x2Bu; break;
        default: break;
        }
        if (val != orig) patched++;
        regs_out[i] = val;
    }

    if (patched_out) *patched_out = patched;
    /* Guard: must preserve 0x08 2x2 program and 11-bit source precision (R0581=0x05) */
    if (r0001 != 0x08u || r0581 != 0x05u) return K32_ERR_REG_GUARD;
    return K32_OK;
}

uint32_t k32_check_encoder_guard(const k32_guard_in *in, k32_guard_out *out) {
    if (!in || !out || !in->active_w || !in->active_h || !in->fps || !in->bits_per_px_den)
        return K32_ERR_ARG;
    k32_zero(out, (uint32_t)sizeof(*out));

    uint32_t w_bytes = (uint32_t)k32_udiv64((uint64_t)in->writer_stride_px * in->bits_per_px_num, in->bits_per_px_den);
    uint32_t e_bytes = (uint32_t)k32_udiv64((uint64_t)in->encoder_stride_px * in->bits_per_px_num, in->bits_per_px_den);
    int32_t drift = (int32_t)e_bytes - (int32_t)w_bytes;
    uint32_t abs_drift = (drift >= 0) ? (uint32_t)drift : (uint32_t)(-drift);

    out->writer_row_bytes = w_bytes;
    out->encoder_row_bytes = e_bytes;
    out->row_stride_drift_bytes = drift;
    out->drift_at_row_101_bytes = abs_drift * 100u; /* row 101 offset from row 1 */
    out->h_mod_16 = in->active_h & 15u;
    out->aligned_16 = (out->h_mod_16 == 0u) ? 1u : 0u;
    out->nearest_h_16_up = (in->active_h + 15u) & ~15u;
    out->pixel_rate_hz = in->active_w * in->active_h * in->fps;
    out->coded_frame_bytes = in->active_w * out->nearest_h_16_up * (in->coded_bytes_per_px ? in->coded_bytes_per_px : 2u);
    out->fits_stock_02d9_unit = (out->coded_frame_bytes <= K32_STOCK_02D9_UNIT_BYTES) ? 1u : 0u;
    out->under_fx2_ceiling = (out->pixel_rate_hz <= K32_FX2_HW_MP_LIMIT) ? 1u : 0u;
    out->stride_ok = (drift == 0) ? 1u : 0u;

    if (!out->stride_ok) return K32_ERR_STRIDE_DRIFT;
    if (!out->fits_stock_02d9_unit) return K32_ERR_BUFFER_OVERFLOW;
    if (!out->under_fx2_ceiling) return K32_ERR_THROUGHPUT;
    return K32_OK;
}

uint32_t k32_runner_entry(uint32_t body_id,
                          const uint8_t *rom_base,
                          uint32_t cp_load_base,
                          uint32_t reg_table_va,
                          k32_runner_report *rep) {
    if (!rep) return K32_ERR_ARG;
    k32_zero(rep, (uint32_t)sizeof(*rep));
    rep->magic = K32_MAGIC;
    rep->body_id = body_id;
    rep->ram_only_dryrun = 1u;

    /* 1. PAL 5002 -> 100p target (H=356+44/101, V=2020, M=1, readout_units=2) */
    k32_timing_in t_pal = {
        K32_F_REF_HZ, 356u, 2020u, 1, 101u, 44u, 1u, 100u, 2u, 2u
    };
    rep->status_pal_100p = k32_compute_timing(&t_pal, &rep->pal_100p);

    /* 2. NTSC H mismatch regression (356+4/241 with V=2020 -> ~100.1177 fps) */
    k32_timing_in t_ntsc_bad = {
        K32_F_REF_HZ, 356u, 2020u, 1, 241u, 4u, 1u, 100u, 2u, 2u
    };
    rep->status_ntsc_mismatch = k32_compute_timing(&t_ntsc_bad, &rep->ntsc_mismatch);

    /* 3. 5.8K 50p reference cross-check (H=426+114/211, V=3376, M=1) */
    k32_timing_in t_k58 = {
        K32_F_REF_HZ, 426u, 3376u, 1, 211u, 114u, 1u, 50u, 1u, 1u
    };
    rep->status_k58_ref = k32_compute_timing(&t_k58, &rep->k58_ref);

    /* 4. Window/RX checks: 1890 (PRE overflow), 1782 (SF HW OK on C2), 1792 (16-align untested) */
    k32_geom_in g1890 = { 1890u, 2020u, 4u, 16u, 16u, 2u, 38u, 124u, 2427u, 2u, 0x01C1u, rep->pal_100p.t_line_ns };
    k32_geom_in g1782 = { 1782u, 2020u, 4u, 16u, 16u, 2u, 38u, 124u, 2427u, 2u, 0x01C1u, rep->pal_100p.t_line_ns };
    k32_geom_in g1792 = { 1792u, 2020u, 4u, 16u, 16u, 2u, 38u, 124u, 2427u, 2u, 0x01C1u, rep->pal_100p.t_line_ns };
    rep->status_win_1890 = k32_compute_rx_and_window(&g1890, &rep->win_1890);
    rep->status_win_1782 = k32_compute_rx_and_window(&g1782, &rep->win_1782);
    rep->status_win_1792 = k32_compute_rx_and_window(&g1792, &rep->win_1792);

    /* 5. Encoder guard checks: C0144 stride drift (3168 vs 3200), aligned 1782, aligned 1792 */
    k32_guard_in e_bad  = { 3168u, 1782u, 100u, 3168u, 3200u, 10u, 8u, 2u };
    k32_guard_in e_1782 = { 3168u, 1782u, 100u, 3168u, 3168u, 10u, 8u, 2u };
    k32_guard_in e_1792 = { 3168u, 1792u, 100u, 3168u, 3168u, 10u, 8u, 2u };
    rep->status_guard_c0144 = k32_check_encoder_guard(&e_bad,  &rep->guard_c0144);
    rep->status_guard_1782  = k32_check_encoder_guard(&e_1782, &rep->guard_1782);
    rep->status_guard_1792  = k32_check_encoder_guard(&e_1792, &rep->guard_1792);

    /* 6. Optional real-ROM 129-row register matrix build (col 2 = 0x5002, 1782 window) */
    if (rom_base && reg_table_va >= cp_load_base) {
        uint8_t regs[K32_REG_ROWS];
        /* Use C2-verified start 499 (phase-adjusted from 497 -> 499) */
        rep->status_reg_matrix = k32_build_reg_matrix(
            rom_base, cp_load_base, reg_table_va, 2u, 499u, rep->win_1782.half_span,
            regs, &rep->reg_patched_count);
        rep->r0001_val = regs[0];
        rep->r0004_val = regs[1];
        rep->r0005_val = regs[2];
        rep->r0006_07_val = (uint32_t)regs[3] | ((uint32_t)regs[4] << 8);
        rep->r0008_09_val = (uint32_t)regs[5] | ((uint32_t)regs[6] << 8);
        rep->r000e_val = regs[7];
        rep->r0010_val = regs[8];
        rep->r0019_val = regs[10];
        rep->r0581_val = regs[66];
    } else {
        rep->status_reg_matrix = K32_ERR_ARG;
    }

    return (rep->status_pal_100p == K32_OK &&
            rep->status_ntsc_mismatch == K32_ERR_FPS_MISMATCH &&
            rep->status_k58_ref == K32_OK &&
            rep->status_win_1890 == K32_ERR_V_UNDERFLOW &&
            rep->status_win_1782 == K32_OK &&
            rep->status_win_1792 == K32_OK &&
            rep->status_guard_c0144 == K32_ERR_STRIDE_DRIFT &&
            rep->status_guard_1782 == K32_OK &&
            rep->status_guard_1792 == K32_OK &&
            (!rom_base || rep->status_reg_matrix == K32_OK))
        ? K32_OK : K32_ERR_REG_GUARD;
}
