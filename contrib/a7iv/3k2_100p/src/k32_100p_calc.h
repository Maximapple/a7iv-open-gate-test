/* SPDX-License-Identifier: GPL-3.0-only */
/* Copyright (C) 2026 Maximapple (contributor; see NOTICE) */
/*
 * Pure freestanding 3.2K 100p PAL CMOS timing calculator, IMX710 129-row
 * register matrix builder, and encoder stride/alignment guard.
 *
 * Strictly RAM-only dry-run: zero flash writes, zero /setting access,
 * zero syscalls, zero live ROM hooks.
 * OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
 */
#ifndef K32_100P_CALC_H
#define K32_100P_CALC_H

#include <stdint.h>

#define K32_MAGIC 0x334B3231u /* "3K21" */
#define K32_F_REF_HZ 72000000u
#define K32_MAX_FRAC_DEN 255u
#define K32_STOCK_02D9_UNIT_BYTES 13271040u /* 3840x2160 16-bit/px unit */
#define K32_FX2_HW_MP_LIMIT 699801600u      /* 6528x4288@25p ceiling ref */
#define K32_REG_ROWS 129u

#define K32_OK 0u
#define K32_ERR_ARG 1u
#define K32_ERR_FRAC_DEN 2u
#define K32_ERR_V_UNDERFLOW 3u
#define K32_ERR_FPS_MISMATCH 4u
#define K32_ERR_STRIDE_DRIFT 5u
#define K32_ERR_BUFFER_OVERFLOW 6u
#define K32_ERR_THROUGHPUT 7u
#define K32_ERR_REG_GUARD 8u

typedef struct {
    uint32_t ref_hz;
    uint32_t h_int;
    uint32_t v;
    int32_t step;
    uint32_t den;
    uint32_t count;
    uint32_t mult;
    uint32_t target_fps;
    uint32_t readout_units;
    uint32_t shr_step_h;
} k32_timing_in;

typedef struct {
    uint32_t h_bar_num;
    uint32_t h_bar_den;
    uint32_t t_line_ns;
    uint32_t t_frame_us;
    uint32_t fps_x1000;
    int32_t fps_ppm_err;
    uint32_t period_word;
    uint32_t frac_step_ctrl;
    uint32_t count_den;
    uint32_t shr_total_counts;
    uint32_t readout_units;
    uint32_t cycle_aligned;
    uint32_t exact_fraction_fits;
} k32_timing_out;

typedef struct {
    uint32_t active_h;
    uint32_t v_total;
    uint32_t top_edge_4;
    uint32_t top_edge_16;
    uint32_t bot_edge_16;
    uint32_t bot_edge_2;
    uint32_t pre_edges_sum; /* 28 + 10 = 38 */
    uint32_t aux_v_sum;     /* 124 for 0x5002 ZAF 3516x97 */
    uint32_t center_ref;    /* 2427 on A7C II 2.01 */
    uint32_t v_step;        /* 2 for 2x2 main sampling */
    uint32_t rx_hdr_hi;     /* 0x01C1 */
    uint32_t t_line_ns;
} k32_geom_in;

typedef struct {
    uint32_t primary_v_sum;
    uint32_t aux_v_sum;
    uint32_t rx_v_count;
    int32_t remaining_lines;
    int32_t remaining_us;
    uint32_t win_start;
    uint32_t half_span;
    uint32_t iif_rx_word;
    uint32_t pre_overflow_risk;
    uint32_t hw_verified_height;
    uint32_t readout_active_us;
} k32_window_out;

typedef struct {
    uint32_t active_w;
    uint32_t active_h;
    uint32_t fps;
    uint32_t writer_stride_px;
    uint32_t encoder_stride_px;
    uint32_t bits_per_px_num;
    uint32_t bits_per_px_den;
    uint32_t coded_bytes_per_px;
} k32_guard_in;

typedef struct {
    uint32_t writer_row_bytes;
    uint32_t encoder_row_bytes;
    int32_t row_stride_drift_bytes;
    uint32_t drift_at_row_101_bytes;
    uint32_t h_mod_16;
    uint32_t aligned_16;
    uint32_t nearest_h_16_up;
    uint32_t pixel_rate_hz;
    uint32_t coded_frame_bytes;
    uint32_t fits_stock_02d9_unit;
    uint32_t under_fx2_ceiling;
    uint32_t stride_ok;
} k32_guard_out;

typedef struct {
    uint32_t magic;
    uint32_t body_id;
    uint32_t status_pal_100p;
    uint32_t status_ntsc_mismatch;
    uint32_t status_k58_ref;
    uint32_t status_win_1890;
    uint32_t status_win_1782;
    uint32_t status_win_1792;
    uint32_t status_guard_c0144;
    uint32_t status_guard_1782;
    uint32_t status_guard_1792;
    uint32_t status_reg_matrix;
    k32_timing_out pal_100p;
    k32_timing_out ntsc_mismatch;
    k32_timing_out k58_ref;
    k32_window_out win_1890;
    k32_window_out win_1782;
    k32_window_out win_1792;
    k32_guard_out guard_c0144;
    k32_guard_out guard_1782;
    k32_guard_out guard_1792;
    uint32_t reg_patched_count;
    uint32_t r0001_val;
    uint32_t r0004_val;
    uint32_t r0005_val;
    uint32_t r0006_07_val;
    uint32_t r0008_09_val;
    uint32_t r000e_val;
    uint32_t r0010_val;
    uint32_t r0019_val;
    uint32_t r0581_val;
    uint32_t ram_only_dryrun;
} k32_runner_report;

uint32_t k32_compute_timing(const k32_timing_in *in, k32_timing_out *out);
uint32_t k32_compute_rx_and_window(const k32_geom_in *in, k32_window_out *out);
uint32_t k32_build_reg_matrix(const uint8_t *rom_base,
                              uint32_t cp_load_base,
                              uint32_t reg_table_va,
                              uint32_t col,
                              uint32_t win_start,
                              uint32_t half_span,
                              uint8_t regs_out[K32_REG_ROWS],
                              uint32_t *patched_out);
uint32_t k32_check_encoder_guard(const k32_guard_in *in, k32_guard_out *out);
uint32_t k32_runner_entry(uint32_t body_id,
                          const uint8_t *rom_base,
                          uint32_t cp_load_base,
                          uint32_t reg_table_va,
                          k32_runner_report *rep);

#endif
