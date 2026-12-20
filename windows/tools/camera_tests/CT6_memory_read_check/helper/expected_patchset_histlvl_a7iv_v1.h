/* Generated for histlvl_a7iv_v1. Do not edit. */
/* Electronic level on EVF/LCD Histogram DISP screens (2 raw .rodata bytes in appFw.so, 0 caves, 0 hooks). OFFLINE-EMULATED ONLY. */
#define DESIGN_NAME "histlvl_a7iv_v1"
#define GUARD_COUNT 3U
#define WRITE_COUNT 2U
struct app_guard { unsigned long addr; unsigned int len; int is_rw; const unsigned char *bytes; };
struct app_write { unsigned long addr; unsigned int len; int is_rw; const unsigned char *old_bytes; const unsigned char *new_bytes; };
static const unsigned char g_0[16] = { 0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
static const unsigned char g_1[5] = { 0x00, 0x00, 0x01, 0x00, 0x01 };
static const unsigned char g_2[8] = { 0x00, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x01 };
static const unsigned char w_old_0[1] = { 0x00 };
static const unsigned char w_new_0[1] = { 0x01 };
static const unsigned char w_old_1[1] = { 0x00 };
static const unsigned char w_new_1[1] = { 0x01 };
static const struct app_guard app_guards[GUARD_COUNT] = {
    { 0x0UL, 16U, 0, g_0 },
    { 0x42ebb0eUL, 5U, 0, g_1 },
    { 0x42f2bc0UL, 8U, 0, g_2 },
};
static const struct app_write app_writes[WRITE_COUNT] = {
    { 0x42ebb11UL, 1U, 0, w_old_0, w_new_0 },
    { 0x42f2bc3UL, 1U, 0, w_old_1, w_new_1 },
};
