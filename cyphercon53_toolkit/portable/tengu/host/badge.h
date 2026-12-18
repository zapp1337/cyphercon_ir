/* badge.h - HOST STAND-IN for the Tengucon 3.0 badge program API.
 *
 * Declares the same names as firmware/sdk/badge.h of the badge's firmware repository
 * (https://github.com/Maka8295/Badge2026, commit 595a286, licensed CC BY 4.0), so that the app sources build
 * on a computer against host/badge_host.c. What changed: the comments were rewritten; the macros and
 * prototypes are the same. When building for the badge, the firmware's own badge.h is used, not this file.
 * tests/test_tengu_app.py compares the two when a firmware checkout is available.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BADGE_RGB(r, g, b) ((uint16_t)((((r) & 0xf8) << 8) | (((g) & 0xfc) << 3) | ((b) >> 3)))

#define BADGE_KEY_CODE(row, col) ((row) * 16 + (col))

#define BADGE_NO_KEY (-1)

#define BADGE_KEY_ESC   BADGE_KEY_CODE(1, 1)
#define BADGE_KEY_DEL   BADGE_KEY_CODE(1, 14)
#define BADGE_KEY_TAB   BADGE_KEY_CODE(2, 1)
#define BADGE_KEY_SHIFT BADGE_KEY_CODE(3, 2)
#define BADGE_KEY_OK    BADGE_KEY_CODE(3, 14)
#define BADGE_KEY_DOWN  BADGE_KEY_CODE(5, 1)
#define BADGE_KEY_LEFT  BADGE_KEY_CODE(5, 2)
#define BADGE_KEY_UP    BADGE_KEY_CODE(6, 1)
#define BADGE_KEY_A     BADGE_KEY_CODE(6, 2)
#define BADGE_KEY_RIGHT BADGE_KEY_CODE(7, 1)
#define BADGE_KEY_B     BADGE_KEY_CODE(7, 2)

#define BADGE_TEXT_SMALL 0
#define BADGE_TEXT_BODY  1
#define BADGE_TEXT_TITLE 2

void badge_clear(uint16_t rgb565);
void badge_fill_rect(int x, int y, int w, int h, uint16_t rgb565);
void badge_draw_text(int x, int y, const char *text, uint16_t rgb565, int size);
int badge_screen_width(void);
int badge_screen_height(void);
int badge_key_pressed(void);
bool badge_key_held(int code);
uint32_t badge_millis(void);
void badge_delay_ms(uint32_t ms);
const char *badge_name(void);

#ifdef __cplusplus
}
#endif
