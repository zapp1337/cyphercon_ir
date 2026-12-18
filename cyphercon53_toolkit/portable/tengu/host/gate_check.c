/* gate_check.c - calls the app's transmit gate (fl_tx in fl_link.c) directly, with no screens in between.
 *
 * Linked with badge_host.c in place of the app's own app_main (make gate). Returns 0 if every call did what
 * the gate promises, otherwise the number of the first check that did not. tests/test_tengu_app.py also checks
 * what reached the link: exactly the frames marked "passes" below, in this order.
 */
#include <string.h>

#include "badge.h"
#include "fl.h"

static uint8_t reset[CC53_FRAME_MAX], uber[CC53_FRAME_MAX], ping[CC53_FRAME_MAX], two[2 * CC53_FRAME_MAX];
static size_t reset_len, uber_len, ping_len;

int app_main(void)
{
    static const uint8_t who[2] = { 0x01, 0xB5 };
    int n = 0;
    fl_link_init();
    reset_len = cc53_reset_frame(reset);
    uber_len = cc53_build(uber, 0, CC53_T_UBER, CC53_VENDO_ID, who, 2);
    ping_len = cc53_build(ping, CC53_ST_CON_START, CC53_T_PING, 0x0123, NULL, 0);
    memcpy(two, ping, ping_len);
    memcpy(two + ping_len, ping, ping_len);

#define CHECK(cond) do { n++; if (!(cond)) return n; } while (0)
    /* shut: nothing is running */
    CHECK(fl_tx(ping, ping_len) == 0);
    CHECK(fl_tx(reset, reset_len) == 0);
    fl_l.permit = CC53_T_RESET;
    CHECK(fl_tx(reset, reset_len) == 0);                /* a permit alone does not open the gate */
    CHECK(fl_l.permit == CC53_T_RESET);
    fl_l.permit = 0;
    /* open, as during an action */
    fl_l.tx_open = 1;
    CHECK(fl_tx(ping, ping_len) == 1);                  /* passes: an ordinary frame */
    CHECK(fl_tx(ping, ping_len - 1) == 0);              /* not a whole frame */
    CHECK(fl_tx(two, 2 * ping_len) == 0);               /* more than one frame */
    CHECK(fl_tx(ping, 0) == 0);
    CHECK(fl_tx(two + 3, ping_len) == 0);               /* the right length, not a frame */
    CHECK(fl_tx(reset, reset_len) == 0);                /* destructive, no permit */
    CHECK(fl_tx(uber, uber_len) == 0);
    CHECK(fl_tx_build(0, CC53_T_UBER, CC53_VENDO_ID, who, 2) == 0);
    fl_l.permit = CC53_T_UBER;
    CHECK(fl_tx(reset, reset_len) == 0);                /* a permit for the other type */
    CHECK(fl_l.permit == CC53_T_UBER);
    CHECK(fl_tx(ping, ping_len) == 1);                  /* passes; an ordinary frame does not use the permit up */
    CHECK(fl_l.permit == CC53_T_UBER);
    CHECK(fl_tx(uber, uber_len) == 1);                  /* passes */
    CHECK(fl_l.permit == 0);
    CHECK(fl_tx(uber, uber_len) == 0);                  /* one frame per permit */
    fl_l.permit = CC53_T_RESET;
    CHECK(fl_tx(reset, reset_len) == 1);                /* passes */
    CHECK(fl_tx(reset, reset_len) == 0);
    fl_l.tx_open = 0;
    CHECK(fl_tx(ping, ping_len) == 0);
    CHECK(fl_l.tx_frames == 4);
    CHECK(fl_l.tx_refused == 14);
#undef CHECK
    badge_delay_ms(1);
    return 0;
}
