/* loopback.c - the C core talking to itself, as a wiring example. No hardware: the "IR link" is a byte queue.
 *
 *   a cc53_vendo scans a cc53_badge, sells it item "42" (25 credits), and is refused the red badge ("1337");
 *   a cc53_evil with plan 1 then gets "1337" from a vendo whose gate option is off;
 *   a transmit routine shows the guard every app needs around the two destructive frame types.
 *
 * Build and run:  make -C portable/c example        (prints "loopback: ok")
 *
 * On a real board the four callbacks below become: UART RX at 3000 baud behind a 38 kHz IR demodulator,
 * a 38 kHz-modulated transmit of the same UART framing (or cc53_to_pulses + a pulse transmitter),
 * a millisecond tick, and the hardware random number generator.
 */
#include <stdio.h>
#include <string.h>

#include "../cyphercon53.h"

/* ------------------------------------------------------------------ a fake link with one device on it */
typedef struct {
    cc53_badge *badge;                      /* exactly one of these two is set */
    cc53_evil *evil;
    uint8_t  rx[CC53_FRAME_MAX];            /* what the device answered, waiting to be read */
    size_t   rx_len;
    uint32_t ms;
    uint32_t lcg;
} link_t;

static void link_write(void *ctx, const uint8_t *data, size_t len)
{
    link_t *l = (link_t *)ctx;
    l->rx_len = l->badge ? cc53_badge_on_frame(l->badge, data, len, l->rx)
                         : cc53_evil_on_frame(l->evil, data, len, l->rx);
}

static size_t link_read(void *ctx, uint8_t *buf, size_t cap, uint32_t timeout_ms)
{
    link_t *l = (link_t *)ctx;
    size_t n = l->rx_len < cap ? l->rx_len : cap;
    if (n == 0) {
        l->ms += timeout_ms;                /* nothing arrived: the time was spent waiting */
        return 0;
    }
    memcpy(buf, l->rx, n);
    memmove(l->rx, l->rx + n, l->rx_len - n);
    l->rx_len -= n;
    return n;
}

static uint32_t link_now(void *ctx)
{
    return ((link_t *)ctx)->ms;
}

static void link_random(void *ctx, uint8_t *out, size_t n)      /* use the hardware RNG on a real board */
{
    link_t *l = (link_t *)ctx;
    while (n--) {
        l->lcg = l->lcg * 1664525u + 1013904223u;
        *out++ = (uint8_t)(l->lcg >> 24);
    }
}

/* ------------------------------------------------------------------ the vendo's key table and dispenser */
static const uint8_t KEY[CC53_BLOCK_LEN] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99 };
#define BADGE_ID 0x0123

static const uint8_t *key_for(void *user, uint16_t badge_id)
{
    (void)user;
    return badge_id == BADGE_ID ? KEY : NULL;
}

static int dispensed_row = -1, dispensed_col = -1;

static void on_dispense(void *user, int row, int col)
{
    (void)user;
    dispensed_row = row;
    dispensed_col = col;
}

/* ------------------------------------------------------------------ the guard around destructive frames */
/* Route every transmit your UI can trigger through one function like this. "armed" is set only by a separate,
 * deliberate confirmation (for example a three-second button hold on a clearly worded screen), and cleared
 * again after one use. */
static int guarded_tx(const cc53_io *io, const uint8_t *raw, size_t len, int *armed)
{
    cc53_frame f;
    if (!cc53_parse(raw, len, &f))
        return 0;
    if (cc53_is_destructive(f.type)) {
        if (!*armed)
            return 0;                       /* refused */
        *armed = 0;
    }
    io->write(io->ctx, raw, len);
    return 1;
}

static int check(const char *what, int ok)
{
    printf("%s %s\n", ok ? "PASS" : "FAIL", what);
    return ok ? 0 : 1;
}

int main(void)
{
    static cc53_badge badge;
    static cc53_evil evil;
    static cc53_vendo vendo;
    static link_t link;
    cc53_io io;
    uint8_t frame[CC53_FRAME_MAX];
    size_t n;
    unsigned i;
    int bad = 0, armed = 0;

    io.read = link_read;
    io.write = link_write;
    io.now_ms = link_now;
    io.random = link_random;
    io.ctx = &link;
    link.lcg = 53;

    /* a badge that has met 59 others */
    cc53_badge_init(&badge, BADGE_ID, KEY, 1, 1);
    for (i = 1; i < 60; i++) {
        n = cc53_build(frame, CC53_ST_CON_START, CC53_T_PING, (uint16_t)i, NULL, 0);
        cc53_badge_on_frame(&badge, frame, n, frame);
    }
    link.badge = &badge;

    cc53_vendo_init(&vendo, &io, key_for, NULL);                /* transmits nothing */
    vendo.on_dispense = on_dispense;
    vendo.timeout_ms = 200;
    bad += check("init sends nothing", link.rx_len == 0 && link.ms == 0);

    bad += check("scan: 59 ids + itself + the vendo = 61 credits",
                 cc53_vendo_scan(&vendo, CC53_SCAN_TRIES) == CC53_SCAN_OK && vendo.badge.id == BADGE_ID && vendo.badge.credits == 61);
    bad += check("buy item 3 (\"42\") for 25",
                 cc53_vendo_buy(&vendo, "42") == CC53_VENDED && dispensed_row == 0 && dispensed_col == 0 && badge.spent == 25);
    bad += check("red badge refused by the 2022 rules", cc53_vendo_buy(&vendo, "1337") == CC53_INSUFFICIENT);
    bad += check("unknown code", cc53_vendo_buy(&vendo, "nope") == CC53_INVALID);

    /* the evil badge, plan 1, in front of a vendo with the gate off */
    cc53_evil_init(&evil, BADGE_ID, KEY, 1, CC53_F_CON_START, link_random, &link);
    link.badge = NULL;
    link.evil = &evil;
    vendo.gate = 0;
    dispensed_row = dispensed_col = -1;
    bad += check("evil scan shows 768", cc53_vendo_scan(&vendo, CC53_SCAN_TRIES) == CC53_SCAN_OK && vendo.badge.credits == 768);
    bad += check("evil badge takes item 33 when the gate is off",
                 cc53_vendo_buy(&vendo, "1337") == CC53_VENDED && vendo.sale.requested == 0x1000 && dispensed_row == 1 && dispensed_col == 1);

    /* destructive frames stay behind the guard */
    link.evil = NULL;
    link.badge = &badge;
    n = cc53_reset_frame(frame);
    bad += check("reset frame refused while not armed", guarded_tx(&io, frame, n, &armed) == 0 && badge.spent == 25);
    n = cc53_build(frame, 0, CC53_T_PING, 0x0077, NULL, 0);
    bad += check("an ordinary ping goes out", guarded_tx(&io, frame, n, &armed) == 1);
    armed = 1;                              /* in this example the "badge" is a struct in memory: wiping it is harmless */
    n = cc53_reset_frame(frame);
    bad += check("reset frame sent once armed, and the guard disarms itself",
                 guarded_tx(&io, frame, n, &armed) == 1 && armed == 0 && badge.spent == 0 && badge.flags == 0);

    if (bad)
        printf("loopback: %d FAILED\n", bad);
    else
        printf("loopback: ok\n");
    return bad ? 1 : 0;
}
