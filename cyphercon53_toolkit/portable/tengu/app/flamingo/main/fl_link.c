/* fl_link.c - the IR link: the transmit gate, the receive path, and the small exchanges built on them.
 *
 * badge_ir_send is called in exactly one place (fl_tx) and badge_ir_recv in exactly one place (fl_rx).
 */
#include <string.h>

#include "badge.h"
#include "badge_ir.h"
#include "fl.h"
#include "fl_keys.h"

fl_link fl_l;

/* ------------------------------------------------------------------------------------------- random */
/* A badge program has no random source: the loader exports neither rand nor esp_random. This one is stirred
 * with the time of every key press and every byte heard. It decides the vending machine's three once bytes
 * and an emulated badge's once, which need to vary, not to be secret. */
void fl_stir(uint32_t v)
{
    uint32_t x = fl_l.rng ^ (v * 2654435761u) ^ badge_millis();
    if (x == 0)
        x = 0x53C0FFEEu;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    fl_l.rng = x;
}

void fl_random(void *ctx, uint8_t *out, size_t n)
{
    (void)ctx;
    while (n--) {
        fl_stir((uint32_t)n);
        *out++ = (uint8_t)(fl_l.rng >> 11);
    }
}

/* ------------------------------------------------------------------------------------------- keys */
const uint8_t *fl_key_for(void *user, uint16_t badge_id)
{
    (void)user;
    if (badge_id >= FL_KEY_IDS || !((fl_key_present[badge_id >> 3] >> (badge_id & 7)) & 1))
        return NULL;
    return fl_key_table[badge_id];
}

/* ------------------------------------------------------------------------------------------- what was heard */
const fl_heard *fl_heard_at(uint32_t back)
{
    uint32_t kept = fl_l.heard < FL_LOG_FRAMES ? fl_l.heard : FL_LOG_FRAMES;
    if (back >= kept)
        return NULL;
    return &fl_l.log[(fl_l.heard - 1u - back) % FL_LOG_FRAMES];
}

static void note_once(uint16_t id, uint16_t once)
{
    unsigned i;
    for (i = 0; i < fl_l.once_n; i++)
        if (fl_l.once_id[i] == id)
            break;
    if (i == fl_l.once_n) {
        if (fl_l.once_n < 4)
            fl_l.once_n++;
        else
            i = fl_l.heard % 4u;            /* table full: replace one */
    }
    fl_l.once_id[i] = id;
    fl_l.once_val[i] = once;
}

static void note_frame(const uint8_t *raw, size_t len)
{
    cc53_frame f;
    fl_heard *h;
    if (!cc53_parse(raw, len, &f))
        return;
    if (fl_l.echo_len == len && (int32_t)(badge_millis() - fl_l.echo_until) < 0
            && memcmp(raw, fl_l.echo, len) == 0) {
        fl_l.echo_len = 0;                  /* our own frame, seen by our own receiver: once */
        return;
    }
    h = &fl_l.log[fl_l.heard % FL_LOG_FRAMES];
    memset(h, 0, sizeof *h);
    h->n = ++fl_l.heard;
    h->type = f.type;
    h->status = f.status;
    h->id = f.sender_id;
    if (f.type == CC53_T_DUMP) {
        cc53_dump d;
        cc53_unpack_dump(f.data, &d);
        h->seen = (uint16_t)cc53_seen_count(d.bitmap, CC53_BITMAP_LEN);
        h->spent = d.spent;
        h->once = d.once;
        h->flags = d.flags;
        note_once(f.sender_id, d.once);
    } else {
        h->data_len = (uint8_t)(f.data_len > CC53_BLOCK_LEN ? CC53_BLOCK_LEN : f.data_len);
        memcpy(h->data, f.data, h->data_len);
    }
    if (f.type == CC53_T_SPEND && f.sender_id == CC53_VENDO_ID) {
        memcpy(fl_l.t3, raw, sizeof fl_l.t3);
        fl_l.have_t3 = 1;
    } else if (f.type == CC53_T_CONFIRM && fl_l.have_t3) {
        fl_pair *p = &fl_l.pair;
        unsigned i;
        p->have = 1;
        p->id = f.sender_id;
        p->have_once = 0;
        for (i = 0; i < fl_l.once_n; i++)
            if (fl_l.once_id[i] == f.sender_id) {
                p->have_once = 1;
                p->once = fl_l.once_val[i];
            }
        memcpy(p->t3, fl_l.t3, sizeof p->t3);
        memcpy(p->t4, raw, sizeof p->t4);
        fl_l.have_t3 = 0;
        fl_l.pairs++;
    }
}

/* ------------------------------------------------------------------------------------------- in */
size_t fl_rx(uint8_t *buf, size_t cap, uint32_t timeout_ms)
{
    uint8_t frame[CC53_FRAME_MAX];
    size_t done = 0, len;
    int n;
    if (cap == 0)
        return 0;
    n = badge_ir_recv(buf, cap, timeout_ms);
    if (n < 0) {
        fl_l.link_error = 1;
        return 0;
    }
    if (n == 0)
        return 0;
    fl_stir((uint32_t)n ^ ((uint32_t)buf[0] << 8));
    while (done < (size_t)n) {              /* the sniffer sees every byte, whoever asked for it */
        done += cc53_parser_push(&fl_l.sniff, buf + done, (size_t)n - done);
        while ((len = cc53_parser_next(&fl_l.sniff, frame)) != 0)
            note_frame(frame, len);
    }
    return (size_t)n;
}

void fl_listen(void)
{
    uint8_t buf[64];
    unsigned turns = 0;
    while (turns++ < 8 && fl_rx(buf, sizeof buf, 0) == sizeof buf) {
        /* more may be waiting */
    }
}

/* ------------------------------------------------------------------------------------------- out */
int fl_tx(const uint8_t *raw, size_t len)
{
    cc53_frame f;
    if (!fl_l.tx_open || !cc53_parse(raw, len, &f)) {
        fl_l.tx_refused++;                  /* nothing is running, or these bytes are not one valid frame */
        return 0;
    }
    if (cc53_is_destructive(f.type)) {
        if (fl_l.permit != f.type) {
            fl_l.tx_refused++;
            return 0;
        }
        fl_l.permit = 0;                    /* one frame per permit */
    }
    memcpy(fl_l.echo, raw, len);
    fl_l.echo_len = (uint16_t)len;
    if (badge_ir_send(raw, len) != (int)len) {
        fl_l.link_error = 1;
        fl_l.echo_len = 0;
        return 0;
    }
    fl_l.echo_until = badge_millis() + FL_ECHO_WINDOW_MS;
    fl_l.tx_frames++;
    if (f.type == CC53_T_DUMP)
        fl_l.tx_dumps++;
    else if (f.type == CC53_T_CONFIRM)
        fl_l.tx_confirms++;
    return 1;
}

int fl_tx_build(uint8_t status, uint8_t type, uint16_t sender, const uint8_t *data, size_t data_len)
{
    uint8_t raw[CC53_FRAME_MIN + CC53_BLOCK_LEN];
    size_t len;
    if (data_len > CC53_BLOCK_LEN)
        return 0;
    len = cc53_build(raw, status, type, sender, data, data_len);
    return len ? fl_tx(raw, len) : 0;
}

/* ------------------------------------------------------------------------------------------- the core's callbacks */
static size_t io_read(void *ctx, uint8_t *buf, size_t cap, uint32_t timeout_ms)
{
    (void)ctx;
    return fl_rx(buf, cap, timeout_ms);
}

static void io_write(void *ctx, const uint8_t *data, size_t len)
{
    (void)ctx;
    fl_tx(data, len);
}

static uint32_t io_now(void *ctx)
{
    (void)ctx;
    return badge_millis();
}

const cc53_io fl_io = { io_read, io_write, io_now, fl_random, NULL };

/* ------------------------------------------------------------------------------------------- exchanges */
size_t fl_wait_frame(uint8_t type, uint16_t from, uint8_t *out, uint32_t timeout_ms)
{
    uint8_t buf[64];
    uint32_t t0 = badge_millis();
    for (;;) {
        cc53_frame f;
        size_t len, n, done = 0;
        uint32_t waited;
        while ((len = cc53_parser_next(&fl_l.reply, out)) != 0)
            if (cc53_parse(out, len, &f) && f.type == type && (from == 0xFFFFu || f.sender_id == from))
                return len;
        waited = (uint32_t)(badge_millis() - t0);
        if (waited >= timeout_ms)
            return 0;
        n = fl_rx(buf, sizeof buf, timeout_ms - waited > 20u ? 20u : timeout_ms - waited);
        while (done < n) {
            size_t took = cc53_parser_push(&fl_l.reply, buf + done, n - done);
            done += took;
            if (took == 0)                  /* cannot happen after parser_next returned 0; do not spin if it does */
                cc53_parser_init(&fl_l.reply);
        }
    }
}

int fl_read_badge(fl_info *b)
{
    uint8_t raw[CC53_FRAME_MAX];
    unsigned attempt;
    for (attempt = 0; attempt < FL_READ_TRIES; attempt++) {
        cc53_parser_init(&fl_l.reply);
        if (!fl_tx_build(0, CC53_T_DUMP_REQ, CC53_VENDO_ID, NULL, 0))
            return 0;
        if (fl_wait_frame(CC53_T_DUMP, 0xFFFFu, raw, FL_REPLY_WAIT_MS)) {
            b->status = raw[6];
            b->id = (uint16_t)((raw[8] << 8) | raw[9]);
            cc53_unpack_dump(raw + 10, &b->d);
            b->seen = (uint16_t)cc53_seen_count(b->d.bitmap, CC53_BITMAP_LEN);
            b->credits = cc53_server_credits(&b->d);
            return 1;
        }
    }
    return 0;
}

void fl_link_init(void)
{
    memset(&fl_l, 0, sizeof fl_l);
    cc53_parser_init(&fl_l.sniff);
    cc53_parser_init(&fl_l.reply);
    fl_stir(0x2022u);
}
