/* cyphercon53.c - Cyphercon 5.3 (2022) badge / vending-machine protocol core, C99. See cyphercon53.h.
 *
 * A port of ../cyphercon53.py, kept in the same order so the two can be read side by side.
 * Everything works a byte at a time: no type punning and no multi-byte loads, so byte order does not matter,
 * and nothing needs int to be wider than the 16 bits C guarantees.
 */
#include "cyphercon53.h"

#include <string.h>

static const uint8_t HEADER[6] = { 'S', 'm', 'a', 's', 'h', '?' };
static const uint8_t RESET_DATA[4] = { 0xEF, 0x29, 0xD6, 0xA2 };

/* ---------------------------------------------------------------------------------------------- frames */
int cc53_data_len(uint8_t type)
{
    switch (type) {
    case CC53_T_PING: case CC53_T_DUMP_REQ: case CC53_T_MINE: return 0;
    case CC53_T_DUMP: return CC53_DUMP_LEN;
    case CC53_T_SPEND: case CC53_T_CONFIRM: return CC53_BLOCK_LEN;
    case CC53_T_HYRON: case CC53_T_QUEST_START: case CC53_T_UBER: case CC53_T_QUEST_DONE: return 2;
    case CC53_T_FOOD_REQ: return 3;
    case CC53_T_FOOD_OK: return 1;
    case CC53_T_CLEAR_EGG: case CC53_T_RESET: return 4;
    default: return -1;
    }
}

int cc53_is_destructive(uint8_t type)
{
    return type == CC53_T_UBER || type == CC53_T_RESET;
}

static uint16_t be16(uint8_t hi, uint8_t lo)
{
    return (uint16_t)(((unsigned)hi << 8) | lo);
}

static uint8_t byte_sum(const uint8_t *p, size_t n)
{
    unsigned s = 0;
    size_t i;
    for (i = 0; i < n; i++)
        s = (s + p[i]) & 0xFFu;
    return (uint8_t)s;
}

size_t cc53_build(uint8_t *out, uint8_t status, uint8_t type, uint16_t sender_id, const uint8_t *data, size_t data_len)
{
    size_t n = 10 + data_len;
    if (data_len > CC53_DUMP_LEN)
        return 0;
    if (data_len)
        memmove(out + 10, data, data_len);          /* first: data may already sit in out */
    memcpy(out, HEADER, 6);
    out[6] = status;
    out[7] = type;
    out[8] = (uint8_t)(sender_id >> 8);
    out[9] = (uint8_t)(sender_id & 0xFF);
    out[n] = (uint8_t)((0x100u - byte_sum(out, n)) & 0xFFu);
    return n + 1;
}

int cc53_parse(const uint8_t *raw, size_t len, cc53_frame *f)
{
    int n;
    if (len < CC53_FRAME_MIN || memcmp(raw, HEADER, 6) != 0)
        return 0;
    n = cc53_data_len(raw[7]);
    if (n < 0 || len != (size_t)(CC53_FRAME_MIN + n) || byte_sum(raw, len) != 0)
        return 0;
    f->status = raw[6];
    f->type = raw[7];
    f->sender_id = be16(raw[8], raw[9]);
    f->data_len = (uint16_t)n;
    f->data = raw + 10;
    return 1;
}

size_t cc53_reset_frame(uint8_t *out)
{
    return cc53_build(out, 0, CC53_T_RESET, CC53_RESET_ID, RESET_DATA, sizeof RESET_DATA);
}

void cc53_parser_init(cc53_parser *p)
{
    p->len = 0;
}

size_t cc53_parser_push(cc53_parser *p, const uint8_t *data, size_t len)
{
    size_t room = (size_t)CC53_PARSER_BUF - p->len;
    if (len > room)
        len = room;
    if (len)
        memcpy(p->buf + p->len, data, len);
    p->len = (uint16_t)(p->len + len);
    return len;
}

static void parser_drop(cc53_parser *p, size_t n)
{
    p->len = (uint16_t)(p->len - n);
    if (n && p->len)
        memmove(p->buf, p->buf + n, p->len);
}

size_t cc53_parser_next(cc53_parser *p, uint8_t *out)
{
    for (;;) {
        size_t i, end;
        int n;
        for (i = 0; i + 6 <= p->len; i++)
            if (p->buf[i] == HEADER[0] && memcmp(p->buf + i, HEADER, 6) == 0)
                break;
        if (i + 6 > p->len) {                       /* no header: keep a possible partial one */
            if (p->len > 5)
                parser_drop(p, (size_t)p->len - 5);
            return 0;
        }
        if (p->len < i + 8) {
            parser_drop(p, i);
            return 0;
        }
        n = cc53_data_len(p->buf[i + 7]);
        if (n < 0) {
            parser_drop(p, i + 1);
            continue;
        }
        end = i + CC53_FRAME_MIN + (size_t)n;
        if (p->len < end) {
            parser_drop(p, i);
            return 0;
        }
        if (byte_sum(p->buf + i, end - i) == 0) {
            if (out)
                memcpy(out, p->buf + i, end - i);
            parser_drop(p, end);
            return end - i;
        }
        parser_drop(p, i + 1);
    }
}

/* ---------------------------------------------------------------------------------------------- IR timing */
size_t cc53_to_pulses(const uint8_t *data, size_t len, uint32_t bit_us, uint32_t *out, size_t cap)
{
    size_t n = 0, i;
    uint32_t run = 0;
    unsigned cur = 0, k;                            /* 0 = mark (carrier on), 1 = space */
    for (i = 0; i < len; i++) {
        unsigned bits = ((unsigned)data[i] << 1) | 0x200u;     /* start bit 0, 8 data bits LSB first, stop bit 1 */
        for (k = 0; k < 10; k++) {
            unsigned lv = (bits >> k) & 1u;
            if (lv == cur) {
                run++;
            } else {
                if (n < cap)
                    out[n] = run * bit_us;
                n++;
                run = 1;
                cur = lv;
            }
        }
    }
    return n;                                       /* the last level is a stop bit: that space is the idle line */
}

size_t cc53_from_pulses(const uint32_t *durations, size_t count, uint32_t bit_us, uint8_t *out, size_t cap)
{
    size_t n = 0, i;
    unsigned win = 0, nb = 0, level = 0;            /* win: up to 10 pending line levels, oldest in bit 0 */
    if (bit_us == 0)
        return 0;
    for (i = 0; i <= count; i++) {
        uint32_t k;
        if (i < count) {
            uint32_t d = durations[i];
            k = d / bit_us + (d % bit_us + bit_us / 2) / bit_us;      /* round to whole bits, no overflow */
            if (k > 32)
                k = 32;                             /* past 9 equal levels in a row, more of them change nothing */
        } else {
            k = 10;                                 /* idle after the last mark */
            level = 1;
        }
        for (; k; k--) {
            win |= level << nb;
            if (++nb < 10)
                continue;
            if (!(win & 1u) && (win & 0x200u)) {    /* start bit low, stop bit high: a byte */
                if (n < cap)
                    out[n] = (uint8_t)((win >> 1) & 0xFFu);
                n++;
                win = 0;
                nb = 0;
            } else {                                /* idle, or a bad stop bit: slide by one bit */
                win >>= 1;
                nb = 9;
            }
        }
        level ^= 1u;
    }
    return n;
}

/* ---------------------------------------------------------------------------------------------- cipher */
/* block[0..4] and block[5..9] are the two 40-bit words, little-endian; key likewise. */
static void schedule_step(uint8_t *k, unsigned i)
{
    uint8_t k0 = k[5];
    unsigned a = 0;
    int j;
    for (j = 0; j < 4; j++) {
        a += (unsigned)k[j] + k[j + 6];
        k[j + 5] = (uint8_t)(a & 0xFFu);
        a >>= 8;
    }
    a += (unsigned)k[4] + k0;
    k[9] = (uint8_t)(a & 0xFFu);
    k[5] ^= (uint8_t)i;
    k0 = k[4];
    for (j = 4; j > 0; j--)
        k[j] = (uint8_t)((((unsigned)k[j] << 3) | (k[j - 1] >> 5)) ^ k[j + 5]);
    k[0] = (uint8_t)((((unsigned)k[0] << 3) | (k0 >> 5)) ^ k[5]);
}

void cc53_encrypt(const uint8_t key[CC53_BLOCK_LEN], const uint8_t in[CC53_BLOCK_LEN], uint8_t out[CC53_BLOCK_LEN])
{
    uint8_t k[CC53_BLOCK_LEN], c[CC53_BLOCK_LEN], c0;
    unsigned i, a;
    int j;
    memcpy(k, key, sizeof k);
    memcpy(c, in, sizeof c);
    for (i = 0; i < 26; i++) {
        c0 = c[5];
        a = 0;
        for (j = 0; j < 4; j++) {
            a += (unsigned)c[j] + c[j + 6];
            c[j + 5] = (uint8_t)((a ^ k[j]) & 0xFFu);
            a >>= 8;
        }
        a += (unsigned)c[4] + c0;
        c[9] = (uint8_t)((a ^ k[4]) & 0xFFu);
        schedule_step(k, i);
        c0 = c[4];
        for (j = 4; j > 0; j--)
            c[j] = (uint8_t)((((unsigned)c[j] << 3) | (c[j - 1] >> 5)) ^ c[j + 5]);
        c[0] = (uint8_t)((((unsigned)c[0] << 3) | (c0 >> 5)) ^ c[5]);
    }
    memcpy(out, c, sizeof c);
}

void cc53_decrypt(const uint8_t key[CC53_BLOCK_LEN], const uint8_t in[CC53_BLOCK_LEN], uint8_t out[CC53_BLOCK_LEN])
{
    uint8_t k[CC53_BLOCK_LEN], c[CC53_BLOCK_LEN], k0, c0;
    unsigned bk, bc;
    int i, j, d;
    memcpy(k, key, sizeof k);
    memcpy(c, in, sizeof c);
    for (i = 0; i < 26; i++)
        schedule_step(k, (unsigned)i);
    for (i = 25; i >= 0; i--) {
        for (j = 0; j < 5; j++) {
            k[j] ^= k[j + 5];
            c[j] ^= c[j + 5];
        }
        k0 = k[0];
        c0 = c[0];
        for (j = 0; j < 4; j++) {
            k[j] = (uint8_t)((k[j] >> 3) | ((unsigned)k[j + 1] << 5));
            c[j] = (uint8_t)((c[j] >> 3) | ((unsigned)c[j + 1] << 5));
        }
        k[4] = (uint8_t)((k[4] >> 3) | ((unsigned)k0 << 5));
        c[4] = (uint8_t)((c[4] >> 3) | ((unsigned)c0 << 5));
        k[5] ^= (uint8_t)i;
        for (j = 0; j < 5; j++)
            c[j + 5] ^= k[j];
        bk = bc = 0;                                /* borrows */
        for (j = 0; j < 5; j++) {
            d = (int)k[j + 5] - (int)k[j] - (int)bk;
            bk = d < 0;
            k[j + 5] = (uint8_t)(d & 0xFF);
            d = (int)c[j + 5] - (int)c[j] - (int)bc;
            bc = d < 0;
            c[j + 5] = (uint8_t)(d & 0xFF);
        }
        k0 = k[9];
        c0 = c[9];
        for (j = 4; j > 0; j--) {
            k[j + 5] = k[j + 4];
            c[j + 5] = c[j + 4];
        }
        k[5] = k0;
        c[5] = c0;
    }
    memcpy(out, c, sizeof c);
}

/* ---------------------------------------------------------------------------------------------- dump */
static uint32_t get_be(const uint8_t *p, unsigned size)
{
    uint32_t v = 0;
    while (size--)
        v = (v << 8) | *p++;
    return v;
}

static void put_be(uint8_t *p, unsigned size, uint32_t v)
{
    while (size--) {
        p[size] = (uint8_t)(v & 0xFFu);
        v >>= 8;
    }
}

void cc53_unpack_dump(const uint8_t data[CC53_DUMP_LEN], cc53_dump *d)
{
    d->flags = data[0];
    d->spent = (uint16_t)get_be(data + 1, 2);
    d->sick_from = (uint16_t)get_be(data + 3, 2);
    d->egg_from = (uint16_t)get_be(data + 5, 2);
    d->clicks = get_be(data + 7, 3);
    d->sleep_time = get_be(data + 10, 3);
    d->active_time = get_be(data + 13, 3);
    d->hyper_time = get_be(data + 16, 3);
    d->prego_time = get_be(data + 19, 3);
    d->died = (uint16_t)get_be(data + 22, 2);
    d->ate = (uint16_t)get_be(data + 24, 2);
    d->pooped = (uint16_t)get_be(data + 26, 2);
    d->knocked_up = (uint16_t)get_be(data + 28, 2);
    d->quest_id = (uint16_t)get_be(data + 30, 2);
    memcpy(d->bitmap, data + 32, CC53_BITMAP_LEN);
    d->food = data[128];
    d->poop = data[129];
    d->state = (uint16_t)get_be(data + 130, 2);
    d->once = (uint16_t)get_be(data + 132, 2);
}

void cc53_pack_dump(const cc53_dump *d, uint8_t data[CC53_DUMP_LEN])
{
    data[0] = d->flags;
    put_be(data + 1, 2, d->spent);
    put_be(data + 3, 2, d->sick_from);
    put_be(data + 5, 2, d->egg_from);
    put_be(data + 7, 3, d->clicks);
    put_be(data + 10, 3, d->sleep_time);
    put_be(data + 13, 3, d->active_time);
    put_be(data + 16, 3, d->hyper_time);
    put_be(data + 19, 3, d->prego_time);
    put_be(data + 22, 2, d->died);
    put_be(data + 24, 2, d->ate);
    put_be(data + 26, 2, d->pooped);
    put_be(data + 28, 2, d->knocked_up);
    put_be(data + 30, 2, d->quest_id);
    memcpy(data + 32, d->bitmap, CC53_BITMAP_LEN);
    data[128] = d->food;
    data[129] = d->poop;
    put_be(data + 130, 2, d->state);
    put_be(data + 132, 2, d->once);
}

unsigned cc53_seen_count(const uint8_t *bitmap, size_t len)
{
    unsigned n = 0;
    size_t i;
    for (i = 0; i < len; i++) {
        unsigned b = bitmap[i];
        for (; b; b >>= 1)
            n += b & 1u;
    }
    return n;
}

void cc53_bitmap_first(uint8_t bitmap[CC53_BITMAP_LEN], unsigned n)
{
    unsigned i;
    memset(bitmap, 0, CC53_BITMAP_LEN);
    if (n > CC53_BITMAP_LEN * 8)
        n = CC53_BITMAP_LEN * 8;
    for (i = 0; i < n; i++)
        bitmap[i >> 3] |= (uint8_t)(1u << (i & 7));
}

int32_t cc53_server_credits(const cc53_dump *d)
{
    return (int32_t)cc53_seen_count(d->bitmap, CC53_BITMAP_LEN) - (int32_t)d->spent;
}

static void seal(uint8_t b[CC53_BLOCK_LEN])
{
    b[9] = (uint8_t)((0x100u - byte_sum(b, 9)) & 0xFFu);
}

void cc53_request_plain(uint8_t out[CC53_BLOCK_LEN], uint16_t badge_id, uint16_t once, uint16_t credits,
                        const uint8_t vendo_once[3])
{
    uint8_t vo[3];
    memcpy(vo, vendo_once, 3);                      /* vendo_once may be inside out */
    out[0] = (uint8_t)(badge_id >> 8);
    out[1] = (uint8_t)(badge_id & 0xFF);
    out[2] = (uint8_t)(once >> 8);
    out[3] = (uint8_t)(once & 0xFF);
    out[4] = (uint8_t)(credits >> 8);
    out[5] = (uint8_t)(credits & 0xFF);
    memcpy(out + 6, vo, 3);
    seal(out);
}

void cc53_confirm_plain(uint8_t out[CC53_BLOCK_LEN], uint16_t badge_id, const uint8_t vendo_once[3],
                        uint16_t credits, uint16_t not_once)
{
    uint8_t vo[3];
    memcpy(vo, vendo_once, 3);
    out[0] = (uint8_t)(badge_id >> 8);
    out[1] = (uint8_t)(badge_id & 0xFF);
    memcpy(out + 2, vo, 3);
    out[5] = (uint8_t)(credits >> 8);
    out[6] = (uint8_t)(credits & 0xFF);
    out[7] = (uint8_t)(not_once >> 8);
    out[8] = (uint8_t)(not_once & 0xFF);
    seal(out);
}

uint16_t cc53_price_to_request(uint32_t price)
{
    while (price > 0xFFFFu)                         /* "%04X" grows past four digits; the server keeps the first four */
        price >>= 4;
    return (uint16_t)price;
}

static int is_space(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f';
}

static int hex_value(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

int cc53_parse_key_line(const char *line, size_t len, uint16_t *id, uint8_t key[CC53_BLOCK_LEN])
{
    uint8_t k[CC53_BLOCK_LEN];
    uint32_t v = 0;
    size_t i = 0;
    int digits = 0, nibbles = 0, h;
    while (i < len && is_space(line[i]))
        i++;
    if (i == len || line[i] == '#')
        return 0;
    for (; i < len && line[i] != ','; i++) {
        if (is_space(line[i]))
            continue;
        if (line[i] < '0' || line[i] > '9')
            return -1;
        v = v * 10 + (uint32_t)(line[i] - '0');
        if (v > 0xFFFFu)
            return -1;
        digits++;
    }
    if (i == len || !digits)
        return -1;
    memset(k, 0, sizeof k);
    for (i++; i < len && nibbles < 2 * CC53_BLOCK_LEN; i++) {
        if (is_space(line[i]))
            continue;
        h = hex_value(line[i]);
        if (h < 0)
            return -1;
        k[nibbles >> 1] = (uint8_t)((k[nibbles >> 1] << 4) | h);
        nibbles++;
    }
    if (nibbles < 2 * CC53_BLOCK_LEN)
        return -1;
    *id = (uint16_t)v;
    memcpy(key, k, sizeof k);
    return 1;
}

/* ---------------------------------------------------------------------------------------------- badge */
static int badge_seen(const cc53_badge *b, unsigned i)
{
    return (b->bitmap[i >> 3] >> (i & 7)) & 1;
}

static void badge_set_seen(cc53_badge *b, unsigned i)
{
    if (i < CC53_BITMAP_LEN * 8)
        b->bitmap[i >> 3] |= (uint8_t)(1u << (i & 7));
}

static uint8_t badge_status(const cc53_badge *b)
{
    uint8_t s = (b->flags & CC53_F_CON_START) ? CC53_ST_CON_START : 0;
    if ((b->flags & CC53_F_PINK_EYE) && !(b->flags & CC53_F_CURED))
        s |= CC53_ST_SICK;
    return s;
}

static uint8_t badge_lfsr(cc53_badge *b, unsigned n)
{
    uint32_t s = b->lfsr;
    for (; n; n--) {
        uint32_t fb = (s ^ (s >> 2) ^ (s >> 6) ^ (s >> 7)) & 1u;
        s = (s >> 1) | (fb << 31);
    }
    b->lfsr = s;
    return (uint8_t)(s & 0xFFu);
}

static void badge_wake_one_frame(cc53_badge *b)
{
    b->mode = CC53_MODE_ACTIVE;
    b->food = 255;
    b->poop = 0;
    b->nap = 1;
}

static void badge_clear_persistent(cc53_badge *b)
{
    b->flags = 0;
    b->spent = b->sick_from = b->egg_from = b->quest_id = 0;
    b->clicks = 0;
    b->died = b->ate = b->pooped = b->knocked_up = 0;
    memset(b->bitmap, 0, sizeof b->bitmap);
}

void cc53_badge_init(cc53_badge *b, uint16_t id, const uint8_t key[CC53_BLOCK_LEN], int con_started, int awake)
{
    memset(b, 0, sizeof *b);
    b->id = id;
    memcpy(b->key, key, CC53_BLOCK_LEN);
    b->flags = con_started ? CC53_F_CON_START : 0;
    cc53_badge_power_cycle(b);
    if (awake && con_started)
        b->mode = CC53_MODE_ACTIVE;
}

void cc53_badge_power_cycle(cc53_badge *b)
{
    uint32_t lo = b->id & 0xFFu, hi = (uint32_t)(b->id >> 8);
    b->lfsr = (lo | 0x10u) | (hi << 8) | (lo << 16) | (hi << 24);
    b->once = 0;                                    /* until the first dump */
    b->hyron = 0;
    b->hyron_set = 0;
    b->food = 255;
    b->poop = 0;
    badge_set_seen(b, b->id);                       /* a badge counts itself, at boot only */
    b->count = (uint16_t)cc53_seen_count(b->bitmap, sizeof b->bitmap);
    b->mode = ((b->flags & CC53_F_CON_START) && !(b->flags & CC53_F_DEAD)) ? CC53_MODE_SLEEP : CC53_MODE_DEAD;
    b->nap = 0;
    b->hung = 0;
}

size_t cc53_badge_button(cc53_badge *b, uint8_t *out)
{
    if (!(b->flags & CC53_F_CON_START) || (b->flags & CC53_F_DEAD))
        return 0;
    b->mode = CC53_MODE_HYPER;
    b->nap = 0;
    if (b->clicks < 0xFFFFFFu)
        b->clicks++;
    return cc53_build(out, badge_status(b), CC53_T_PING, b->id, NULL, 0);     /* a press also sends a ping */
}

void cc53_badge_sleep(cc53_badge *b)
{
    if (b->mode == CC53_MODE_ACTIVE || b->mode == CC53_MODE_HYPER)
        b->mode = CC53_MODE_SLEEP;
}

size_t cc53_badge_dump(cc53_badge *b, uint8_t *out)
{
    cc53_dump d;
    badge_lfsr(b, 16);
    b->once = be16((uint8_t)(b->lfsr & 0xFFu), (uint8_t)((b->lfsr >> 8) & 0xFFu));
    memset(&d, 0, sizeof d);
    d.flags = b->flags;
    d.spent = b->spent;
    d.sick_from = b->sick_from;
    d.egg_from = b->egg_from;
    d.clicks = b->clicks;
    d.died = b->died;
    d.ate = b->ate;
    d.pooped = b->pooped;
    d.knocked_up = b->knocked_up;
    d.quest_id = b->quest_id;
    memcpy(d.bitmap, b->bitmap, sizeof d.bitmap);
    d.food = b->food;
    d.poop = b->poop;
    d.state = be16(b->mode, 0x01);
    d.once = b->once;
    cc53_pack_dump(&d, out + 10);
    return cc53_build(out, badge_status(b), CC53_T_DUMP, b->id, out + 10, CC53_DUMP_LEN);
}

int32_t cc53_badge_available(const cc53_badge *b)
{
    return (int32_t)b->count - (int32_t)b->spent;
}

static size_t badge_spend(cc53_badge *b, const uint8_t *block, uint8_t *out)
{
    uint8_t p[CC53_BLOCK_LEN], q[CC53_BLOCK_LEN], old_h, old_l, n1, n0;
    uint16_t want;
    int32_t avail;
    cc53_decrypt(b->key, block, p);
    if (p[0] != (b->id >> 8) || p[1] != (b->id & 0xFF))
        return 0;
    if (p[2] != (b->once >> 8) || p[3] != (b->once & 0xFF))
        return 0;
    if (byte_sum(p, sizeof p) != 0)
        return 0;
    want = be16(p[4], p[5]);
    avail = (int32_t)b->count - (int32_t)b->spent;
    if (avail < 0 || avail < (int32_t)want)
        return 0;                                   /* not enough: stay silent */
    b->spent = (uint16_t)((b->spent + want) & 0xFFFFu);
    old_h = (uint8_t)(b->once >> 8);
    old_l = (uint8_t)(b->once & 0xFF);
    b->once = (uint8_t)~old_l;                      /* high byte 0, low byte inverted */
    n1 = badge_lfsr(b, 8);
    if (n1 == old_h)
        n1 = (uint8_t)(n1 + 1);
    n0 = badge_lfsr(b, 8);
    if (n0 == old_l)
        n0 = (uint8_t)(n0 + 1);
    cc53_confirm_plain(q, b->id, p + 6, want, be16(n1, n0));
    cc53_encrypt(b->key, q, q);
    return cc53_build(out, badge_status(b), CC53_T_CONFIRM, b->id, q, sizeof q);
}

/* The receive path, in the firmware's order. */
size_t cc53_badge_on_frame(cc53_badge *b, const uint8_t *raw, size_t len, uint8_t *out)
{
    cc53_frame f;
    uint8_t d[CC53_BLOCK_LEN], status, type;
    uint16_t sid, target;
    size_t out_len = 0;
    int want_dump = 0;

    if (b->hung)
        return 0;
    if (b->nap) {                                   /* the main loop ran since the last frame */
        b->nap = 0;
        if (b->mode == CC53_MODE_ACTIVE && (b->flags & CC53_F_CON_START))
            b->mode = CC53_MODE_SLEEP;
    }
    if (!cc53_parse(raw, len, &f))
        return 0;
    status = f.status;
    type = f.type;
    sid = f.sender_id;
    if (type == CC53_T_DUMP || type == CC53_T_CONFIRM || type == CC53_T_FOOD_OK || sid == b->id)
        return 0;                                   /* a badge drops 02, 04, 08 and its own echo */
    memset(d, 0, sizeof d);                         /* no accepted type has more than 10 data bytes; */
    memcpy(d, f.data, f.data_len);                  /* copied so that out may be the buffer raw is in */
    target = be16(d[0], d[1]);

    if (type == CC53_T_RESET && sid == CC53_RESET_ID && memcmp(d, RESET_DATA, sizeof RESET_DATA) == 0) {
        badge_clear_persistent(b);
        b->mode = CC53_MODE_DEAD;
        b->food = 0;
        b->poop = 0;
        /* b->count is NOT cleared: the 2022 firmware keeps it until the next power-up */
    }
    if (sid > 0x02FF)
        return 0;

    if (type == CC53_T_HYRON) {
        b->hyron = target;
        b->hyron_set = 1;
    }
    if (b->hyron_set && sid == b->hyron && (b->flags & CC53_F_DEAD)) {
        b->flags &= (uint8_t)~CC53_F_DEAD;
        badge_wake_one_frame(b);
    }
    if ((status & CC53_ST_CON_START) && !(b->flags & CC53_F_CON_START)) {
        b->flags |= CC53_F_CON_START;
        badge_wake_one_frame(b);
    }

    if (sid == CC53_VENDO_ID) {
        if (type == CC53_T_DUMP_REQ) {
            want_dump = 1;                          /* sent after everything below has been applied */
        } else if (type == CC53_T_SPEND) {
            out_len = badge_spend(b, d, out);
        } else if (type == CC53_T_QUEST_START && target == b->id) {
            b->flags |= CC53_F_QUEST_START;
        } else if (type == CC53_T_CLEAR_EGG && target == b->id) {
            if (be16(d[2], d[3]) == b->egg_from && (b->flags & CC53_F_EGG)) {
                b->flags &= (uint8_t)~CC53_F_EGG;
                b->egg_from = CC53_VENDO_ID;
            }
        } else if (type == CC53_T_UBER && target == b->id) {
            if (b->flags & CC53_F_UBER) {
                b->hung = 1;                        /* the 2022 firmware loops forever here until power-cycled */
                return 0;
            }
            b->flags |= CC53_F_UBER;
        } else if (type == CC53_T_QUEST_DONE && target == b->id) {
            if ((b->quest_id >> 8) == 0x02 && (b->quest_id & 0xFF) != 0)
                b->flags |= CC53_F_QUEST_DONE;
        }
    }

    if (b->flags & CC53_F_DEAD) {
        int founder = sid >= 0x0240 && sid < 0x0280;
        if (founder && (b->flags & CC53_F_QUEST_START) && !(b->flags & CC53_F_QUEST_DONE))
            b->quest_id = sid;
        if (founder || (sid >= 0x02E0 && sid < 0x02FF)) {
            b->flags &= (uint8_t)~CC53_F_DEAD;
            badge_wake_one_frame(b);
        }
    }

    if ((b->flags & CC53_F_CON_START) && !(b->flags & CC53_F_DEAD) && b->mode != CC53_MODE_SLEEP) {
        if (!badge_seen(b, sid)) {                  /* any frame type from a new id earns a credit */
            b->count = (uint16_t)((b->count + 1u) & 0xFFFFu);
            if (!(b->flags & CC53_F_PINK_EYE) && (b->count & 0xFF) > 50) {
                b->flags |= CC53_F_PINK_EYE;
                b->sick_from = b->id;
            }
            badge_set_seen(b, sid);
        }
        if ((status & CC53_ST_SICK) && !(b->flags & CC53_F_PINK_EYE)) {
            b->flags |= CC53_F_PINK_EYE;
            b->sick_from = sid;
        }
        if (sid >= 0x0200 && sid < 0x0240) {
            if (!(b->flags & CC53_F_EGG)) {
                b->flags |= CC53_F_EGG;
                b->egg_from = sid;
                if (b->knocked_up < 0xFFFFu)
                    b->knocked_up++;
            }
        } else if (sid >= 0x0280 && sid < 0x02A0) {
            b->food = (uint8_t)(255 - b->poop);
            if (b->ate < 0xFFFFu)
                b->ate++;
        } else if (sid >= 0x02A0 && sid < 0x02C0) {
            b->poop = 0;
            if (b->pooped < 0xFFFFu)
                b->pooped++;
        } else if (sid >= 0x02C0 && sid < 0x02E0) {
            if ((b->flags & CC53_F_PINK_EYE) && !(b->flags & CC53_F_CURED))
                b->flags |= CC53_F_CURED;
        } else if (sid >= 0x02E0 && type == CC53_T_FOOD_REQ) {
            if (b->food >= 81 && d[2] < b->food - 81 && target == b->id) {
                b->food = (uint8_t)(b->food - d[2]);
                out_len = cc53_build(out, badge_status(b), CC53_T_FOOD_OK, b->id, d + 2, 1);
            }
        }
    }
    if (want_dump)
        out_len = cc53_badge_dump(b, out);
    return out_len;
}

/* ---------------------------------------------------------------------------------------------- evil badge */
static const char *const EVIL_PLAN_NAMES[CC53_EVIL_PLANS] = { "plain", "red-65536", "wrap" };

void cc53_evil_init(cc53_evil *e, uint16_t id, const uint8_t key[CC53_BLOCK_LEN], unsigned plan, uint8_t flags,
                    cc53_random_fn random, void *random_ctx)
{
    memset(e, 0, sizeof *e);
    e->id = id;
    memcpy(e->key, key, CC53_BLOCK_LEN);
    e->flags = flags;
    e->random = random;
    e->random_ctx = random_ctx;
    cc53_evil_set_plan(e, plan);
}

void cc53_evil_set_plan(cc53_evil *e, unsigned plan)
{
    e->plan = (uint8_t)(plan % CC53_EVIL_PLANS);
    if (e->plan == 2) {
        e->seen = 0;
        e->spent = 1;
    } else {
        e->seen = 768;
        e->spent = 0;
    }
}

const char *cc53_evil_plan_name(unsigned plan)
{
    return EVIL_PLAN_NAMES[plan % CC53_EVIL_PLANS];
}

const char *cc53_evil_next_plan(cc53_evil *e)
{
    cc53_evil_set_plan(e, e->plan + 1u);
    return EVIL_PLAN_NAMES[e->plan];
}

size_t cc53_evil_on_frame(cc53_evil *e, const uint8_t *raw, size_t len, uint8_t *out)
{
    cc53_frame f;
    if (!cc53_parse(raw, len, &f) || f.sender_id != CC53_VENDO_ID)
        return 0;
    if (f.type == CC53_T_DUMP_REQ) {
        cc53_dump d;
        uint8_t r[2] = { 0, 0 };
        if (e->random)
            e->random(e->random_ctx, r, sizeof r);
        e->once = be16(r[0], r[1]);
        if (e->once == 0)
            e->once = 1;
        memset(&d, 0, sizeof d);
        d.flags = e->flags;
        d.spent = e->spent;
        cc53_bitmap_first(d.bitmap, e->seen);
        d.food = 255;
        d.state = 0x0201;
        d.once = e->once;
        cc53_pack_dump(&d, out + 10);
        return cc53_build(out, CC53_ST_CON_START, CC53_T_DUMP, e->id, out + 10, CC53_DUMP_LEN);
    }
    if (f.type == CC53_T_SPEND) {
        uint8_t p[CC53_BLOCK_LEN], q[CC53_BLOCK_LEN];
        uint16_t want, not_once;
        cc53_decrypt(e->key, f.data, p);
        if (byte_sum(p, sizeof p) != 0 || p[0] != (e->id >> 8) || p[1] != (e->id & 0xFF))
            return 0;                               /* not for the id we claim (wrong key): stay quiet */
        want = be16(p[4], p[5]);
        e->last_request = want;
        e->n_requests++;
        if (e->plan == 1 && want == 0x1000) {
            e->seen = 767;
            e->spent = 0xFFFF;
        } else {
            e->spent = (uint16_t)((e->spent + want) & 0xFFFFu);
        }
        not_once = be16((uint8_t)((e->once >> 8) ^ 0xA5), (uint8_t)((e->once & 0xFF) ^ 0x5A));     /* both bytes must differ */
        cc53_confirm_plain(q, e->id, p + 6, want, not_once);
        cc53_encrypt(e->key, q, q);
        return cc53_build(out, CC53_ST_CON_START, CC53_T_CONFIRM, e->id, q, sizeof q);
    }
    return 0;
}

/* ---------------------------------------------------------------------------------------------- serve */
static void serve_init(cc53_server *s, void *dev, int is_evil, uint32_t reply_delay_ms)
{
    memset(s, 0, sizeof *s);
    s->dev = dev;
    s->is_evil = (uint8_t)is_evil;
    s->reply_delay_ms = reply_delay_ms;
}

void cc53_serve_badge(cc53_server *s, cc53_badge *b, uint32_t reply_delay_ms)
{
    serve_init(s, b, 0, reply_delay_ms);
}

void cc53_serve_evil(cc53_server *s, cc53_evil *e, uint32_t reply_delay_ms)
{
    serve_init(s, e, 1, reply_delay_ms);
}

/* One io->read straight into the parser's free space. */
static size_t read_into(cc53_parser *p, const cc53_io *io, uint32_t timeout_ms)
{
    size_t room = (size_t)CC53_PARSER_BUF - p->len, n;
    if (room == 0)
        return 0;
    n = io->read(io->ctx, p->buf + p->len, room, timeout_ms);
    if (n > room)
        n = room;
    p->len = (uint16_t)(p->len + n);
    return n;
}

unsigned cc53_serve_step(cc53_server *s, const cc53_io *io, uint32_t read_timeout_ms)
{
    unsigned n = 0;
    int did_read = 0;
    for (;;) {
        size_t len;
        if (s->reply_len) {                         /* a reply is waiting for its 25 ms */
            if (s->reply_delay_ms) {
                uint32_t waited = (uint32_t)(io->now_ms(io->ctx) - s->reply_at);
                if (waited < s->reply_delay_ms) {
                    uint32_t t = s->reply_delay_ms - waited;
                    if (!did_read)
                        read_into(&s->parser, io, t < read_timeout_ms ? t : read_timeout_ms);
                    return n;
                }
            }
            io->write(io->ctx, s->reply, s->reply_len);
            s->reply_len = 0;
            s->answered++;
            n++;
        }
        len = cc53_parser_next(&s->parser, s->reply);
        if (len) {                                  /* on_frame reads the frame before it writes the reply over it */
            if (s->is_evil)
                len = cc53_evil_on_frame((cc53_evil *)s->dev, s->reply, len, s->reply);
            else
                len = cc53_badge_on_frame((cc53_badge *)s->dev, s->reply, len, s->reply);
            if (len) {
                s->reply_len = (uint16_t)len;
                if (s->reply_delay_ms)
                    s->reply_at = io->now_ms(io->ctx);
            }
            continue;
        }
        if (did_read)
            return n;
        did_read = 1;
        if (read_into(&s->parser, io, read_timeout_ms) == 0)
            return n;
    }
}

/* ---------------------------------------------------------------------------------------------- vendo */
/* Vendo_server.pl lines 36-80 */
const cc53_item cc53_items[CC53_N_ITEMS] = {
    { "998001", 37, 1, 4 },      { "ED209", 37, 2, 4 },        { "42", 25, 0, 0 },            { "2125554240", 37, 4, 0 },
    { "5558632", 10, 2, 6 },     { "3119362364", 37, 1, 3 },   { "5663", 1, 4, 3 },           { "CHEE5E", 1, 2, 1 },
    { "53203", 1, 1, 0 },        { "2", 10, 4, 2 },            { "8675309", 50, 3, 0 },       { "BEE5", 50, 2, 5 },
    { "44556767103", 10, 2, 3 }, { "DEADBEEF", 50, 3, 1 },     { "CHE55", 1, 2, 2 },          { "127001", 37, 3, 4 },
    { "3125550690", 15, 3, 8 },  { "1", 1, 3, 5 },             { "9", 1, 3, 3 },              { "C2", 37, 3, 2 },
    { "2600", 37, 4, 4 },        { "007", 1, 0, 1 },           { "AE35", 25, 2, 0 },          { "6387", 10, 4, 7 },
    { "5912535122535", 37, 1, 2 }, { "75", 50, 4, 6 },         { "4152739164", 10, 3, 6 },    { "80", 1, 4, 5 },
    { "2375345200", 10, 4, 1 },  { "47688283", 75, 4, 8 },     { "101", 25, 3, 7 },           { "7446", 25, 0, 2 },
    { "1337", 65536, 1, 1 },     { "A310D8D410", -1, -1, -1 }, { "U4A102BC10E", -2, -2, -2 }, { "A473D10D1C", -3, -3, -3 },
    { "1086710A20U", -4, -4, -4 }, { "101234CDEF", -5, -5, -5 }
};

enum { VS_IDLE = 0, VS_WAIT = 1 };
enum { OP_SCAN = 0, OP_BUY_CONFIRM = 1, OP_BUY_RESCAN = 2 };

const char *cc53_result_name(int result)
{
    switch (result) {
    case CC53_BUSY: return "busy";
    case CC53_IDLE: return "idle";
    case CC53_SCAN_OK: return "scan_ok";
    case CC53_SCAN_NONE: return "scan_none";
    case CC53_INVALID: return "invalid";
    case CC53_NO_BADGE: return "no_badge";
    case CC53_QUEST_NOT_DONE: return "quest_not_done";
    case CC53_SPECIAL: return "special";
    case CC53_INSUFFICIENT: return "insufficient";
    case CC53_CRASHED: return "crashed";
    case CC53_NO_REPLY: return "no_reply";
    case CC53_BAD_CONFIRM: return "bad_confirm";
    case CC53_RESCAN_FAILED: return "rescan_failed";
    case CC53_NOT_REDUCED: return "not_reduced";
    case CC53_VENDED: return "vended";
    default: return "?";
    }
}

const char *cc53_why_name(int why)
{
    switch (why) {
    case CC53_WHY_NONE: return "";
    case CC53_WHY_CHECKSUM: return "checksum";
    case CC53_WHY_ID: return "id";
    case CC53_WHY_VENDO_ONCE: return "vendo once";
    case CC53_WHY_CREDITS: return "credits";
    case CC53_WHY_ONCE_UNCHANGED: return "once unchanged";
    default: return "?";
    }
}

void cc53_vendo_init(cc53_vendo *v, const cc53_io *io, const uint8_t *(*key_for)(void *user, uint16_t badge_id),
                     void *user)
{
    memset(v, 0, sizeof *v);
    v->io = io;
    v->items = cc53_items;
    v->n_items = CC53_N_ITEMS;
    v->gate = 1;
    v->rescan = CC53_RESCAN_CREDITS;
    v->credits_bits = 0;
    v->quirks = 1;
    v->timeout_ms = CC53_VENDO_TIMEOUT_MS;
    v->key_for = key_for;
    v->user = user;
    v->result = CC53_IDLE;
}

/* ---- IR helpers */
static void vendo_send(cc53_vendo *v, uint8_t type, const uint8_t *data, size_t data_len)
{
    uint8_t raw[CC53_FRAME_MIN + CC53_BLOCK_LEN];   /* nothing the vendo says carries more than 10 data bytes */
    size_t len = cc53_build(raw, 0, type, CC53_VENDO_ID, data, data_len);
    if (v->on_trace)
        v->on_trace(v->user, 1, raw, len);
    v->io->write(v->io->ctx, raw, len);
}

static void vendo_wait_for(cc53_vendo *v, uint8_t type)
{
    v->want = type;
    v->t0 = v->io->now_ms(v->io->ctx);
    v->st = VS_WAIT;
}

/* One turn of the wait loop. 0: keep waiting. 1: the wanted frame is in v->frame. 2: over without it
 * (timeout, or another frame the controller keeps came first). */
static int vendo_wait_step(cc53_vendo *v)
{
    const cc53_io *io = v->io;
    uint32_t elapsed = (uint32_t)(io->now_ms(io->ctx) - v->t0);
    uint32_t left = elapsed < v->timeout_ms ? v->timeout_ms - elapsed : 0;
    size_t n;
    read_into(&v->parser, io, left > 50 ? 50 : (left < 1 ? 1 : left));
    while ((n = cc53_parser_next(&v->parser, v->frame)) != 0) {
        cc53_frame f;
        if (!cc53_parse(v->frame, n, &f) || f.sender_id == CC53_VENDO_ID)
            continue;                               /* our own echo */
        if (f.type != CC53_T_DUMP && f.type != CC53_T_CONFIRM && f.type != CC53_T_FOOD_OK)
            continue;                               /* the controller keeps only these three */
        if (v->on_trace)
            v->on_trace(v->user, 0, v->frame, n);
        v->frame_len = (uint16_t)n;
        while (cc53_parser_next(&v->parser, NULL) != 0) {
            /* whatever else the same read completed is dropped, as in the Python core */
        }
        return f.type == v->want ? 1 : 2;
    }
    return left == 0 ? 2 : 0;
}

static int32_t vendo_credits(const cc53_vendo *v, const cc53_dump *d)
{
    int32_t c = cc53_server_credits(d);
    unsigned bits = v->credits_bits > 31 ? 31u : v->credits_bits;
    if (bits)
        c = (int32_t)((uint32_t)c & (((uint32_t)1 << bits) - 1u));
    return c;
}

static int vendo_finish(cc53_vendo *v, int result)
{
    v->st = VS_IDLE;
    v->result = (int8_t)result;
    return result;
}

static int vendo_buy_end(cc53_vendo *v, int result)
{
    v->sale.result = (int8_t)result;
    return vendo_finish(v, result);
}

/* ---- what the server does */
static void vendo_scan_send(cc53_vendo *v)
{
    vendo_send(v, CC53_T_DUMP_REQ, NULL, 0);
    vendo_wait_for(v, CC53_T_DUMP);
}

static void vendo_scan_record(cc53_vendo *v)
{
    cc53_scan *b = &v->badge;
    b->status = v->frame[6];
    b->id = be16(v->frame[8], v->frame[9]);
    cc53_unpack_dump(v->frame + 10, &b->dump);
    b->seen = (uint16_t)cc53_seen_count(b->dump.bitmap, CC53_BITMAP_LEN);
    b->credits = vendo_credits(v, &b->dump);
    v->has_badge = 1;
    /* quest: started, not done, token held -> the server sends "quest done" on every scan */
    if ((b->dump.flags & CC53_F_QUEST_START) && !(b->dump.flags & CC53_F_QUEST_DONE)
            && b->dump.quest_id != 0 && b->dump.quest_id != 0xFFFF) {
        uint8_t who[2];
        who[0] = (uint8_t)(b->id >> 8);
        who[1] = (uint8_t)(b->id & 0xFF);
        vendo_send(v, CC53_T_QUEST_DONE, who, sizeof who);
    }
}

/* A scan is over, on its own or as the second look of a purchase. */
static int vendo_scan_end(cc53_vendo *v, int found)
{
    cc53_sale *r = &v->sale;
    int ok;
    if (v->op == OP_SCAN)
        return vendo_finish(v, found ? CC53_SCAN_OK : CC53_SCAN_NONE);
    if (!found)
        return vendo_buy_end(v, CC53_RESCAN_FAILED);
    if (v->rescan == CC53_RESCAN_CREDITS)
        ok = (int64_t)v->old_credits - (int64_t)r->price == (int64_t)v->badge.credits;
    else if (v->rescan == CC53_RESCAN_SPENT)
        ok = (int32_t)v->badge.dump.spent - (int32_t)v->old_spent == (int32_t)r->requested;
    else
        ok = 1;
    if (!ok) {
        r->credits_before = v->old_credits;
        r->credits_after = v->badge.credits;
        return vendo_buy_end(v, CC53_NOT_REDUCED);
    }
    v->n_sales++;
    r->sold_to = v->badge.id;                       /* logged against whoever answered the rescan */
    if (v->on_dispense)
        v->on_dispense(v->user, r->row, r->col);
    return vendo_buy_end(v, CC53_VENDED);
}

static void vendo_scan_start(cc53_vendo *v, unsigned tries)
{
    if (tries == 0) {
        v->has_badge = 0;
        vendo_scan_end(v, 0);
        return;
    }
    v->tries_left = (uint16_t)(tries > 0xFFFFu ? 0xFFFFu : tries);
    vendo_scan_send(v);
}

/* The confirmation wait is over. */
static int vendo_buy_confirm(cc53_vendo *v, int got)
{
    cc53_sale *r = &v->sale;
    const cc53_scan *b = &v->badge;
    uint8_t p[CC53_BLOCK_LEN];
    if (!got)
        return vendo_buy_end(v, CC53_NO_REPLY);
    if (v->quirks && (v->frame[6] == 0x0A || v->frame[7] == 0x0A || v->frame[8] == 0x0A || v->frame[9] == 0x0A)) {
        /* line 528: '.' does not match a newline, the header is not stripped, the wrong ten bytes are decrypted */
        p[0] = 0x15;
        memcpy(p + 1, v->frame, 9);
    } else {
        memcpy(p, v->frame + 10, sizeof p);
    }
    cc53_decrypt(v->key, p, p);
    if (byte_sum(p, sizeof p) != 0)
        r->why = CC53_WHY_CHECKSUM;
    else if (be16(p[0], p[1]) != b->id)
        r->why = CC53_WHY_ID;
    else if (memcmp(p + 2, v->vonce, 3) != 0)
        r->why = CC53_WHY_VENDO_ONCE;
    else if (be16(p[5], p[6]) != r->requested)
        r->why = CC53_WHY_CREDITS;
    else if (p[7] == (b->dump.once >> 8) || p[8] == (b->dump.once & 0xFF))
        r->why = CC53_WHY_ONCE_UNCHANGED;
    if (r->why)
        return vendo_buy_end(v, CC53_BAD_CONFIRM);
    v->old_credits = b->credits;
    v->old_spent = b->dump.spent;
    v->op = OP_BUY_RESCAN;
    vendo_scan_start(v, CC53_SCAN_TRIES);
    return CC53_BUSY;
}

void cc53_vendo_scan_begin(cc53_vendo *v, unsigned tries)
{
    v->op = OP_SCAN;
    vendo_scan_start(v, tries);
}

void cc53_vendo_buy_begin(cc53_vendo *v, const char *code)
{
    cc53_sale *r = &v->sale;
    const cc53_scan *b = &v->badge;
    const cc53_item *it = NULL;
    const uint8_t *key;
    uint8_t block[CC53_BLOCK_LEN];
    unsigned idx = 0, i;

    memset(r, 0, sizeof *r);
    v->st = VS_IDLE;
    v->op = OP_BUY_CONFIRM;
    if (code)
        for (i = v->n_items; i > 0 && !idx; i--)
            if (v->items[i - 1].code && strcmp(v->items[i - 1].code, code) == 0)
                idx = i;
    if (!idx) {
        vendo_buy_end(v, CC53_INVALID);
        return;
    }
    it = &v->items[idx - 1];
    r->item = (uint16_t)idx;
    r->price = it->price;
    r->row = it->row;
    r->col = it->col;
    if (!v->has_badge) {
        vendo_buy_end(v, CC53_NO_BADGE);
        return;
    }
    if (idx == 30 && !(b->dump.flags & CC53_F_QUEST_DONE)) {
        vendo_buy_end(v, CC53_QUEST_NOT_DONE);
        return;
    }
    if (idx >= 34 && idx <= 38) {
        vendo_buy_end(v, CC53_SPECIAL);
        return;
    }
    if (!((!v->gate || it->price <= b->credits) && it->price > 0 && it->row >= 0 && it->col >= 0)) {
        vendo_buy_end(v, CC53_INSUFFICIENT);
        return;
    }
    key = v->key_for ? v->key_for(v->user, b->id) : NULL;
    if (!key) {
        vendo_buy_end(v, v->quirks ? CC53_CRASHED : CC53_INSUFFICIENT);   /* the 2022 script dies here */
        return;
    }
    memcpy(v->key, key, sizeof v->key);
    r->requested = cc53_price_to_request((uint32_t)it->price);
    memset(v->vonce, 0, sizeof v->vonce);
    if (v->io->random)
        v->io->random(v->io->ctx, v->vonce, sizeof v->vonce);
    for (i = 0; i < sizeof v->vonce; i++)
        v->vonce[i] = (uint8_t)(v->vonce[i] % 255u);                     /* int(rand(255)): never 0xFF */
    cc53_request_plain(block, b->id, b->dump.once, r->requested, v->vonce);
    cc53_encrypt(v->key, block, block);
    vendo_send(v, CC53_T_SPEND, block, sizeof block);
    r->sent = 1;
    vendo_wait_for(v, CC53_T_CONFIRM);
}

int cc53_vendo_poll(cc53_vendo *v)
{
    int got;
    if (v->st != VS_WAIT)
        return v->result;
    got = vendo_wait_step(v);
    if (got == 0)
        return CC53_BUSY;
    v->st = VS_IDLE;
    if (v->op == OP_BUY_CONFIRM)
        return vendo_buy_confirm(v, got == 1);
    if (got == 1) {
        vendo_scan_record(v);
        return vendo_scan_end(v, 1);
    }
    if (v->tries_left > 1) {
        v->tries_left--;
        vendo_scan_send(v);
        return CC53_BUSY;
    }
    v->has_badge = 0;
    return vendo_scan_end(v, 0);
}

int cc53_vendo_scan(cc53_vendo *v, unsigned tries)
{
    int r;
    cc53_vendo_scan_begin(v, tries);
    while ((r = cc53_vendo_poll(v)) == CC53_BUSY) {
    }
    return r;
}

int cc53_vendo_buy(cc53_vendo *v, const char *code)
{
    int r;
    cc53_vendo_buy_begin(v, code);
    while ((r = cc53_vendo_poll(v)) == CC53_BUSY) {
    }
    return r;
}

/* ---- other things the machine can say (unauthenticated on the badge side) */
void cc53_vendo_start_quest(cc53_vendo *v, uint16_t badge_id)
{
    uint8_t d[2];
    d[0] = (uint8_t)(badge_id >> 8);
    d[1] = (uint8_t)(badge_id & 0xFF);
    vendo_send(v, CC53_T_QUEST_START, d, sizeof d);
}

void cc53_vendo_clear_egg(cc53_vendo *v, uint16_t badge_id, uint16_t egg_from)
{
    uint8_t d[4];
    d[0] = (uint8_t)(badge_id >> 8);
    d[1] = (uint8_t)(badge_id & 0xFF);
    d[2] = (uint8_t)(egg_from >> 8);
    d[3] = (uint8_t)(egg_from & 0xFF);
    vendo_send(v, CC53_T_CLEAR_EGG, d, sizeof d);
}
