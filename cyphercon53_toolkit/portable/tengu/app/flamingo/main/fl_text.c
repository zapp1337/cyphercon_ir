/* fl_text.c - building short strings without a C library. */
#include "fl.h"

void fl_sb_init(fl_sb *s, char *buf, size_t cap)
{
    s->p = buf;
    s->cap = cap;
    s->len = 0;
    if (cap)
        buf[0] = 0;
}

void fl_sb_chr(fl_sb *s, char c)
{
    if (s->len + 1 < s->cap) {              /* what does not fit is dropped */
        s->p[s->len++] = c;
        s->p[s->len] = 0;
    }
}

void fl_sb_str(fl_sb *s, const char *text)
{
    while (*text)
        fl_sb_chr(s, *text++);
}

void fl_sb_hex(fl_sb *s, uint32_t value, unsigned digits)
{
    static const char HEX[] = "0123456789ABCDEF";
    while (digits--)
        fl_sb_chr(s, HEX[(value >> (4u * digits)) & 15u]);
}

void fl_sb_bytes(fl_sb *s, const uint8_t *data, size_t len)
{
    static const char HEX[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < len; i++) {
        fl_sb_chr(s, HEX[data[i] >> 4]);
        fl_sb_chr(s, HEX[data[i] & 15u]);
    }
}

static unsigned digits_of(uint32_t value, char out[10])      /* least significant first */
{
    unsigned n = 0;
    do {
        out[n++] = (char)('0' + value % 10u);
        value /= 10u;
    } while (value);
    return n;
}

void fl_sb_decw(fl_sb *s, int32_t value, unsigned width)
{
    char d[10];
    uint32_t mag = value < 0 ? 0u - (uint32_t)value : (uint32_t)value;
    unsigned n = digits_of(mag, d), used = n + (value < 0 ? 1u : 0u);
    for (; used < width; used++)
        fl_sb_chr(s, ' ');
    if (value < 0)
        fl_sb_chr(s, '-');
    while (n--)
        fl_sb_chr(s, d[n]);
}

void fl_sb_dec(fl_sb *s, int32_t value)
{
    fl_sb_decw(s, value, 0);
}

void fl_sb_dec0(fl_sb *s, uint32_t value, unsigned digits)
{
    char d[10];
    unsigned n = digits_of(value, d);
    for (; digits > n; digits--)
        fl_sb_chr(s, '0');
    while (n--)
        fl_sb_chr(s, d[n]);
}

void fl_copy(char *dst, size_t cap, const char *src)
{
    fl_sb s;
    fl_sb_init(&s, dst, cap);
    fl_sb_str(&s, src);
}
