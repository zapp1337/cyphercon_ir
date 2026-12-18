/* c_core_layout.c - test support for test_c_core.py. Not part of the core: do not ship it.
 *
 * test_c_core.py mirrors the public structs with ctypes. This table lets it check that every mirror has the
 * size and the field offsets the C compiler chose, so a silent mismatch cannot make a test pass or fail.
 * cc53_test_canary_write is a deliberately unchecked store: the sanitizer run uses it to prove that an
 * out-of-bounds write made from the Python-driven tests really is reported.
 */
#include <stddef.h>
#include <stdint.h>

#include "cyphercon53.h"

typedef struct {
    const char *name;
    size_t value;
} layout_entry;

#define SIZE(t) { #t, sizeof(t) }
#define OFF(t, f) { #t "." #f, offsetof(t, f) }

static const layout_entry TABLE[] = {
    SIZE(cc53_frame), OFF(cc53_frame, status), OFF(cc53_frame, type), OFF(cc53_frame, sender_id),
    OFF(cc53_frame, data_len), OFF(cc53_frame, data),

    SIZE(cc53_parser), OFF(cc53_parser, len), OFF(cc53_parser, buf),

    SIZE(cc53_dump), OFF(cc53_dump, flags), OFF(cc53_dump, spent), OFF(cc53_dump, sick_from),
    OFF(cc53_dump, egg_from), OFF(cc53_dump, clicks), OFF(cc53_dump, sleep_time), OFF(cc53_dump, active_time),
    OFF(cc53_dump, hyper_time), OFF(cc53_dump, prego_time), OFF(cc53_dump, died), OFF(cc53_dump, ate),
    OFF(cc53_dump, pooped), OFF(cc53_dump, knocked_up), OFF(cc53_dump, quest_id), OFF(cc53_dump, bitmap),
    OFF(cc53_dump, food), OFF(cc53_dump, poop), OFF(cc53_dump, state), OFF(cc53_dump, once),

    SIZE(cc53_io), OFF(cc53_io, read), OFF(cc53_io, write), OFF(cc53_io, now_ms), OFF(cc53_io, random),
    OFF(cc53_io, ctx),

    SIZE(cc53_badge), OFF(cc53_badge, id), OFF(cc53_badge, key), OFF(cc53_badge, flags), OFF(cc53_badge, spent),
    OFF(cc53_badge, sick_from), OFF(cc53_badge, egg_from), OFF(cc53_badge, quest_id), OFF(cc53_badge, clicks),
    OFF(cc53_badge, died), OFF(cc53_badge, ate), OFF(cc53_badge, pooped), OFF(cc53_badge, knocked_up),
    OFF(cc53_badge, bitmap), OFF(cc53_badge, lfsr), OFF(cc53_badge, once), OFF(cc53_badge, hyron),
    OFF(cc53_badge, hyron_set), OFF(cc53_badge, food), OFF(cc53_badge, poop), OFF(cc53_badge, count),
    OFF(cc53_badge, mode), OFF(cc53_badge, nap), OFF(cc53_badge, hung),

    SIZE(cc53_evil), OFF(cc53_evil, id), OFF(cc53_evil, key), OFF(cc53_evil, flags), OFF(cc53_evil, plan),
    OFF(cc53_evil, once), OFF(cc53_evil, seen), OFF(cc53_evil, spent), OFF(cc53_evil, last_request),
    OFF(cc53_evil, n_requests), OFF(cc53_evil, random), OFF(cc53_evil, random_ctx),

    SIZE(cc53_server), OFF(cc53_server, answered), OFF(cc53_server, parser), OFF(cc53_server, dev),
    OFF(cc53_server, is_evil), OFF(cc53_server, reply_len), OFF(cc53_server, reply_at),
    OFF(cc53_server, reply_delay_ms), OFF(cc53_server, reply),

    SIZE(cc53_item), OFF(cc53_item, code), OFF(cc53_item, price), OFF(cc53_item, row), OFF(cc53_item, col),

    SIZE(cc53_scan), OFF(cc53_scan, id), OFF(cc53_scan, status), OFF(cc53_scan, seen), OFF(cc53_scan, credits),
    OFF(cc53_scan, dump),

    SIZE(cc53_sale), OFF(cc53_sale, result), OFF(cc53_sale, why), OFF(cc53_sale, item), OFF(cc53_sale, row),
    OFF(cc53_sale, col), OFF(cc53_sale, price), OFF(cc53_sale, sent), OFF(cc53_sale, requested),
    OFF(cc53_sale, credits_before), OFF(cc53_sale, credits_after), OFF(cc53_sale, sold_to),

    SIZE(cc53_vendo), OFF(cc53_vendo, io), OFF(cc53_vendo, items), OFF(cc53_vendo, n_items), OFF(cc53_vendo, gate),
    OFF(cc53_vendo, rescan), OFF(cc53_vendo, credits_bits), OFF(cc53_vendo, quirks), OFF(cc53_vendo, timeout_ms),
    OFF(cc53_vendo, key_for), OFF(cc53_vendo, on_dispense), OFF(cc53_vendo, on_trace), OFF(cc53_vendo, user),
    OFF(cc53_vendo, has_badge), OFF(cc53_vendo, badge), OFF(cc53_vendo, sale), OFF(cc53_vendo, n_sales),
    OFF(cc53_vendo, parser), OFF(cc53_vendo, st), OFF(cc53_vendo, op), OFF(cc53_vendo, want),
    OFF(cc53_vendo, vonce), OFF(cc53_vendo, key), OFF(cc53_vendo, result), OFF(cc53_vendo, tries_left),
    OFF(cc53_vendo, frame_len), OFF(cc53_vendo, t0), OFF(cc53_vendo, old_credits), OFF(cc53_vendo, old_spent),
    OFF(cc53_vendo, frame)
};

size_t cc53_test_layout_count(void);
const char *cc53_test_layout_name(size_t i);
size_t cc53_test_layout_value(size_t i);
void cc53_test_canary_write(uint8_t *p, size_t i);

size_t cc53_test_layout_count(void)
{
    return sizeof TABLE / sizeof TABLE[0];
}

const char *cc53_test_layout_name(size_t i)
{
    return TABLE[i].name;
}

size_t cc53_test_layout_value(size_t i)
{
    return TABLE[i].value;
}

void cc53_test_canary_write(uint8_t *p, size_t i)
{
    p[i] = 0x55;
}
