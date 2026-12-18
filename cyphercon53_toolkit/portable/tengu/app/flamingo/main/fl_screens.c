/* fl_screens.c - the nine screens: SNIFF READ FARM PING FLAGS DEBIT BADGE VENDO DANGER.
 *
 * Keys: LEFT/RIGHT screen, TAB next field (or page), UP/DOWN change (or scroll), A the screen's action,
 * B back/stop, ESC quit. A is the only key that leads to a transmission; the two destructive frames need
 * the DANGER screen's confirmation on top of it (A, let go, then OK held for three seconds).
 */
#include <string.h>

#include "badge.h"
#include "fl.h"

#define FARM_GAP_MS        30u              /* between two pings, as hw/badgectl.py farm does */
#define FARM_FRAME_MS      77u              /* air time + gap + one main-loop turn: for the estimate only */
#define HOLD_MS            3000u            /* how long OK must be held on the confirmation screen */
#define CONFIRM_TIMEOUT_MS 15000u
#define FOOD_WAIT_MS       500u
#define MAX_ID             0x2FFu
#define UBER_MEMORY        8u
#define RES_LINES          3

enum { ACT_NONE = 0, ACT_FARM, ACT_BADGE, ACT_CONFIRM };
enum { F_HEX = 0, F_DEC, F_NUM, F_ENUM };
enum { PLAN_HONEST = 0, PLAN_PLAIN, PLAN_RED, PLAN_WRAP, PLANS };
enum { FLAG_QUEST_START = 0, FLAG_QUEST_DONE, FLAG_CLEAR_EGG, FLAG_FOOD_REQ, FLAG_HYRON, FLAG_MINE,
       FLAG_PING_FIRST, FLAG_ENTRIES = FLAG_PING_FIRST + 6 };
enum { DANGER_WIPE = 0, DANGER_UBER, DANGER_ENTRIES };

typedef struct {
    uint8_t   kind;                         /* F_* */
    uint8_t   digits;                       /* F_HEX, F_DEC: cursor stops; F_NUM: display width */
    uint8_t   lead;                         /* F_HEX: fixed zeros shown in front */
    uint32_t *v;
    uint32_t  min, max;                     /* F_NUM, F_ENUM: range (wraps); F_HEX, F_DEC: 0..max */
    const char *const *names;               /* F_ENUM */
} field;

static const char *const NAMES_SCREEN[FL_SCREENS] = { "SNIFF", "READ", "FARM", "PING", "FLAGS", "DEBIT", "BADGE",
                                                      "VENDO", "DANGER" };
static const char *const NAMES_PING[2] = { "one ping", "con-start" };
static const char *const NAMES_STATUS[4] = { "--", "C-", "-S", "CS" };
static const char *const NAMES_FLAG[FLAG_ENTRIES] = { "quest start", "quest done", "clear egg", "food req",
    "set hyr0n", "mine anim", "egg 0200", "token 0240", "feed 0280", "flush 02A0", "cure 02C0", "rez 02E0" };
static const uint16_t FLAG_PING_ID[6] = { 0x0200, 0x0240, 0x0280, 0x02A0, 0x02C0, 0x02E0 };
static const char *const NAMES_TO[2] = { "badge in view", "id" };
static const char *const NAMES_PLAN[PLANS] = { "honest", "plain", "red", "wrap" };
static const char *const NAMES_VENDO[2] = { "scan", "sell" };
static const char *const NAMES_DANGER[DANGER_ENTRIES] = { "wipe ALL (type DE)", "uber once (type 0A)" };
static const char *const NAMES_MODE[4] = { "dead", "slep", "actv", "hypr" };

static struct {
    uint8_t  screen, quit, act;
    uint8_t  cur[FL_SCREENS], digit[FL_SCREENS];
    char     res[FL_SCREENS][RES_LINES][FL_LINE_CAP];
    /* values under the cursor */
    uint32_t farm_first, farm_last, farm_reps;
    uint32_t ping_what, ping_id, ping_status;
    uint32_t flag_entry, flag_to, flag_id, flag_amount;
    uint32_t debit_amount;
    uint32_t badge_id, badge_plan, badge_seen;
    uint32_t vendo_what, vendo_item;
    uint32_t danger_entry;
    /* SNIFF, READ */
    uint32_t sniff_scroll;
    uint8_t  sniff_page, read_page, have_read;
    fl_info  read;
    /* FARM */
    uint32_t farm_id, farm_rep, farm_next, farm_sent;
    /* BADGE */
    cc53_badge  badge;
    cc53_evil   evil;
    cc53_server server;
    uint32_t    dumps0, confirms0;
    /* VENDO */
    cc53_vendo vendo;
    int8_t   disp_row, disp_col;
    /* DANGER */
    uint8_t  confirm_stage;                 /* 0: keys must be let go; 1: waiting for OK; 2: OK is held */
    uint32_t confirm_t0, hold_t0;
    uint16_t ubered[UBER_MEMORY];
    uint8_t  n_ubered;
} S;

static fl_info scratch;                     /* too large for the stack of a badge program */

/* ------------------------------------------------------------------------------------------- fields */
static const field FIELDS_FARM[] = {
    { F_HEX, 3, 0, &S.farm_first, 0, MAX_ID, NULL }, { F_HEX, 3, 0, &S.farm_last, 0, MAX_ID, NULL },
    { F_NUM, 1, 0, &S.farm_reps, 1, 3, NULL } };
static const field FIELDS_PING[] = {
    { F_ENUM, 0, 0, &S.ping_what, 0, 1, NAMES_PING }, { F_HEX, 3, 1, &S.ping_id, 0, MAX_ID, NULL },
    { F_ENUM, 0, 0, &S.ping_status, 0, 3, NAMES_STATUS } };
static const field FIELDS_FLAGS[] = {
    { F_ENUM, 0, 0, &S.flag_entry, 0, FLAG_ENTRIES - 1, NAMES_FLAG }, { F_ENUM, 0, 0, &S.flag_to, 0, 1, NAMES_TO },
    { F_HEX, 3, 1, &S.flag_id, 0, MAX_ID, NULL }, { F_DEC, 3, 0, &S.flag_amount, 0, 255, NULL } };
static const field FIELDS_DEBIT[] = { { F_DEC, 5, 0, &S.debit_amount, 0, 65535, NULL } };
static const field FIELDS_BADGE[] = {
    { F_HEX, 3, 1, &S.badge_id, 0, MAX_ID, NULL }, { F_ENUM, 0, 0, &S.badge_plan, 0, PLANS - 1, NAMES_PLAN },
    { F_DEC, 3, 0, &S.badge_seen, 0, 768, NULL } };
static const field FIELDS_VENDO[] = {
    { F_ENUM, 0, 0, &S.vendo_what, 0, 1, NAMES_VENDO }, { F_NUM, 2, 0, &S.vendo_item, 1, CC53_N_ITEMS, NULL } };
static const field FIELDS_DANGER[] = { { F_ENUM, 0, 0, &S.danger_entry, 0, DANGER_ENTRIES - 1, NAMES_DANGER } };

static const field *fields_of(unsigned screen, unsigned *count)
{
    switch (screen) {
    case FL_FARM:   *count = 3; return FIELDS_FARM;
    case FL_PING:   *count = 3; return FIELDS_PING;
    case FL_FLAGS:  *count = 4; return FIELDS_FLAGS;
    case FL_DEBIT:  *count = 1; return FIELDS_DEBIT;
    case FL_BADGE:  *count = 3; return FIELDS_BADGE;
    case FL_VENDO:  *count = 2; return FIELDS_VENDO;
    case FL_DANGER: *count = 1; return FIELDS_DANGER;
    default:        *count = 0; return NULL;
    }
}

static int flag_needs_target(void)
{
    return S.flag_entry <= FLAG_FOOD_REQ;
}

/* A field that the screen does not show at the moment is not a cursor stop either. */
static int hidden(unsigned screen, unsigned fi)
{
    switch (screen) {
    case FL_PING:
        return fi > 0 && S.ping_what == 1;
    case FL_FLAGS:
        if (fi == 1)
            return !flag_needs_target();
        if (fi == 2)
            return !((flag_needs_target() && S.flag_to == 1) || S.flag_entry == FLAG_HYRON);
        if (fi == 3)
            return S.flag_entry != FLAG_FOOD_REQ;
        return 0;
    case FL_BADGE:
        return fi == 2 && S.badge_plan != PLAN_HONEST;
    case FL_VENDO:
        return fi == 1 && S.vendo_what == 0;
    default:
        return 0;
    }
}

static unsigned stops_of(const field *f)
{
    return (f->kind == F_HEX || f->kind == F_DEC) ? f->digits : 1u;
}

static void cursor_next(void)
{
    unsigned count, guard;
    const field *f = fields_of(S.screen, &count);
    uint8_t *c = &S.cur[S.screen], *d = &S.digit[S.screen];
    if (!count)
        return;
    if (*d + 1u < stops_of(&f[*c])) {
        (*d)++;
        return;
    }
    *d = 0;
    for (guard = 0; guard < count; guard++) {
        *c = (uint8_t)((*c + 1u) % count);
        if (!hidden(S.screen, *c))
            return;
    }
}

static void cursor_fix(void)                /* after a change that may have hidden the field under the cursor */
{
    unsigned count;
    fields_of(S.screen, &count);
    if (count && hidden(S.screen, S.cur[S.screen])) {
        S.cur[S.screen] = 0;
        S.digit[S.screen] = 0;
    }
}

static void bump(int dir)
{
    unsigned count, i;
    const field *f = fields_of(S.screen, &count);
    uint32_t v;
    if (!count)
        return;
    f += S.cur[S.screen];
    v = *f->v;
    if (f->kind == F_NUM || f->kind == F_ENUM) {
        if (dir > 0)
            v = v >= f->max ? f->min : v + 1u;
        else
            v = v <= f->min ? f->max : v - 1u;
    } else {
        uint32_t base = f->kind == F_HEX ? 16u : 10u, unit = 1u, d;
        for (i = S.digit[S.screen] + 1u; i < f->digits; i++)
            unit *= base;
        d = (v / unit) % base;
        v -= d * unit;                      /* the value with this digit at 0: never above max */
        if (dir > 0) {
            d = (d + 1u) % base;
            if (v + d * unit > f->max)
                d = 0;
        } else {
            d = (d + base - 1u) % base;
            while (v + d * unit > f->max)
                d--;
        }
        v += d * unit;
    }
    *f->v = v;
    cursor_fix();
}

/* Append a field's value to a line; if the cursor is on it, underline the part it will change. */
static void put(fl_sb *s, unsigned slot, unsigned fi)
{
    unsigned count;
    const field *f = fields_of(S.screen, &count) + fi;
    size_t col = s->len;
    unsigned width;
    switch (f->kind) {
    case F_HEX:
        fl_sb_hex(s, 0, f->lead);
        col = s->len;
        fl_sb_hex(s, *f->v, f->digits);
        break;
    case F_DEC:
        fl_sb_dec0(s, *f->v, f->digits);
        break;
    case F_NUM:
        fl_sb_dec0(s, *f->v, f->digits);
        break;
    default:
        fl_sb_str(s, f->names[*f->v]);
        break;
    }
    if (S.act != ACT_NONE || fi != S.cur[S.screen])
        return;
    if (f->kind == F_HEX || f->kind == F_DEC) {
        col += S.digit[S.screen];
        width = 1;
    } else {
        width = (unsigned)(s->len - col);
    }
    fl_ui_cursor(slot, (unsigned)col, width);
}

/* ------------------------------------------------------------------------------------------- results */
static void res_clear(void)
{
    unsigned i;
    for (i = 0; i < RES_LINES; i++)
        S.res[S.screen][i][0] = 0;
}

static void res_set(unsigned line, const char *text)
{
    if (line < RES_LINES)
        fl_copy(S.res[S.screen][line], FL_LINE_CAP, text);
}

static fl_sb res_sb(unsigned line)
{
    fl_sb s;
    fl_sb_init(&s, S.res[S.screen][line < RES_LINES ? line : 0], FL_LINE_CAP);
    return s;
}

static void show_now(void)                  /* before an action that takes a while */
{
    fl_screens_draw();
    fl_ui_flush();
}

static void working(void)
{
    res_clear();
    res_set(0, "working...");
    show_now();
    res_clear();
}

/* ------------------------------------------------------------------------------------------- text bits */
static void put_status(fl_sb *s, uint8_t status)
{
    fl_sb_chr(s, (status & CC53_ST_CON_START) ? 'C' : '-');
    fl_sb_chr(s, (status & CC53_ST_SICK) ? 'S' : '-');
}

static void put_flags(fl_sb *s, uint8_t flags)
{
    static const char LETTERS[] = "CPHEQDUX";
    unsigned i;
    for (i = 0; i < 8; i++)
        fl_sb_chr(s, (flags >> i) & 1 ? LETTERS[i] : '-');
    fl_sb_chr(s, ' ');
    fl_sb_hex(s, flags, 2);
}

static const char *type_name(uint8_t type)
{
    switch (type) {
    case CC53_T_PING:        return "PING ";
    case CC53_T_DUMP_REQ:    return "DREQ ";
    case CC53_T_DUMP:        return "DUMP ";
    case CC53_T_SPEND:       return "SPEND";
    case CC53_T_CONFIRM:     return "CONF ";
    case CC53_T_HYRON:       return "HYRON";
    case CC53_T_QUEST_START: return "QSTRT";
    case CC53_T_FOOD_REQ:    return "FOOD?";
    case CC53_T_FOOD_OK:     return "FOODK";
    case CC53_T_CLEAR_EGG:   return "CLEGG";
    case CC53_T_UBER:        return "UBER ";
    case CC53_T_QUEST_DONE:  return "QDONE";
    case CC53_T_MINE:        return "MINE ";
    case CC53_T_RESET:       return "RESET";
    default:                 return "?????";
    }
}

static void put_badge(fl_sb *s, const fl_info *b)
{
    fl_sb_str(s, "badge ");
    fl_sb_hex(s, b->id, 4);
}

static void res_badge(unsigned line, const fl_info *b)
{
    fl_sb s = res_sb(line);
    fl_sb_hex(&s, b->id, 4);
    fl_sb_str(&s, " seen ");
    fl_sb_dec(&s, b->seen);
    fl_sb_str(&s, " credits ");
    fl_sb_dec(&s, b->credits);
}

static void res_flags(unsigned line, const fl_info *b)
{
    fl_sb s = res_sb(line);
    put_badge(&s, b);
    fl_sb_str(&s, " flags ");
    put_flags(&s, b->d.flags);
}

/* ------------------------------------------------------------------------------------------- actions */
static void stop_activity(const char *why)
{
    S.act = ACT_NONE;
    fl_l.tx_open = 0;
    fl_l.permit = 0;
    if (why)
        res_set(0, why);
}

static void do_read(void)
{
    working();
    S.have_read = (uint8_t)fl_read_badge(&S.read);
    S.read_page = 0;
    if (!S.have_read)
        res_set(0, "no badge answered");
    else
        S.flag_id = S.read.id <= MAX_ID ? S.read.id : S.flag_id;    /* the FLAGS screen's id follows the last read */
}

static void farm_start(void)
{
    res_clear();
    if (S.farm_first > S.farm_last) {
        res_set(0, "empty range: nothing sent");
        return;
    }
    S.farm_id = S.farm_first;
    S.farm_rep = 0;
    S.farm_sent = 0;
    S.farm_next = badge_millis();
    S.act = ACT_FARM;
    fl_l.tx_open = 1;
}

static void farm_step(void)
{
    fl_sb s;
    if ((int32_t)(badge_millis() - S.farm_next) < 0)
        return;
    if (S.farm_id <= S.farm_last) {
        if (fl_tx_build(CC53_ST_CON_START, CC53_T_PING, (uint16_t)S.farm_id, NULL, 0))
            S.farm_sent++;
        if (++S.farm_rep >= S.farm_reps) {
            S.farm_rep = 0;
            S.farm_id++;
        }
        S.farm_next = badge_millis() + FARM_GAP_MS;
        return;
    }
    s = res_sb(0);
    fl_sb_str(&s, "done: ");
    fl_sb_dec(&s, (int32_t)S.farm_sent);
    fl_sb_str(&s, " pings sent");
    show_now();
    if (fl_read_badge(&scratch))
        res_badge(1, &scratch);
    else
        res_set(1, "no badge answered the read");
    stop_activity(NULL);
}

static void do_ping(void)
{
    uint16_t id = S.ping_what ? CC53_START_BUTTON_ID : (uint16_t)S.ping_id;
    uint8_t status = S.ping_what ? CC53_ST_CON_START : (uint8_t)S.ping_status;
    fl_sb s;
    res_clear();
    s = res_sb(0);
    if (!fl_tx_build(status, CC53_T_PING, id, NULL, 0)) {
        fl_sb_str(&s, "not sent");
        return;
    }
    fl_sb_str(&s, "sent PING from ");
    fl_sb_hex(&s, id, 4);
    fl_sb_str(&s, " st ");
    put_status(&s, status);
    if (S.ping_what)
        res_set(1, "now press that badge's button");
}

static void do_flags(void)
{
    uint8_t d[4], raw[CC53_FRAME_MAX];
    uint16_t target = (uint16_t)S.flag_id;
    unsigned e = (unsigned)S.flag_entry;
    int sent = 0;
    fl_sb s;
    working();
    if (flag_needs_target() && (S.flag_to == 0 || e == FLAG_CLEAR_EGG)) {
        if (!fl_read_badge(&scratch)) {     /* "badge in view": ask it who it is (clear egg also needs its egg) */
            res_set(0, "no badge answered: nothing sent");
            return;
        }
        if (S.flag_to == 0)
            target = scratch.id;
        else if (scratch.id != target) {
            s = res_sb(0);
            fl_sb_str(&s, "in view is ");
            fl_sb_hex(&s, scratch.id, 4);
            fl_sb_str(&s, ", not ");
            fl_sb_hex(&s, target, 4);
            res_set(1, "nothing sent");
            return;
        }
    }
    d[0] = (uint8_t)(target >> 8);
    d[1] = (uint8_t)(target & 0xFF);
    s = res_sb(0);
    switch (e) {
    case FLAG_QUEST_START:
        sent = fl_tx_build(0, CC53_T_QUEST_START, CC53_VENDO_ID, d, 2);
        break;
    case FLAG_QUEST_DONE:
        sent = fl_tx_build(0, CC53_T_QUEST_DONE, CC53_VENDO_ID, d, 2);
        break;
    case FLAG_CLEAR_EGG:
        if (!(scratch.d.flags & CC53_F_EGG)) {
            fl_sb_str(&s, "it has no egg: nothing sent");
            res_flags(1, &scratch);
            return;
        }
        d[2] = (uint8_t)(scratch.d.egg_from >> 8);
        d[3] = (uint8_t)(scratch.d.egg_from & 0xFF);
        sent = fl_tx_build(0, CC53_T_CLEAR_EGG, CC53_VENDO_ID, d, 4);
        break;
    case FLAG_FOOD_REQ:
        d[2] = (uint8_t)S.flag_amount;
        cc53_parser_init(&fl_l.reply);
        sent = fl_tx_build(0, CC53_T_FOOD_REQ, CC53_VENDO_ID, d, 3);
        break;
    case FLAG_HYRON:
        target = (uint16_t)S.flag_id;
        d[0] = (uint8_t)(target >> 8);
        d[1] = (uint8_t)(target & 0xFF);
        sent = fl_tx_build(0, CC53_T_HYRON, target, d, 2);
        break;
    case FLAG_MINE:
        sent = fl_tx_build(0, CC53_T_MINE, CC53_VENDO_ID, NULL, 0);
        break;
    default:
        target = FLAG_PING_ID[e - FLAG_PING_FIRST];
        sent = fl_tx_build(CC53_ST_CON_START, CC53_T_PING, target, NULL, 0);
        break;
    }
    if (!sent) {
        fl_sb_str(&s, "not sent");
        return;
    }
    fl_sb_str(&s, "sent ");
    fl_sb_str(&s, NAMES_FLAG[e]);
    if (flag_needs_target()) {
        fl_sb_str(&s, " to ");
        fl_sb_hex(&s, target, 4);
    }
    if (e == FLAG_FOOD_REQ) {
        s = res_sb(2);
        if (fl_wait_frame(CC53_T_FOOD_OK, 0xFFFFu, raw, FOOD_WAIT_MS)) {
            fl_sb_str(&s, "it gave ");
            fl_sb_dec(&s, raw[10]);
            fl_sb_str(&s, " food");
        } else {
            fl_sb_str(&s, "no food answer");
        }
    }
    if (fl_read_badge(&scratch))
        res_flags(1, &scratch);
    else
        res_set(1, "no badge answered the read");
}

static unsigned byte_sum(const uint8_t *p, size_t n)
{
    unsigned sum = 0;
    while (n--)
        sum += *p++;
    return sum & 0xFFu;
}

static void do_debit(void)
{
    uint8_t vonce[3], block[CC53_BLOCK_LEN], p[CC53_BLOCK_LEN], raw[CC53_FRAME_MAX];
    uint16_t amount = (uint16_t)S.debit_amount, id, once;
    const uint8_t *key;
    const char *why = NULL;
    unsigned i;
    fl_sb s;
    working();
    if (!fl_read_badge(&scratch)) {
        res_set(0, "no badge answered");
        return;
    }
    id = scratch.id;
    once = scratch.d.once;
    key = fl_key_for(NULL, id);
    if (!key) {
        s = res_sb(0);
        fl_sb_str(&s, "no key for ");
        fl_sb_hex(&s, id, 4);
        fl_sb_str(&s, " in the table");
        res_set(1, "nothing was debited");
        return;
    }
    fl_random(NULL, vonce, sizeof vonce);
    for (i = 0; i < sizeof vonce; i++)
        vonce[i] = (uint8_t)(vonce[i] % 255u);          /* as the 2022 server: never 0xFF */
    cc53_request_plain(block, id, once, amount, vonce);
    cc53_encrypt(key, block, block);
    cc53_parser_init(&fl_l.reply);
    if (!fl_tx_build(0, CC53_T_SPEND, CC53_VENDO_ID, block, sizeof block)) {
        res_set(0, "not sent");
        return;
    }
    if (!fl_wait_frame(CC53_T_CONFIRM, id, raw, FL_REPLY_WAIT_MS)) {
        res_set(0, "refused: badge stayed silent");
        res_set(1, "(low credits or another key)");
        return;
    }
    cc53_decrypt(key, raw + 10, p);
    if (byte_sum(p, sizeof p) != 0)
        why = "checksum";
    else if (p[0] != (id >> 8) || p[1] != (id & 0xFF))
        why = "id";
    else if (memcmp(p + 2, vonce, sizeof vonce) != 0)
        why = "vendo once";
    else if (p[5] != (amount >> 8) || p[6] != (amount & 0xFF))
        why = "credits";
    else if (p[7] == (once >> 8) || p[8] == (once & 0xFF))
        why = "once unchanged";
    if (why) {
        s = res_sb(0);
        fl_sb_str(&s, "bad confirm: ");
        fl_sb_str(&s, why);
        res_set(1, "(the badge may have debited)");
        return;
    }
    s = res_sb(0);
    fl_sb_str(&s, "DEBIT ok ");
    fl_sb_hex(&s, id, 4);
    fl_sb_str(&s, " amount ");
    fl_sb_dec(&s, amount);
    s = res_sb(1);
    if (fl_read_badge(&scratch)) {
        fl_sb_str(&s, "spent ");
        fl_sb_dec(&s, scratch.d.spent);
        fl_sb_str(&s, " credits ");
        fl_sb_dec(&s, scratch.credits);
    } else {
        fl_sb_str(&s, "no answer to the read after it");
    }
}

static void badge_start(void)
{
    uint16_t id = (uint16_t)S.badge_id;
    const uint8_t *key = fl_key_for(NULL, id);
    fl_sb s;
    res_clear();
    if (!key) {
        s = res_sb(0);
        fl_sb_str(&s, "no key for ");
        fl_sb_hex(&s, id, 4);
        fl_sb_str(&s, ": cannot be it");
        return;
    }
    if (S.badge_plan == PLAN_HONEST) {
        unsigned n = (unsigned)S.badge_seen;
        cc53_badge_init(&S.badge, id, key, 1, 1);
        if (n > 0)                          /* n ids in all, the badge's own among them */
            cc53_bitmap_first(S.badge.bitmap, id < n ? n : n - 1u);
        cc53_badge_power_cycle(&S.badge);   /* sets its own bit and recounts, as a real badge does at power-up */
        S.badge.mode = CC53_MODE_ACTIVE;
        cc53_serve_badge(&S.server, &S.badge, CC53_REPLY_DELAY_MS);
    } else {
        cc53_evil_init(&S.evil, id, key, (unsigned)S.badge_plan - 1u, CC53_F_CON_START, fl_random, NULL);
        cc53_serve_evil(&S.server, &S.evil, CC53_REPLY_DELAY_MS);
    }
    S.dumps0 = fl_l.tx_dumps;
    S.confirms0 = fl_l.tx_confirms;
    S.act = ACT_BADGE;
    fl_l.tx_open = 1;                       /* for the replies only: a served device never speaks first */
}

static void on_dispense(void *user, int row, int col)
{
    (void)user;
    S.disp_row = (int8_t)row;
    S.disp_col = (int8_t)col;
}

static void do_vendo(void)
{
    cc53_vendo *v = &S.vendo;
    fl_sb s;
    int r;
    working();
    if (S.vendo_what == 0) {
        r = cc53_vendo_scan(v, FL_READ_TRIES);
        if (r != CC53_SCAN_OK)
            res_set(0, "no badge answered");
        return;
    }
    r = cc53_vendo_buy(v, cc53_items[S.vendo_item - 1u].code);
    s = res_sb(0);
    if (r == CC53_VENDED) {
        fl_sb_str(&s, "VENDED #");
        fl_sb_dec0(&s, v->sale.item, 2);
        fl_sb_str(&s, " row ");
        fl_sb_dec(&s, S.disp_row);
        fl_sb_str(&s, " col ");
        fl_sb_dec(&s, S.disp_col);
        s = res_sb(1);
        fl_sb_str(&s, "cost ");
        fl_sb_dec(&s, v->sale.price);
        fl_sb_str(&s, "  credits now ");
        fl_sb_dec(&s, v->badge.credits);
        return;
    }
    fl_sb_str(&s, "NO SALE: ");
    fl_sb_str(&s, cc53_result_name(r));
    if (r == CC53_BAD_CONFIRM) {
        s = res_sb(1);
        fl_sb_str(&s, "confirm: ");
        fl_sb_str(&s, cc53_why_name(v->sale.why));
    } else if (r == CC53_NO_BADGE)
        res_set(1, "scan a badge first");
    else if (v->sale.sent)
        res_set(1, "(a spend request was sent)");
    else
        res_set(1, "(nothing was sent)");
}

static void confirm_start(void)
{
    res_clear();
    S.act = ACT_CONFIRM;
    S.confirm_stage = 0;
    S.confirm_t0 = badge_millis();
    fl_l.permit = 0;
}

/* Runs only when OK has been held for HOLD_MS on the confirmation screen. */
static void danger_fire(void)
{
    uint8_t raw[CC53_FRAME_MIN + 4], d[2];
    unsigned i;
    fl_sb s;
    S.act = ACT_NONE;
    fl_l.tx_open = 1;
    if (S.danger_entry == DANGER_WIPE) {
        size_t len = cc53_reset_frame(raw);
        fl_l.permit = CC53_T_RESET;
        if (fl_tx(raw, len)) {
            res_set(0, "sent the reset frame (type DE)");
            res_set(1, "then: con-start, button, FARM");
        } else {
            res_set(0, "not sent");
        }
    } else {
        working();
        s = res_sb(0);
        if (!fl_read_badge(&scratch)) {
            fl_sb_str(&s, "no badge read: uber NOT sent");
        } else if (scratch.d.flags & CC53_F_UBER) {
            put_badge(&s, &scratch);
            fl_sb_str(&s, " is ALREADY uber");
            res_set(1, "2nd 0A would hang it: NOT sent");
        } else {
            for (i = 0; i < S.n_ubered && S.ubered[i] != scratch.id; i++) {
            }
            if (i < S.n_ubered || S.n_ubered >= UBER_MEMORY) {
                fl_sb_str(&s, "already ubered here: NOT sent");
            } else {
                d[0] = (uint8_t)(scratch.id >> 8);
                d[1] = (uint8_t)(scratch.id & 0xFF);
                fl_l.permit = CC53_T_UBER;
                if (fl_tx_build(0, CC53_T_UBER, CC53_VENDO_ID, d, 2)) {
                    S.ubered[S.n_ubered++] = scratch.id;
                    fl_sb_str(&s, "sent ONE uber to ");
                    fl_sb_hex(&s, scratch.id, 4);
                    res_set(1, "do not send another to it");
                } else {
                    fl_sb_str(&s, "not sent");
                }
            }
        }
    }
    fl_l.permit = 0;
    fl_l.tx_open = 0;
}

static void confirm_cancel(const char *why)
{
    S.act = ACT_NONE;
    fl_l.permit = 0;
    res_clear();
    res_set(0, why);
    res_set(1, "nothing was sent");
}

static void confirm_step(void)
{
    uint32_t now = badge_millis();
    int ok = fl_ui_ok_held();
    switch (S.confirm_stage) {
    case 0:                                 /* the A press that opened this screen must be over, and OK must be up */
        if (!ok && !fl_ui_a_held()) {
            S.confirm_stage = 1;
            S.confirm_t0 = now;
        } else if ((uint32_t)(now - S.confirm_t0) >= CONFIRM_TIMEOUT_MS) {
            confirm_cancel("cancelled: timed out");
        }
        break;
    case 1:
        if (ok) {
            S.confirm_stage = 2;
            S.hold_t0 = now;
        } else if ((uint32_t)(now - S.confirm_t0) >= CONFIRM_TIMEOUT_MS) {
            confirm_cancel("cancelled: timed out");
        }
        break;
    default:
        if (!ok)
            confirm_cancel("cancelled: OK was let go early");
        else if ((uint32_t)(now - S.hold_t0) >= HOLD_MS)
            danger_fire();
        break;
    }
}

static void action(void)
{
    switch (S.screen) {
    case FL_FARM:   farm_start(); return;
    case FL_BADGE:  badge_start(); return;
    case FL_DANGER: confirm_start(); return;
    case FL_SNIFF:  return;                 /* listen only */
    default:        break;
    }
    fl_l.tx_open = 1;
    switch (S.screen) {
    case FL_READ:  do_read(); break;
    case FL_PING:  do_ping(); break;
    case FL_FLAGS: do_flags(); break;
    case FL_DEBIT: do_debit(); break;
    case FL_VENDO: do_vendo(); break;
    default:       break;
    }
    fl_l.tx_open = 0;
}

/* ------------------------------------------------------------------------------------------- keys */
void fl_screens_key(int key)
{
    if (key == FL_K_NONE)
        return;
    if (S.act == ACT_CONFIRM) {
        if (key != FL_K_OK)                 /* OK itself is watched as a held key, not as a press */
            confirm_cancel("cancelled");
        return;
    }
    if (S.act != ACT_NONE) {
        if (key == FL_K_B || key == FL_K_ESC)
            stop_activity("stopped");
        return;
    }
    switch (key) {
    case FL_K_LEFT:
        S.screen = (uint8_t)((S.screen + FL_SCREENS - 1u) % FL_SCREENS);
        break;
    case FL_K_RIGHT:
        S.screen = (uint8_t)((S.screen + 1u) % FL_SCREENS);
        break;
    case FL_K_TAB:
        if (S.screen == FL_SNIFF)
            S.sniff_page ^= 1u;
        else if (S.screen == FL_READ)
            S.read_page ^= 1u;
        else
            cursor_next();
        break;
    case FL_K_UP:
    case FL_K_DOWN:
        if (S.screen == FL_SNIFF) {
            if (key == FL_K_DOWN && fl_heard_at(S.sniff_scroll + 1u))
                S.sniff_scroll++;
            else if (key == FL_K_UP && S.sniff_scroll)
                S.sniff_scroll--;
        } else {
            bump(key == FL_K_UP ? 1 : -1);
        }
        break;
    case FL_K_A:
        action();
        break;
    case FL_K_B:
        res_clear();
        S.cur[S.screen] = 0;
        S.digit[S.screen] = 0;
        break;
    case FL_K_ESC:
        S.quit = 1;
        break;
    default:
        break;
    }
}

void fl_screens_step(void)
{
    switch (S.act) {
    case ACT_FARM:
        fl_listen();
        farm_step();
        break;
    case ACT_BADGE:                         /* the served device reads the link itself: nothing else may */
        cc53_serve_step(&S.server, &fl_io, 10);
        break;
    case ACT_CONFIRM:
        fl_listen();
        confirm_step();
        break;
    default:
        fl_listen();                        /* nothing running: keep SNIFF up to date */
        break;
    }
}

int fl_screens_quit(void)
{
    return S.quit;
}

int fl_screens_busy(void)
{
    return S.act == ACT_FARM || S.act == ACT_BADGE;
}

/* ------------------------------------------------------------------------------------------- drawing */
static void line(unsigned slot, int font, const char *a)
{
    fl_ui_line(slot, font, a);
}

static void draw_results(unsigned first_slot)
{
    unsigned i;
    for (i = 0; i < RES_LINES && first_slot + i < FL_SLOTS; i++)
        line(first_slot + i, FL_FONT_BODY, S.res[S.screen][i]);
}

static void draw_sniff(void)
{
    char t[FL_LINE_CAP];
    fl_sb s;
    unsigned i;
    fl_sb_init(&s, t, sizeof t);
    fl_sb_str(&s, "heard ");
    fl_sb_dec(&s, (int32_t)fl_l.heard);
    fl_sb_str(&s, "   pairs ");
    fl_sb_dec(&s, (int32_t)fl_l.pairs);
    line(0, FL_FONT_BODY, t);
    if (S.sniff_page) {
        const fl_pair *p = &fl_l.pair;
        if (!p->have) {
            line(1, FL_FONT_SMALL, "no spend request + confirm pair heard yet");
            return;
        }
        fl_sb_init(&s, t, sizeof t);
        fl_sb_str(&s, "newest pair: badge ");
        fl_sb_hex(&s, p->id, 4);
        if (p->have_once) {
            fl_sb_str(&s, "  dump once ");
            fl_sb_hex(&s, p->once, 4);
        } else {
            fl_sb_str(&s, "  (no dump heard)");
        }
        line(1, FL_FONT_SMALL, t);
        line(2, FL_FONT_SMALL, "spend request, type 03:");
        fl_sb_init(&s, t, sizeof t);
        fl_sb_bytes(&s, p->t3, sizeof p->t3);
        line(3, FL_FONT_SMALL, t);
        line(4, FL_FONT_SMALL, "confirm, type 04:");
        fl_sb_init(&s, t, sizeof t);
        fl_sb_bytes(&s, p->t4, sizeof p->t4);
        line(5, FL_FONT_SMALL, t);
        return;
    }
    if (!fl_l.heard) {
        line(1, FL_FONT_SMALL, "nothing heard yet (listening)");
        return;
    }
    for (i = 0; i + 1u < FL_SLOTS; i++) {
        const fl_heard *h = fl_heard_at(S.sniff_scroll + i);
        if (!h)
            break;
        fl_sb_init(&s, t, sizeof t);
        fl_sb_decw(&s, (int32_t)h->n, 4);
        fl_sb_chr(&s, ' ');
        fl_sb_str(&s, type_name(h->type));
        fl_sb_chr(&s, ' ');
        fl_sb_hex(&s, h->id, 4);
        fl_sb_chr(&s, ' ');
        put_status(&s, h->status);
        fl_sb_chr(&s, ' ');
        if (h->type == CC53_T_DUMP) {
            fl_sb_chr(&s, 's');
            fl_sb_dec(&s, h->seen);
            fl_sb_str(&s, " sp");
            fl_sb_dec(&s, h->spent);
            fl_sb_str(&s, " o");
            fl_sb_hex(&s, h->once, 4);
            fl_sb_str(&s, " f");
            fl_sb_hex(&s, h->flags, 2);
        } else {
            fl_sb_bytes(&s, h->data, h->data_len);
        }
        line(1 + i, FL_FONT_SMALL, t);
    }
}

static void draw_read(void)
{
    char t[FL_LINE_CAP];
    const fl_info *b = &S.read;
    fl_sb s;
    if (!S.have_read) {
        line(0, FL_FONT_BODY, S.res[FL_READ][0][0] ? S.res[FL_READ][0] : "no badge read yet");
        return;
    }
    if (S.res[FL_READ][0][0]) {             /* "working..." while a new read is under way */
        line(0, FL_FONT_BODY, S.res[FL_READ][0]);
        return;
    }
    fl_sb_init(&s, t, sizeof t);
    put_badge(&s, b);
    if (S.read_page) {
        fl_sb_str(&s, "  page 2");
        line(0, FL_FONT_BODY, t);
        fl_sb_init(&s, t, sizeof t);
        fl_sb_str(&s, "ate ");
        fl_sb_dec(&s, b->d.ate);
        fl_sb_str(&s, "  pooped ");
        fl_sb_dec(&s, b->d.pooped);
        line(1, FL_FONT_BODY, t);
        fl_sb_init(&s, t, sizeof t);
        fl_sb_str(&s, "eggs ");
        fl_sb_dec(&s, b->d.knocked_up);
        fl_sb_str(&s, "  died ");
        fl_sb_dec(&s, b->d.died);
        line(2, FL_FONT_BODY, t);
        fl_sb_init(&s, t, sizeof t);
        fl_sb_str(&s, "time asleep ");
        fl_sb_dec(&s, (int32_t)b->d.sleep_time);
        fl_sb_str(&s, "  active ");
        fl_sb_dec(&s, (int32_t)b->d.active_time);
        line(3, FL_FONT_SMALL, t);
        fl_sb_init(&s, t, sizeof t);
        fl_sb_str(&s, "time hyper ");
        fl_sb_dec(&s, (int32_t)b->d.hyper_time);
        fl_sb_str(&s, "  with egg ");
        fl_sb_dec(&s, (int32_t)b->d.prego_time);
        line(4, FL_FONT_SMALL, t);
        return;
    }
    fl_sb_str(&s, "  credits ");
    fl_sb_dec(&s, b->credits);
    line(0, FL_FONT_BODY, t);
    fl_sb_init(&s, t, sizeof t);
    fl_sb_str(&s, "seen ");
    fl_sb_dec(&s, b->seen);
    fl_sb_str(&s, "   spent ");
    fl_sb_dec(&s, b->d.spent);
    line(1, FL_FONT_BODY, t);
    fl_sb_init(&s, t, sizeof t);
    fl_sb_str(&s, "once ");
    fl_sb_hex(&s, b->d.once, 4);
    fl_sb_str(&s, "   mode ");
    fl_sb_str(&s, NAMES_MODE[(b->d.state >> 8) & 3]);
    line(2, FL_FONT_BODY, t);
    fl_sb_init(&s, t, sizeof t);
    fl_sb_str(&s, "flags ");
    put_flags(&s, b->d.flags);
    fl_sb_str(&s, "  st ");
    put_status(&s, b->status);
    line(3, FL_FONT_BODY, t);
    fl_sb_init(&s, t, sizeof t);
    fl_sb_str(&s, "food ");
    fl_sb_dec(&s, b->d.food);
    fl_sb_str(&s, "   poop ");
    fl_sb_dec(&s, b->d.poop);
    line(4, FL_FONT_BODY, t);
    fl_sb_init(&s, t, sizeof t);
    fl_sb_str(&s, "quest ");
    fl_sb_hex(&s, b->d.quest_id, 4);
    fl_sb_str(&s, "  sick from ");
    fl_sb_hex(&s, b->d.sick_from, 4);
    fl_sb_str(&s, "  egg from ");
    fl_sb_hex(&s, b->d.egg_from, 4);
    line(5, FL_FONT_SMALL, t);
    fl_sb_init(&s, t, sizeof t);
    fl_sb_str(&s, "clicks ");
    fl_sb_dec(&s, (int32_t)b->d.clicks);
    fl_sb_str(&s, "  died ");
    fl_sb_dec(&s, b->d.died);
    line(6, FL_FONT_SMALL, t);
}

static void draw_farm(void)
{
    char t[FL_LINE_CAP];
    fl_sb s;
    uint32_t ids = S.farm_last >= S.farm_first ? S.farm_last - S.farm_first + 1u : 0u;
    fl_sb_init(&s, t, sizeof t);
    fl_sb_str(&s, "from ");
    put(&s, 0, 0);
    fl_sb_str(&s, "  to ");
    put(&s, 0, 1);
    fl_sb_str(&s, "  x ");
    put(&s, 0, 2);
    line(0, FL_FONT_BODY, t);
    fl_sb_init(&s, t, sizeof t);
    fl_sb_dec(&s, (int32_t)ids);
    fl_sb_str(&s, " ids, about ");
    fl_sb_dec(&s, (int32_t)((ids * S.farm_reps * FARM_FRAME_MS + 999u) / 1000u));
    fl_sb_str(&s, " s");
    line(1, FL_FONT_BODY, t);
    if (S.act == ACT_FARM) {
        fl_sb_init(&s, t, sizeof t);
        fl_sb_str(&s, "sending pings: at ");
        fl_sb_hex(&s, (S.farm_id > S.farm_last ? S.farm_last : S.farm_id) & ~7u, 4);     /* steps of 8: fewer redraws */
        line(2, FL_FONT_BODY, t);
        fl_ui_bar(3, S.farm_id - S.farm_first, ids);
        return;
    }
    line(2, FL_FONT_SMALL, "press the 2022 badge's button first:");
    line(3, FL_FONT_SMALL, "a sleeping badge ignores pings");
    draw_results(4);
}

static void draw_ping(void)
{
    char t[FL_LINE_CAP];
    fl_sb s;
    fl_sb_init(&s, t, sizeof t);
    fl_sb_str(&s, "send: ");
    put(&s, 0, 0);
    line(0, FL_FONT_BODY, t);
    fl_sb_init(&s, t, sizeof t);
    if (S.ping_what) {
        fl_sb_str(&s, "from 02FE  status C-");
    } else {
        fl_sb_str(&s, "from ");
        put(&s, 1, 1);
        fl_sb_str(&s, "  status ");
        put(&s, 1, 2);
    }
    line(1, FL_FONT_BODY, t);
    line(2, FL_FONT_SMALL, S.ping_what ? "the start button's frame (starts the con)"
                                       : "C = con started, S = sick (gives pink eye)");
    draw_results(3);
}

static void draw_flags(void)
{
    char t[FL_LINE_CAP];
    fl_sb s;
    fl_sb_init(&s, t, sizeof t);
    fl_sb_str(&s, "do: ");
    put(&s, 0, 0);
    line(0, FL_FONT_BODY, t);
    fl_sb_init(&s, t, sizeof t);
    if (flag_needs_target()) {
        fl_sb_str(&s, "to: ");
        put(&s, 1, 1);
        if (S.flag_to == 1) {
            fl_sb_chr(&s, ' ');
            put(&s, 1, 2);
        }
    } else if (S.flag_entry == FLAG_HYRON) {
        fl_sb_str(&s, "hyr0n id ");
        put(&s, 1, 2);
    } else {
        fl_sb_str(&s, "to every badge in view");
    }
    line(1, FL_FONT_BODY, t);
    fl_sb_init(&s, t, sizeof t);
    if (S.flag_entry == FLAG_FOOD_REQ) {
        fl_sb_str(&s, "amount ");
        put(&s, 2, 3);
    }
    line(2, FL_FONT_BODY, t);
    draw_results(3);
}

static void draw_debit(void)
{
    char t[FL_LINE_CAP];
    fl_sb s;
    fl_sb_init(&s, t, sizeof t);
    fl_sb_str(&s, "amount ");
    put(&s, 0, 0);
    line(0, FL_FONT_BODY, t);
    line(1, FL_FONT_SMALL, "acts as the vending machine: read, spend");
    line(2, FL_FONT_SMALL, "request, check the confirm, read again");
    draw_results(3);
}

static void draw_badge(void)
{
    static const char *const ABOUT[PLANS] = { "", "shows 768 credits, pays what is asked",
        "768; asked for 1000h: 767 seen, spent FFFF", "shows 0 seen and spent 1" };
    char t[FL_LINE_CAP];
    fl_sb s;
    fl_sb_init(&s, t, sizeof t);
    fl_sb_str(&s, "be id ");
    put(&s, 0, 0);
    fl_sb_str(&s, "  plan ");
    put(&s, 0, 1);
    line(0, FL_FONT_BODY, t);
    fl_sb_init(&s, t, sizeof t);
    if (S.badge_plan == PLAN_HONEST) {
        fl_sb_str(&s, "seen ");
        put(&s, 1, 2);
        fl_sb_str(&s, " (its credits)");
        line(1, FL_FONT_BODY, t);
    } else {
        line(1, FL_FONT_SMALL, ABOUT[S.badge_plan]);
    }
    if (S.act != ACT_BADGE) {
        draw_results(2);
        return;
    }
    fl_sb_init(&s, t, sizeof t);
    fl_sb_str(&s, "SERVING  dumps ");
    fl_sb_dec(&s, (int32_t)(fl_l.tx_dumps - S.dumps0));
    fl_sb_str(&s, "  spends ");
    fl_sb_dec(&s, (int32_t)(fl_l.tx_confirms - S.confirms0));
    line(2, FL_FONT_BODY, t);
    fl_sb_init(&s, t, sizeof t);
    if (S.badge_plan == PLAN_HONEST) {
        fl_sb_str(&s, "spent ");
        fl_sb_dec(&s, S.badge.spent);
        fl_sb_str(&s, "  left ");
        fl_sb_dec(&s, cc53_badge_available(&S.badge));
    } else {
        fl_sb_str(&s, "asked ");
        fl_sb_dec(&s, (int32_t)S.evil.n_requests);
        fl_sb_str(&s, " times, last for ");
        fl_sb_dec(&s, S.evil.last_request);
    }
    line(3, FL_FONT_BODY, t);
    line(4, FL_FONT_SMALL, "hold the IR window to the machine's socket");
}

static void draw_vendo(void)
{
    char t[FL_LINE_CAP];
    const cc53_vendo *v = &S.vendo;
    fl_sb s;
    fl_sb_init(&s, t, sizeof t);
    fl_sb_str(&s, "do: ");
    put(&s, 0, 0);
    line(0, FL_FONT_BODY, t);
    if (S.vendo_what == 1) {
        const cc53_item *it = &cc53_items[S.vendo_item - 1u];
        fl_sb_init(&s, t, sizeof t);
        fl_sb_str(&s, "item ");
        put(&s, 1, 1);
        fl_sb_str(&s, "  code ");
        fl_sb_str(&s, it->code);
        line(1, FL_FONT_BODY, t);
        fl_sb_init(&s, t, sizeof t);
        fl_sb_str(&s, "price ");
        fl_sb_dec(&s, it->price);
        fl_sb_str(&s, "  row ");
        fl_sb_dec(&s, it->row);
        fl_sb_str(&s, " col ");
        fl_sb_dec(&s, it->col);
        line(2, FL_FONT_BODY, t);
    }
    fl_sb_init(&s, t, sizeof t);
    if (v->has_badge) {
        fl_sb_str(&s, "badge ");
        fl_sb_hex(&s, v->badge.id, 4);
        fl_sb_str(&s, "  credits ");
        fl_sb_dec(&s, v->badge.credits);
    } else {
        fl_sb_str(&s, "no badge scanned");
    }
    line(3, FL_FONT_BODY, t);
    draw_results(4);
}

static void draw_danger(void)
{
    char t[FL_LINE_CAP];
    fl_sb s;
    fl_sb_init(&s, t, sizeof t);
    fl_sb_str(&s, "do: ");
    put(&s, 0, 0);
    line(0, FL_FONT_BODY, t);
    if (S.danger_entry == DANGER_WIPE) {
        line(1, FL_FONT_SMALL, "factory-resets EVERY 2022 badge in view:");
        line(2, FL_FONT_SMALL, "spent, seen list, counters, flags. No undo.");
    } else {
        line(1, FL_FONT_SMALL, "sets a flag for good. A SECOND 0A frame");
        line(2, FL_FONT_SMALL, "hangs that badge until the battery is pulled");
    }
    line(3, FL_FONT_SMALL, "A opens a confirmation; A sends nothing.");
    draw_results(4);
}

static void draw_confirm(void)
{
    char t[FL_LINE_CAP];
    fl_sb s;
    uint32_t held = S.confirm_stage == 2 ? (uint32_t)(badge_millis() - S.hold_t0) : 0u;
    if (held > HOLD_MS)
        held = HOLD_MS;
    if (S.danger_entry == DANGER_WIPE) {
        line(0, FL_FONT_BODY, "WIPE EVERY BADGE IN VIEW?");
        line(1, FL_FONT_SMALL, "Sends the reset frame (type DE): a broadcast");
        line(2, FL_FONT_SMALL, "Every 2022 badge that sees the LED loses its");
        line(3, FL_FONT_SMALL, "credits, contacts, counters and flags.");
    } else {
        line(0, FL_FONT_BODY, "UBER THE BADGE IN VIEW?");
        line(1, FL_FONT_SMALL, "Reads it, then sends ONE type 0A frame.");
        line(2, FL_FONT_SMALL, "The flag stays. A second 0A frame, from any");
        line(3, FL_FONT_SMALL, "tool, hangs it until its battery is pulled.");
    }
    fl_sb_init(&s, t, sizeof t);
    if (S.confirm_stage == 0) {
        fl_sb_str(&s, "let go of the keys");
    } else if (S.confirm_stage == 1) {
        fl_sb_str(&s, "HOLD OK for 3 s to send");
    } else {
        fl_sb_str(&s, "holding ");
        fl_sb_dec(&s, (int32_t)(held / 1000u));
        fl_sb_chr(&s, '.');
        fl_sb_dec(&s, (int32_t)(held % 1000u / 100u));
        fl_sb_str(&s, " of 3.0 s");
    }
    line(4, FL_FONT_BODY, t);
    fl_ui_bar(5, held, HOLD_MS);
}

void fl_screens_draw(void)
{
    unsigned i;
    for (i = 0; i < FL_SLOTS; i++)
        fl_ui_line(i, FL_FONT_BODY, "");
    fl_ui_no_cursor();
    if (S.act == ACT_CONFIRM) {
        fl_ui_title("CONFIRM", FL_DANGER, FL_SCREENS);
        draw_confirm();
        fl_ui_hint("any other key, or letting go early, cancels", "nothing is sent until the bar is full");
        return;
    }
    fl_ui_title(NAMES_SCREEN[S.screen], S.screen, FL_SCREENS);
    switch (S.screen) {
    case FL_SNIFF:
        draw_sniff();
        fl_ui_hint("</> screen   ^/v scroll   TAB frames/pair", "listen only: no key here transmits. ESC quit");
        break;
    case FL_READ:
        draw_read();
        fl_ui_hint("</> screen   TAB page   ESC quit", "A = read the badge in view (transmits)");
        break;
    case FL_FARM:
        draw_farm();
        if (S.act == ACT_FARM)
            fl_ui_hint("B = stop", "transmitting");
        else
            fl_ui_hint("</> screen  TAB field  ^/v change  ESC quit", "A = send the pings (transmits)");
        break;
    case FL_PING:
        draw_ping();
        fl_ui_hint("</> screen  TAB field  ^/v change  ESC quit", "A = send it (transmits)");
        break;
    case FL_FLAGS:
        draw_flags();
        fl_ui_hint("</> screen  TAB field  ^/v change  ESC quit", "A = send it, then read the badge (transmits)");
        break;
    case FL_DEBIT:
        draw_debit();
        fl_ui_hint("</> screen  TAB digit  ^/v change  ESC quit", "A = debit the badge in view (transmits)");
        break;
    case FL_BADGE:
        draw_badge();
        if (S.act == ACT_BADGE)
            fl_ui_hint("B = stop", "answering the machine (replies only)");
        else
            fl_ui_hint("</> screen  TAB field  ^/v change  ESC quit", "A = answer as that badge (transmits replies)");
        break;
    case FL_VENDO:
        draw_vendo();
        fl_ui_hint("</> screen  TAB field  ^/v change  ESC quit", "A = scan or sell (transmits)");
        break;
    default:
        draw_danger();
        fl_ui_hint("</> screen  ^/v change  ESC quit", "A = open the confirmation (sends nothing)");
        break;
    }
}

static const uint8_t *vendo_key_for(void *user, uint16_t badge_id)
{
    return fl_key_for(user, badge_id);
}

void fl_screens_init(void)
{
    memset(&S, 0, sizeof S);
    S.farm_last = 0x2FE;
    S.farm_reps = 2;
    S.ping_status = 1;
    S.flag_amount = 10;
    S.badge_id = 0x1B5;
    S.badge_seen = 100;
    S.vendo_item = 3;
    cc53_vendo_init(&S.vendo, &fl_io, vendo_key_for, NULL);
    S.vendo.timeout_ms = FL_REPLY_WAIT_MS;
    S.vendo.on_dispense = on_dispense;
}
