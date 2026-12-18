/* fl_ui.c - the 320 x 240 screen as a title, seven body lines and two hint lines; and the keys.
 *
 * Callers say what each line should read; fl_ui_flush redraws only the lines that changed.
 */
#include <string.h>

#include "badge.h"
#include "fl.h"

#define BACKGROUND BADGE_RGB(9, 9, 9)
#define FOREGROUND BADGE_RGB(230, 233, 235)
#define MUTED      BADGE_RGB(150, 150, 150)
#define ACCENT     BADGE_RGB(237, 37, 45)

#define MARGIN      10
#define TITLE_Y     4
#define TITLE_H     36
#define BOX         8
#define BOX_PITCH   12
#define BOX_Y       8
#define TX_Y        21
#define BODY_Y      44
#define SLOT_H      22
#define HINT_Y      202
#define HINT_H      18
#define REPEAT_FIRST_MS 400u
#define REPEAT_NEXT_MS  80u
#define NO_CURSOR   0xFFu

typedef struct {
    char    text[FL_LINE_CAP];
    uint8_t font;
    uint8_t cur_col, cur_len;               /* cur_col NO_CURSOR: none */
    uint16_t bar;                           /* 0: no bar; else 1 + filled pixels */
} ui_line;

static struct {
    ui_line  want[FL_SLOTS], shown[FL_SLOTS];
    char     title[16], title_shown[16];
    uint8_t  index, count, index_shown;
    char     hint[2][FL_LINE_CAP], hint_shown[2][FL_LINE_CAP];
    uint32_t tx_shown;
    uint8_t  fresh;                         /* 1: nothing on the screen is known, draw all */
    int      rep_key, rep_code;
    uint32_t rep_next;
} ui;

static int same(const char *a, const char *b)
{
    return strcmp(a, b) == 0;
}

/* ------------------------------------------------------------------------------------------- keys */
static int key_of(int code)
{
    switch (code) {
    case BADGE_KEY_LEFT:  return FL_K_LEFT;
    case BADGE_KEY_RIGHT: return FL_K_RIGHT;
    case BADGE_KEY_UP:    return FL_K_UP;
    case BADGE_KEY_DOWN:  return FL_K_DOWN;
    case BADGE_KEY_TAB:   return FL_K_TAB;
    case BADGE_KEY_A:     return FL_K_A;
    case BADGE_KEY_B:     return FL_K_B;
    case BADGE_KEY_ESC:   return FL_K_ESC;
    case BADGE_KEY_OK:    return FL_K_OK;
    default:              return FL_K_OTHER;
    }
}

int fl_ui_key(void)
{
    int code = badge_key_pressed();
    uint32_t now = badge_millis();
    if (code != BADGE_NO_KEY) {
        int k = key_of(code);
        fl_stir((uint32_t)code);
        ui.rep_key = 0;
        if (k == FL_K_UP || k == FL_K_DOWN) {
            ui.rep_key = k;
            ui.rep_code = code;
            ui.rep_next = now + REPEAT_FIRST_MS;
        }
        return k;
    }
    if (ui.rep_key) {
        if (!badge_key_held(ui.rep_code)) {
            ui.rep_key = 0;
        } else if ((int32_t)(now - ui.rep_next) >= 0) {
            ui.rep_next = now + REPEAT_NEXT_MS;
            return ui.rep_key;
        }
    }
    return FL_K_NONE;
}

int fl_ui_ok_held(void)
{
    return badge_key_held(BADGE_KEY_OK) ? 1 : 0;
}

int fl_ui_a_held(void)
{
    return badge_key_held(BADGE_KEY_A) ? 1 : 0;
}

/* ------------------------------------------------------------------------------------------- what to show */
void fl_ui_title(const char *name, unsigned index, unsigned count)
{
    fl_copy(ui.title, sizeof ui.title, name);
    ui.index = (uint8_t)index;
    ui.count = (uint8_t)count;
}

void fl_ui_line(unsigned slot, int font, const char *text)
{
    if (slot >= FL_SLOTS)
        return;
    fl_copy(ui.want[slot].text, sizeof ui.want[slot].text, text);
    ui.want[slot].font = (uint8_t)font;
    ui.want[slot].bar = 0;
}

void fl_ui_cursor(unsigned slot, unsigned col, unsigned len)
{
    fl_ui_no_cursor();
    if (slot >= FL_SLOTS)
        return;
    ui.want[slot].cur_col = (uint8_t)col;
    ui.want[slot].cur_len = (uint8_t)len;
}

void fl_ui_no_cursor(void)
{
    unsigned i;
    for (i = 0; i < FL_SLOTS; i++)
        ui.want[i].cur_col = NO_CURSOR;
}

void fl_ui_bar(unsigned slot, uint32_t part, uint32_t whole)
{
    uint32_t width = (uint32_t)badge_screen_width() - 2u * MARGIN;
    if (slot >= FL_SLOTS)
        return;
    if (whole == 0)
        whole = 1;
    if (part > whole)
        part = whole;
    ui.want[slot].text[0] = 0;
    ui.want[slot].bar = (uint16_t)(1u + part * width / whole);
}

void fl_ui_hint(const char *line1, const char *line2)
{
    fl_copy(ui.hint[0], sizeof ui.hint[0], line1);
    fl_copy(ui.hint[1], sizeof ui.hint[1], line2);
}

void fl_ui_reset(void)
{
    ui.fresh = 1;
}

/* ------------------------------------------------------------------------------------------- drawing */
static void draw_header(void)
{
    int w = badge_screen_width();
    unsigned i;
    int x0 = w - MARGIN - (int)ui.count * BOX_PITCH + (BOX_PITCH - BOX);
    badge_fill_rect(0, 0, w, TITLE_H + 4, BACKGROUND);
    badge_draw_text(MARGIN, TITLE_Y, ui.title, FOREGROUND, BADGE_TEXT_TITLE);
    for (i = 0; i < ui.count; i++)
        badge_fill_rect(x0 + (int)i * BOX_PITCH, BOX_Y, BOX, BOX, i == ui.index ? ACCENT : MUTED);
    ui.tx_shown = 0;
}

static void draw_tx(void)
{
    char text[16];
    fl_sb s;
    int w = badge_screen_width();
    int x0 = w - MARGIN - (int)ui.count * BOX_PITCH + (BOX_PITCH - BOX);
    fl_sb_init(&s, text, sizeof text);
    fl_sb_str(&s, "TX ");
    fl_sb_dec(&s, (int32_t)fl_l.tx_frames);
    badge_fill_rect(x0, TX_Y, w - x0, 18, BACKGROUND);
    badge_draw_text(x0, TX_Y, text, ACCENT, BADGE_TEXT_SMALL);
}

static void draw_slot(unsigned slot)
{
    const ui_line *l = &ui.want[slot];
    int w = badge_screen_width(), y = BODY_Y + (int)slot * SLOT_H;
    int small = (l->font & 15) == FL_FONT_SMALL;
    int cw = small ? 7 : 10, ch = small ? 17 : 22;
    badge_fill_rect(0, y, w, SLOT_H, BACKGROUND);
    if (l->bar) {
        badge_fill_rect(MARGIN, y + 6, w - 2 * MARGIN, 10, MUTED);
        badge_fill_rect(MARGIN, y + 6, (int)l->bar - 1, 10, ACCENT);
        return;
    }
    if (l->text[0])
        badge_draw_text(MARGIN, y, l->text, FOREGROUND, small ? BADGE_TEXT_SMALL : BADGE_TEXT_BODY);
    if (l->cur_col != NO_CURSOR)
        badge_fill_rect(MARGIN + l->cur_col * cw, y + ch - 2, l->cur_len * cw, 2, ACCENT);
}

void fl_ui_flush(void)
{
    unsigned i;
    if (ui.fresh) {
        badge_clear(BACKGROUND);
        memset(ui.shown, 0, sizeof ui.shown);
        for (i = 0; i < FL_SLOTS; i++)
            ui.shown[i].cur_col = NO_CURSOR;
        ui.title_shown[0] = 0;
        ui.hint_shown[0][0] = ui.hint_shown[1][0] = 0;
        ui.index_shown = 0xFF;
    }
    if (!same(ui.title, ui.title_shown) || ui.index != ui.index_shown) {
        draw_header();
        fl_copy(ui.title_shown, sizeof ui.title_shown, ui.title);
        ui.index_shown = ui.index;
    }
    if (fl_l.tx_frames != ui.tx_shown) {    /* appears with the first frame sent and counts from then on */
        draw_tx();
        ui.tx_shown = fl_l.tx_frames;
    }
    for (i = 0; i < FL_SLOTS; i++) {
        const ui_line *a = &ui.want[i], *b = &ui.shown[i];
        if (ui.fresh ? (a->text[0] || a->bar || a->cur_col != NO_CURSOR)
                     : (!same(a->text, b->text) || a->font != b->font || a->cur_col != b->cur_col
                        || a->cur_len != b->cur_len || a->bar != b->bar)) {
            draw_slot(i);
            ui.shown[i] = *a;
        }
    }
    for (i = 0; i < 2; i++)
        if (!same(ui.hint[i], ui.hint_shown[i])) {
            int y = HINT_Y + (int)i * HINT_H;
            badge_fill_rect(0, y, badge_screen_width(), HINT_H, BACKGROUND);
            badge_draw_text(MARGIN, y, ui.hint[i], MUTED, BADGE_TEXT_SMALL);
            fl_copy(ui.hint_shown[i], sizeof ui.hint_shown[i], ui.hint[i]);
        }
    ui.fresh = 0;
}

void fl_ui_init(void)
{
    unsigned i;
    memset(&ui, 0, sizeof ui);
    for (i = 0; i < FL_SLOTS; i++)
        ui.want[i].cur_col = NO_CURSOR;
    ui.fresh = 1;
}
