/* fl.h - flamingo tool for the Tengucon 3.0 badge: shared declarations.
 *
 * A badge program (loadable ELF) that turns the badge into a tool for the Cyphercon 5.3 (2022) "flamingo"
 * badge and its vending machine. Protocol: cyphercon53.c (portable/c). Hardware: badge.h and badge_ir.h only.
 *
 * Rules this program keeps:
 *   - nothing is transmitted at start-up; the A key is the only control that makes it transmit;
 *   - every byte for the LED goes through fl_tx (fl_link.c), which is shut unless an action is running,
 *     passes single valid frames only, and passes a type DE or type 0A frame only against a one-shot permit
 *     that only the three-second hold on the DANGER confirmation screen grants.
 *
 * It uses no C library beyond memcpy, memset, strcmp and strlen (which the badge's loader exports) and the
 * memmove and memcmp in fl_libc.c: no malloc, no stdio, no 64-bit arithmetic.
 */
#ifndef FL_H
#define FL_H

#include <stddef.h>
#include <stdint.h>

#include "cyphercon53.h"

/* ------------------------------------------------------------------------------------------- text */
typedef struct {
    char  *p;
    size_t cap, len;                        /* cap counts the terminating zero */
} fl_sb;

void fl_sb_init(fl_sb *s, char *buf, size_t cap);
void fl_sb_str(fl_sb *s, const char *text);
void fl_sb_chr(fl_sb *s, char c);
void fl_sb_hex(fl_sb *s, uint32_t value, unsigned digits);
void fl_sb_dec(fl_sb *s, int32_t value);
void fl_sb_decw(fl_sb *s, int32_t value, unsigned width);       /* right-aligned in width columns */
void fl_sb_dec0(fl_sb *s, uint32_t value, unsigned digits);     /* zero-padded */
void fl_sb_bytes(fl_sb *s, const uint8_t *data, size_t len);    /* lower-case hex, no spaces */
void fl_copy(char *dst, size_t cap, const char *src);

/* ------------------------------------------------------------------------------------------- link */
#define FL_REPLY_WAIT_MS   1500u            /* how long a dump or a confirmation may take to arrive */
#define FL_READ_TRIES      2u
#define FL_LOG_FRAMES      16u              /* frames the SNIFF screen remembers */
#define FL_ECHO_WINDOW_MS  300u

typedef struct {                            /* one frame heard, as SNIFF lists it */
    uint32_t n;                             /* running number, from 1 */
    uint8_t  type, status;
    uint16_t id;
    uint8_t  data_len;                      /* bytes kept in data: 0 for a dump */
    uint8_t  data[CC53_BLOCK_LEN];
    uint16_t seen, spent, once;             /* dumps only */
    uint8_t  flags;
} fl_heard;

typedef struct {                            /* a spend request followed by its confirmation, as heard */
    uint8_t  have;
    uint16_t id;
    uint8_t  have_once;
    uint16_t once;                          /* from that badge's last dump, if one was heard */
    uint8_t  t3[CC53_FRAME_MIN + CC53_BLOCK_LEN];
    uint8_t  t4[CC53_FRAME_MIN + CC53_BLOCK_LEN];
} fl_pair;

typedef struct {                            /* a badge as its dump shows it */
    uint16_t  id;
    uint8_t   status;
    uint16_t  seen;
    int32_t   credits;                      /* seen - spent, as the 2022 server computes it */
    cc53_dump d;
} fl_info;

typedef struct {
    /* the gate */
    uint8_t  tx_open;                       /* 1 only while an action started with the A key is running */
    uint8_t  permit;                        /* a destructive frame type allowed once (0 = none) */
    uint32_t tx_frames;                     /* frames transmitted since the program started */
    uint32_t tx_refused;                    /* frames the gate turned away (always 0 unless there is a bug) */
    uint32_t tx_dumps, tx_confirms;         /* of those, type 02 and type 04 frames (the BADGE screen counts them) */
    /* our own echo */
    uint8_t  echo[CC53_FRAME_MAX];
    uint16_t echo_len;
    uint32_t echo_until;
    /* what was heard */
    cc53_parser sniff;                      /* every received byte goes through this one */
    cc53_parser reply;                      /* the action in progress looks for its answer here */
    fl_heard log[FL_LOG_FRAMES];
    uint32_t heard;                         /* frames heard since the program started (echoes excluded) */
    uint32_t pairs;
    fl_pair  pair;                          /* the newest pair */
    uint8_t  t3[CC53_FRAME_MIN + CC53_BLOCK_LEN];
    uint8_t  have_t3;
    uint16_t once_id[4], once_val[4];       /* once of the last dumps heard, by id */
    uint8_t  once_n;
    uint8_t  link_error;                    /* badge_ir_recv or badge_ir_send reported an error */
    uint32_t rng;
} fl_link;

extern fl_link fl_l;
extern const cc53_io fl_io;                 /* the core's callbacks: fl_rx, fl_tx, badge_millis, fl_random */

void   fl_link_init(void);
/* The only way out: 1 if the frame was transmitted, 0 if the gate refused it. */
int    fl_tx(const uint8_t *raw, size_t len);
int    fl_tx_build(uint8_t status, uint8_t type, uint16_t sender, const uint8_t *data, size_t data_len);
/* The only way in: reads what arrived (waiting up to timeout_ms for the first byte) and notes every frame. */
size_t fl_rx(uint8_t *buf, size_t cap, uint32_t timeout_ms);
void   fl_listen(void);                     /* fl_rx without waiting, result dropped: keeps SNIFF up to date */
void   fl_random(void *ctx, uint8_t *out, size_t n);
void   fl_stir(uint32_t v);
/* Wait up to timeout_ms for a frame of this type (from this id, or from anyone if from is 0xFFFF).
 * The frame is copied to out (room for CC53_FRAME_MAX). Returns its length, 0 if none came. */
size_t fl_wait_frame(uint8_t type, uint16_t from, uint8_t *out, uint32_t timeout_ms);
/* Dump request from id 02FF, twice at most. 1 and *b filled, or 0 if no badge answered. */
int    fl_read_badge(fl_info *b);
const uint8_t *fl_key_for(void *user, uint16_t badge_id);       /* 10 key bytes, or NULL */
const fl_heard *fl_heard_at(uint32_t back);                     /* 0 = newest; NULL if there is none */

/* ------------------------------------------------------------------------------------------- ui */
#define FL_SLOTS      7                     /* body lines */
#define FL_LINE_CAP   48
#define FL_FONT_SMALL 0                     /* 7 x 17: 42 columns */
#define FL_FONT_BODY  1                     /* 10 x 22: 30 columns */

enum { FL_K_NONE = 0, FL_K_LEFT, FL_K_RIGHT, FL_K_UP, FL_K_DOWN, FL_K_TAB, FL_K_A, FL_K_B, FL_K_ESC, FL_K_OK,
       FL_K_OTHER };

void fl_ui_init(void);
int  fl_ui_key(void);                       /* next key event (FL_K_*), with auto-repeat for UP and DOWN */
int  fl_ui_ok_held(void);
int  fl_ui_a_held(void);
void fl_ui_title(const char *name, unsigned index, unsigned count);
void fl_ui_line(unsigned slot, int font, const char *text);
void fl_ui_cursor(unsigned slot, unsigned col, unsigned len);   /* underline len characters of one body line */
void fl_ui_no_cursor(void);
void fl_ui_hint(const char *line1, const char *line2);
void fl_ui_bar(unsigned slot, uint32_t part, uint32_t whole);   /* progress bar in a body slot */
void fl_ui_flush(void);                     /* draw what changed */
void fl_ui_reset(void);                     /* forget what is on the screen: the next flush draws everything */

/* ------------------------------------------------------------------------------------------- screens */
enum { FL_SNIFF = 0, FL_READ, FL_FARM, FL_PING, FL_FLAGS, FL_DEBIT, FL_BADGE, FL_VENDO, FL_DANGER, FL_SCREENS };

void fl_screens_init(void);
void fl_screens_key(int key);               /* one key event */
void fl_screens_step(void);                 /* once per main-loop turn: FARM, BADGE and the DANGER hold */
void fl_screens_draw(void);
int  fl_screens_quit(void);                 /* 1 once ESC was pressed with nothing running */
int  fl_screens_busy(void);                 /* 1 while FARM or BADGE is running: the main loop then turns faster */

#endif /* FL_H */
