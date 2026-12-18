/* cyphercon53.h - Cyphercon 5.3 (2022) badge / vending-machine protocol core, C99.
 *
 * A port of ../cyphercon53.py. Byte-level reference: ../../PROTOCOL.md. Contract: ../../vectors/protocol_vectors.json.
 *
 *   - no malloc, no stdio, no globals: every piece of state lives in a struct that you own;
 *   - nothing here touches hardware or sleeps. You pass a cc53_io with read / write / clock / random callbacks;
 *   - nothing here transmits on its own. Bytes leave only as the reply to a received frame (badge, evil badge)
 *     or because you called a vendo function.
 *
 * On air a frame is plain UART: 3000 baud, 8N1, LSB first, on a ~38 kHz carrier, carrier ON = logic 0.
 * The output pin of a demodulating IR receiver is therefore an ordinary idle-high UART line at 3000 baud.
 *
 * TWO FRAMES DAMAGE REAL 2022 BADGES. Keep them behind a separate, deliberate confirmation in your app:
 *   type 0xDE (cc53_reset_frame)  a broadcast: factory-resets every badge that can see your LED;
 *   type 0x0A (CC53_T_UBER)       the second one a badge receives hangs it until its battery is pulled.
 * cc53_is_destructive() names them so that a transmit routine can refuse them unless armed.
 */
#ifndef CYPHERCON53_H
#define CYPHERCON53_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------------------------------- constants */
#define CC53_FRAME_MIN   11                 /* "Smash?" status type idH idL checksum                      */
#define CC53_DUMP_LEN    134                /* data bytes of a type-02 frame                              */
#define CC53_FRAME_MAX   (CC53_FRAME_MIN + CC53_DUMP_LEN)   /* 145: every frame buffer below is this big  */
#define CC53_BLOCK_LEN   10                 /* cipher block, also the key length                          */
#define CC53_BITMAP_LEN  96                 /* seen bitmap: id n is bit (n & 7) of byte (n >> 3)          */
#define CC53_BIT_US      333u               /* one bit at 3000 baud, in microseconds                      */
#define CC53_PULSES_MAX(nbytes) ((nbytes) * 10u)            /* most durations cc53_to_pulses can produce  */

#define CC53_VENDO_ID        0x02FF
#define CC53_START_BUTTON_ID 0x02FE
#define CC53_RESET_ID        0xADBE

enum {                                      /* frame types                              data bytes */
    CC53_T_PING = 0x00,                     /* social ping                                   0     */
    CC53_T_DUMP_REQ = 0x01,                 /* vendo: send me your state                     0     */
    CC53_T_DUMP = 0x02,                     /* badge: state dump                           134     */
    CC53_T_SPEND = 0x03,                    /* vendo: encrypted spend request               10     */
    CC53_T_CONFIRM = 0x04,                  /* badge: encrypted spend confirmation          10     */
    CC53_T_HYRON = 0x05,                    /*                                               2     */
    CC53_T_QUEST_START = 0x06,              /*                                               2     */
    CC53_T_FOOD_REQ = 0x07,                 /*                                               3     */
    CC53_T_FOOD_OK = 0x08,                  /*                                               1     */
    CC53_T_CLEAR_EGG = 0x09,                /*                                               4     */
    CC53_T_UBER = 0x0A,                     /* DESTRUCTIVE when sent twice, see above        2     */
    CC53_T_QUEST_DONE = 0x0B,               /*                                               2     */
    CC53_T_MINE = 0x0C,                     /*                                               0     */
    CC53_T_RESET = 0xDE                     /* DESTRUCTIVE broadcast, see above              4     */
};

enum { CC53_ST_CON_START = 0x01, CC53_ST_SICK = 0x02 };                       /* frame status byte */
enum { CC53_F_CON_START = 1, CC53_F_PINK_EYE = 2, CC53_F_CURED = 4, CC53_F_EGG = 8,   /* dump flags */
       CC53_F_QUEST_START = 16, CC53_F_QUEST_DONE = 32, CC53_F_UBER = 64, CC53_F_DEAD = 128 };
enum { CC53_MODE_DEAD = 0, CC53_MODE_SLEEP = 1, CC53_MODE_ACTIVE = 2, CC53_MODE_HYPER = 3 };

/* ------------------------------------------------------------------------------------------- frames */
typedef struct {
    uint8_t  status;
    uint8_t  type;
    uint16_t sender_id;
    uint16_t data_len;
    const uint8_t *data;                    /* points into the buffer given to cc53_parse */
} cc53_frame;

/* Data bytes that follow status/type/id for this type, or -1 if the type does not exist. */
int cc53_data_len(uint8_t type);

/* 1 for the two types that damage real badges (0x0A, 0xDE), else 0. */
int cc53_is_destructive(uint8_t type);

/* Write one complete frame, checksum included, to out (11 + data_len bytes; CC53_FRAME_MAX always fits).
 * Returns its length, or 0 if data_len > CC53_DUMP_LEN. The length is not checked against the type.
 * data may be NULL if data_len is 0, and may already sit at out + 10. */
size_t cc53_build(uint8_t *out, uint8_t status, uint8_t type, uint16_t sender_id,
                  const uint8_t *data, size_t data_len);

/* Check one complete frame (header, type, exact length, checksum). Returns 1 and fills *f, or 0. */
int cc53_parse(const uint8_t *raw, size_t len, cc53_frame *f);

/* The 15-byte factory-reset frame. DESTRUCTIVE broadcast: see the top of this file. Returns 15. */
size_t cc53_reset_frame(uint8_t *out);

/* Byte stream -> frames. Push what the UART gave you, then pull frames until there are none.
 * Frames with an unknown type or a wrong checksum are skipped; the search resumes one byte later. */
#define CC53_PARSER_BUF (2 * CC53_FRAME_MAX)
typedef struct {
    uint16_t len;
    uint8_t  buf[CC53_PARSER_BUF];
} cc53_parser;

void   cc53_parser_init(cc53_parser *p);
/* Returns how many of the len bytes were taken. Fewer than len only when the buffer is full: pull, then push the rest.
 * After cc53_parser_next has returned 0 there is always room for at least CC53_FRAME_MAX bytes. */
size_t cc53_parser_push(cc53_parser *p, const uint8_t *data, size_t len);
/* Copy the next complete frame to out (room for CC53_FRAME_MAX; NULL to discard it). Returns its length, 0 if none. */
size_t cc53_parser_next(cc53_parser *p, uint8_t *out);

/* ------------------------------------------------------------------------------------------- IR timing */
/* For transmitters and receivers that work in on/off durations (RMT, pulse capture, raw IR files).
 * A list starts with a mark (carrier on) and alternates mark, space, mark, ... in microseconds.
 * Both return the number of items produced and store at most cap of them, so a result > cap means "too small".
 * bit_us is CC53_BIT_US unless you know better. */
/* The list ends with a mark: the final stop bit is just the idle line. No bytes give no pulses. */
size_t cc53_to_pulses(const uint8_t *data, size_t len, uint32_t bit_us, uint32_t *out, size_t cap);
/* Durations are rounded to the nearest whole bit; bytes with a bad stop bit are dropped; any idle gap may be
 * given at its true length (it is not looped over bit by bit). At most (count + 1) / 2 bytes come out. */
size_t cc53_from_pulses(const uint32_t *durations, size_t count, uint32_t bit_us, uint8_t *out, size_t cap);

/* ------------------------------------------------------------------------------------------- cipher */
/* Speck round function on two 40-bit words, 80-bit key, 26 rounds. in and out may be the same buffer. */
void cc53_encrypt(const uint8_t key[CC53_BLOCK_LEN], const uint8_t in[CC53_BLOCK_LEN], uint8_t out[CC53_BLOCK_LEN]);
void cc53_decrypt(const uint8_t key[CC53_BLOCK_LEN], const uint8_t in[CC53_BLOCK_LEN], uint8_t out[CC53_BLOCK_LEN]);

/* ------------------------------------------------------------------------------------------- dump */
typedef struct {                            /* the 134 data bytes of a type-02 frame, decoded */
    uint8_t  flags;                         /* CC53_F_* */
    uint16_t spent;
    uint16_t sick_from, egg_from;
    uint32_t clicks, sleep_time, active_time, hyper_time, prego_time;    /* 24 bits each on the wire */
    uint16_t died, ate, pooped, knocked_up;
    uint16_t quest_id;
    uint8_t  bitmap[CC53_BITMAP_LEN];
    uint8_t  food, poop;
    uint16_t state;                         /* mode << 8 | control byte */
    uint16_t once;
} cc53_dump;

void     cc53_unpack_dump(const uint8_t data[CC53_DUMP_LEN], cc53_dump *d);
void     cc53_pack_dump(const cc53_dump *d, uint8_t data[CC53_DUMP_LEN]);
unsigned cc53_seen_count(const uint8_t *bitmap, size_t len);            /* number of 1 bits */
void     cc53_bitmap_first(uint8_t bitmap[CC53_BITMAP_LEN], unsigned n); /* ids 0..n-1 set, rest clear (n <= 768) */
/* What the 2022 vending server computes from a dump: seen ids minus spent, signed (-65535..768). */
int32_t  cc53_server_credits(const cc53_dump *d);

/* The two 10-byte plaintexts of the spend handshake (last byte makes the byte sum 0). */
void cc53_request_plain(uint8_t out[CC53_BLOCK_LEN], uint16_t badge_id, uint16_t once, uint16_t credits,
                        const uint8_t vendo_once[3]);
void cc53_confirm_plain(uint8_t out[CC53_BLOCK_LEN], uint16_t badge_id, const uint8_t vendo_once[3],
                        uint16_t credits, uint16_t not_once);
/* The 2022 server's price serialisation, bug included: the first four hex digits of the price.
 * Every price up to 65535 is unchanged; 65536 becomes 0x1000. */
uint16_t cc53_price_to_request(uint32_t price);

/* One line of the key file ("decimal_id,20 hex digits"; whitespace ignored; '#' starts a comment line).
 * Returns 1 and fills id/key, 0 for a blank or comment line, -1 for anything else. */
int cc53_parse_key_line(const char *line, size_t len, uint16_t *id, uint8_t key[CC53_BLOCK_LEN]);

/* ------------------------------------------------------------------------------------------- callbacks */
/* Fill out[0..n) with random bytes. */
typedef void (*cc53_random_fn)(void *ctx, uint8_t *out, size_t n);

typedef struct {
    /* Put up to cap received bytes in buf and return how many (0 = none). It may wait up to timeout_ms for the
     * first byte, or return at once: the core keeps time with now_ms only (the blocking vendo calls then spin
     * instead of sleeping, and still end on time). Filter nothing: the core drops its own echo. */
    size_t   (*read)(void *ctx, uint8_t *buf, size_t cap, uint32_t timeout_ms);
    /* Transmit these bytes (always one whole frame per call). */
    void     (*write)(void *ctx, const uint8_t *data, size_t len);
    /* A millisecond clock. It may wrap. */
    uint32_t (*now_ms)(void *ctx);
    /* Only the vendo uses this one (3 bytes per purchase). */
    cc53_random_fn random;
    void *ctx;                              /* passed to all four */
} cc53_io;

/* ------------------------------------------------------------------------------------------- badge */
/* A badge that follows the rules of the 2022 firmware as seen from the IR side. Ids are 0..0x2FF.
 * Time is not simulated: call cc53_badge_button on a press (a real badge then stays awake 15 minutes),
 * cc53_badge_sleep when that time is up, cc53_badge_power_cycle for a reboot. Fields may be read freely, and
 * written to model what time does on a real badge (food, poop, death). */
typedef struct {
    uint16_t id;
    uint8_t  key[CC53_BLOCK_LEN];
    uint8_t  flags;                         /* persistent state, as a dump shows it */
    uint16_t spent, sick_from, egg_from, quest_id;
    uint32_t clicks;
    uint16_t died, ate, pooped, knocked_up;
    uint8_t  bitmap[CC53_BITMAP_LEN];
    uint32_t lfsr;                          /* volatile state from here on */
    uint16_t once;                          /* 0 until the first dump */
    uint16_t hyron;
    uint8_t  hyron_set;
    uint8_t  food, poop;
    uint16_t count;                         /* the firmware's running seen count: recomputed at power-up only */
    uint8_t  mode;                          /* CC53_MODE_* */
    uint8_t  nap;
    uint8_t  hung;                          /* 1 after a second type-0A frame: deaf until power-cycled */
} cc53_badge;

void    cc53_badge_init(cc53_badge *b, uint16_t id, const uint8_t key[CC53_BLOCK_LEN], int con_started, int awake);
void    cc53_badge_power_cycle(cc53_badge *b);
/* A button press: wakes the badge and writes the ping it sends to out. Returns the ping's length (11),
 * or 0 if the badge is dead or the con has not started. Transmitting the ping is up to you. */
size_t  cc53_badge_button(cc53_badge *b, uint8_t *out);
void    cc53_badge_sleep(cc53_badge *b);
/* Build a type-02 frame in out (room for CC53_FRAME_MAX). Every dump draws a new once. Returns 145. */
size_t  cc53_badge_dump(cc53_badge *b, uint8_t *out);
int32_t cc53_badge_available(const cc53_badge *b);                      /* count - spent */
/* Feed one raw frame. If the badge answers, the reply frame is written to out (room for CC53_FRAME_MAX)
 * and its length returned; otherwise 0. A badge never sends more than one frame per frame received.
 * out may be the buffer raw is in. */
size_t  cc53_badge_on_frame(cc53_badge *b, const uint8_t *raw, size_t len, uint8_t *out);

/* ------------------------------------------------------------------------------------------- evil badge */
/* Not a badge: answers the vending machine with whatever numbers suit it and a correct handshake.
 *   plan 0 "plain"      show 768 credits; after paying R show 768 - R.
 *   plan 1 "red-65536"  show 768; if asked for 0x1000 (how the server writes 65536), then show 767 seen and
 *                       spent 0xFFFF, i.e. 768 - 65536.
 *   plan 2 "wrap"       show 0 seen and spent 1 (65535 to a server with 16-bit credits); after paying R show 1 + R. */
#define CC53_EVIL_PLANS 3
typedef struct {
    uint16_t id;
    uint8_t  key[CC53_BLOCK_LEN];
    uint8_t  flags;                         /* reported in dumps */
    uint8_t  plan;
    uint16_t once;
    uint16_t seen, spent;                   /* what the next dump will claim */
    uint16_t last_request;                  /* credits asked for by the last accepted spend request */
    uint32_t n_requests;                    /* how many spend requests were accepted */
    cc53_random_fn random;                  /* 2 bytes per dump */
    void *random_ctx;
} cc53_evil;

void        cc53_evil_init(cc53_evil *e, uint16_t id, const uint8_t key[CC53_BLOCK_LEN], unsigned plan, uint8_t flags,
                           cc53_random_fn random, void *random_ctx);
void        cc53_evil_set_plan(cc53_evil *e, unsigned plan);            /* plan % 3; resets seen/spent */
const char *cc53_evil_next_plan(cc53_evil *e);                          /* advance and return the new plan's name */
const char *cc53_evil_plan_name(unsigned plan);
size_t      cc53_evil_on_frame(cc53_evil *e, const uint8_t *raw, size_t len, uint8_t *out);   /* as cc53_badge_on_frame */

/* ------------------------------------------------------------------------------------------- serve */
/* Run a badge or an evil badge on a transport, one step at a time. A real badge waits about 25 ms before it
 * answers (CC53_REPLY_DELAY_MS): the step function never sleeps, it holds the reply until the clock says so. */
#define CC53_REPLY_DELAY_MS 25u
typedef struct {
    uint32_t answered;                      /* frames transmitted so far */
    /* private */
    cc53_parser parser;
    void    *dev;
    uint8_t  is_evil;
    uint16_t reply_len;
    uint32_t reply_at, reply_delay_ms;
    uint8_t  reply[CC53_FRAME_MAX];
} cc53_server;

void cc53_serve_badge(cc53_server *s, cc53_badge *b, uint32_t reply_delay_ms);
void cc53_serve_evil(cc53_server *s, cc53_evil *e, uint32_t reply_delay_ms);
/* One step: calls io->read once (timeout at most read_timeout_ms, shorter while a reply is waiting to go out),
 * handles the frames that completed, calls io->write for each reply that is due. While a reply is held back the
 * frames behind it wait their turn. Returns the number of frames written by this call. Call it in your main
 * loop; it is listen-only until a frame arrives that the device answers. */
unsigned cc53_serve_step(cc53_server *s, const cc53_io *io, uint32_t read_timeout_ms);

/* ------------------------------------------------------------------------------------------- vendo */
typedef struct {
    const char *code;                       /* keypad code, without the enter key */
    int32_t price;
    int8_t  row, col;
} cc53_item;

/* The table in force at the end of the 2022 event. Item numbers are 1-based: item i is cc53_items[i - 1].
 * Two numbers have a meaning of their own: 30 needs the quest-done flag, 34..38 are service codes. */
#define CC53_N_ITEMS 38
extern const cc53_item cc53_items[CC53_N_ITEMS];

typedef enum {
    CC53_BUSY = -1,                         /* cc53_vendo_poll: not finished, call again */
    CC53_IDLE = 0,                          /* nothing has been started */
    CC53_SCAN_OK, CC53_SCAN_NONE,           /* scan: a badge answered / nothing answered */
    CC53_INVALID,                           /* buy: code not in the table */
    CC53_NO_BADGE,                          /*      no successful scan to sell to */
    CC53_QUEST_NOT_DONE,                    /*      item 30 without the quest-done flag */
    CC53_SPECIAL,                           /*      a service code (34..38): nothing is sold */
    CC53_INSUFFICIENT,                      /*      refused before anything was sent */
    CC53_CRASHED,                           /*      no key for this id: the 2022 script ends here (quirks on) */
    CC53_NO_REPLY,                          /*      spend request sent, no confirmation in time */
    CC53_BAD_CONFIRM,                       /*      confirmation rejected: see cc53_sale.why */
    CC53_RESCAN_FAILED,                     /*      confirmation fine, badge gone at the rescan */
    CC53_NOT_REDUCED,                       /*      confirmation fine, balance did not move as required */
    CC53_VENDED                             /*      sold: on_dispense has been called */
} cc53_result;

typedef enum { CC53_WHY_NONE = 0, CC53_WHY_CHECKSUM, CC53_WHY_ID, CC53_WHY_VENDO_ONCE, CC53_WHY_CREDITS,
               CC53_WHY_ONCE_UNCHANGED } cc53_why;
typedef enum { CC53_RESCAN_CREDITS = 0,     /* balance must have fallen by the table price     (2022 server)   */
               CC53_RESCAN_SPENT,           /* spent must have risen by the amount requested   (design notes)  */
               CC53_RESCAN_NONE             /* a valid confirmation is enough                  (designer's tool) */
} cc53_rescan;

const char *cc53_result_name(int result);   /* "vended", "insufficient", ... (the Python core's strings) */
const char *cc53_why_name(int why);         /* "checksum", "id", "vendo once", "credits", "once unchanged" */

typedef struct {                            /* the last successful scan */
    uint16_t  id;
    uint8_t   status;
    uint16_t  seen;                         /* bits set in the bitmap */
    int32_t   credits;                      /* seen - spent, after credits_bits */
    cc53_dump dump;
} cc53_scan;

typedef struct {                            /* the last cc53_vendo_buy */
    int8_t   result;                        /* cc53_result */
    uint8_t  why;                           /* cc53_why, with CC53_BAD_CONFIRM */
    uint16_t item;                          /* item number, 0 with CC53_INVALID */
    int8_t   row, col;
    int32_t  price;
    uint8_t  sent;                          /* 1 once the spend request has been transmitted */
    uint16_t requested;                     /* the amount in that request */
    int32_t  credits_before, credits_after; /* with CC53_NOT_REDUCED */
    uint16_t sold_to;                       /* with CC53_VENDED: the id that answered the rescan */
} cc53_sale;

#define CC53_SCAN_TRIES 10
#define CC53_VENDO_TIMEOUT_MS 3000u

/* The vending machine's side. With the values cc53_vendo_init sets it makes the same decisions as the 2022
 * Vendo_server.pl, quirks included. Each option changes one rule (../../RED_BADGE.md says why you might). */
typedef struct {
    /* ---- options: change them between operations */
    const cc53_io   *io;
    const cc53_item *items;                 /* your own table, numbered from 1; if a code appears twice the last wins */
    uint16_t n_items;
    uint8_t  gate;                          /* 1: compare the price with the dump's credits before asking (default) */
    uint8_t  rescan;                        /* cc53_rescan (default CC53_RESCAN_CREDITS) */
    uint8_t  credits_bits;                  /* 0: signed credits (default); 1..31: unsigned with that many bits */
    uint8_t  quirks;                        /* 1 (default): keep two 2022 bugs: ids containing byte 0x0A cannot buy,
                                               and a missing key is CC53_CRASHED instead of CC53_INSUFFICIENT */
    uint32_t timeout_ms;                    /* wait for each reply (default 3000) */
    /* 10 key bytes for this badge id, or NULL if there is none. Required. */
    const uint8_t *(*key_for)(void *user, uint16_t badge_id);
    void (*on_dispense)(void *user, int row, int col);                          /* optional: something was sold */
    void (*on_trace)(void *user, int is_tx, const uint8_t *raw, size_t len);    /* optional: every frame sent/kept */
    void *user;
    /* ---- results: read them */
    uint8_t   has_badge;                    /* 1 if badge holds a scan */
    cc53_scan badge;
    cc53_sale sale;
    uint32_t  n_sales;
    /* ---- private */
    cc53_parser parser;
    uint8_t  st, op, want;
    uint8_t  vonce[3];
    uint8_t  key[CC53_BLOCK_LEN];
    int8_t   result;
    uint16_t tries_left;
    uint16_t frame_len;
    uint32_t t0;
    int32_t  old_credits;
    uint16_t old_spent;
    uint8_t  frame[CC53_FRAME_MAX];
} cc53_vendo;

/* Sets the defaults above. Transmits nothing. key_for is required; io must outlive the vendo. */
void cc53_vendo_init(cc53_vendo *v, const cc53_io *io, const uint8_t *(*key_for)(void *user, uint16_t badge_id),
                     void *user);

/* Blocking calls: they return when the operation is over, and wait only inside io->read.
 *   scan: ask for a dump up to tries times (CC53_SCAN_TRIES) and record the badge. CC53_SCAN_OK or CC53_SCAN_NONE.
 *   buy:  code is the keypad code without the enter key. Returns a cc53_result; details are in v->sale. */
int cc53_vendo_scan(cc53_vendo *v, unsigned tries);
int cc53_vendo_buy(cc53_vendo *v, const char *code);

/* The same two operations for a main loop that must not stall: begin, then poll until it is not CC53_BUSY.
 * Each poll calls io->read once (timeout 1..50 ms, which your read may ignore). Beginning an operation
 * abandons the one in progress. */
void cc53_vendo_scan_begin(cc53_vendo *v, unsigned tries);
void cc53_vendo_buy_begin(cc53_vendo *v, const char *code);
int  cc53_vendo_poll(cc53_vendo *v);

/* Other things the machine can say (a badge does not authenticate them). Each transmits one frame. */
void cc53_vendo_start_quest(cc53_vendo *v, uint16_t badge_id);
void cc53_vendo_clear_egg(cc53_vendo *v, uint16_t badge_id, uint16_t egg_from);

#ifdef __cplusplus
}
#endif
#endif /* CYPHERCON53_H */
