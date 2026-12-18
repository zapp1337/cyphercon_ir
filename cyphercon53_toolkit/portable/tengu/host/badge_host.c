/* badge_host.c - a stand-in for the Tengucon badge under the flamingo app, for a computer.
 *
 * Implements badge.h and badge_ir.h so that the unchanged app sources (../app/flamingo/main) run as an
 * ordinary program:
 *
 *   screen   kept as text: every badge_draw_text is remembered until a fill or a clear covers it;
 *   keys     come from a script (see SCRIPT below);
 *   time     is virtual: badge_millis() only moves when the app waits, sends or receives. Waits end on a
 *            10 ms tick, as they do on the badge (FreeRTOS at 100 Hz): badge_delay_ms(2) can take 10 ms, and
 *            a receive timeout ends on a tick. --tick 1 turns that off;
 *   IR       bytes go over stdin/stdout to a peer, in lock step with the virtual clock (see PEER below).
 *
 *   flamingo_host --script FILE [--log FILE] [--no-peer] [--tick MS]
 *
 * SCRIPT, one command per line ('#' starts a comment):
 *   press KEY          press and release (KEY: LEFT RIGHT UP DOWN TAB A B ESC OK DEL SHIFT)
 *   times N KEY        press KEY N times
 *   down KEY, up KEY   hold a key
 *   wait MS            let virtual time pass
 *   until TEXT         wait until the screen shows TEXT (fails after 900 virtual seconds)
 *   expect TEXT        fail unless the screen shows TEXT now;  expectnot TEXT: fail if it does
 *   mark LABEL         tell the peer and the log that the script got here
 *   await LABEL        wait until the peer says "G LABEL" (the app keeps running meanwhile)
 *   snap LABEL         write the screen to the log
 * The app must end by itself (press ESC). Exit code: the app's, or 3 script failure, 4 the script ended and
 * the app did not, 5 the peer went away, 6 the app stopped the clock, 2 usage.
 *
 * PEER, lines on stdout / stdin (hex without spaces, t in virtual ms):
 *   out  T <t> <hex>          the app transmitted these bytes; the first bit left at t
 *   out  R <t> <timeout>      the app listens from t for at most timeout ms. The peer must answer one line:
 *   in   D <t2> <hex>           these bytes are all in by t2 (t <= t2 <= t + timeout), or
 *   in   N                      nothing arrives in that time
 *   in   G <label>              may come before either: lets a script waiting at "await label" go on
 *   out  F <t>                the app dropped everything received before t
 *   out  S <t> <label>        the script reached "mark label"
 *   out  Q <t> <code>         the app ended
 * With --no-peer nothing is ever received and the T lines only go to the log.
 *
 * LOG (--log): "@<t> KEY ..", "@<t> TX <hex>", "@<t> RX <hex>", "@<t> MARK ..", "@<t> SCREEN" followed by the
 * screen's lines each prefixed "| ", "@<t> OVERFLOW .." for text drawn past the screen edge, "@<t> EXIT <code>".
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "badge.h"
#include "badge_ir.h"

int app_main(void);

#define SCREEN_W 320
#define SCREEN_H 240
#define MAX_ITEMS 256
#define MAX_TEXT 96
#define MAX_CMDS 4096
#define RXQ 4096
#define KEYQ 64
#define KEY_CODES 128
#define PRESS_HOLD_MS 60u
#define PRESS_GAP_MS 120u
#define UNTIL_LIMIT_MS 900000u
#define END_GRACE_MS 5000u
#define STALL_LIMIT 50000000u

enum { OP_PRESS, OP_DOWN, OP_UP, OP_WAIT, OP_UNTIL, OP_EXPECT, OP_EXPECTNOT, OP_MARK, OP_SNAP, OP_AWAIT };
#define MAX_GO 16

typedef struct {
    int x, y, size;
    char text[MAX_TEXT];
} item;

typedef struct {
    int op, key;
    unsigned ms;
    char text[MAX_TEXT];
} cmd;

static struct {
    uint32_t now;
    item items[MAX_ITEMS];
    int n_items;
    int dirty;
    char last_dump[MAX_ITEMS * (MAX_TEXT + 4)];
    cmd cmds[MAX_CMDS];
    int n_cmds, pc;
    uint32_t ready_at, until_t0, end_t;
    int until_started, ended;
    int keyq[KEYQ];
    int keyq_len;
    uint8_t held[KEY_CODES];
    uint32_t held_until[KEY_CODES];
    uint8_t rxq[RXQ];
    size_t rxq_len;
    FILE *log;
    int no_peer;
    uint32_t tick;                          /* RTOS tick in ms: waits end on a multiple of it */
    char go[MAX_GO][MAX_TEXT];
    int n_go;
    unsigned long stall;
    unsigned long overflows;
} H;

static const struct {
    const char *name;
    int code;
} KEYS[] = { { "LEFT", BADGE_KEY_LEFT }, { "RIGHT", BADGE_KEY_RIGHT }, { "UP", BADGE_KEY_UP },
             { "DOWN", BADGE_KEY_DOWN }, { "TAB", BADGE_KEY_TAB }, { "A", BADGE_KEY_A }, { "B", BADGE_KEY_B },
             { "ESC", BADGE_KEY_ESC }, { "OK", BADGE_KEY_OK }, { "DEL", BADGE_KEY_DEL }, { "SHIFT", BADGE_KEY_SHIFT } };

/* ------------------------------------------------------------------------------------------- screen as text */
static int by_place(const void *a, const void *b)
{
    const item *p = (const item *)a, *q = (const item *)b;
    return p->y != q->y ? p->y - q->y : p->x - q->x;
}

static void screen_text(char *out, size_t cap)
{
    static item sorted[MAX_ITEMS];
    size_t len = 0;
    int i;
    memcpy(sorted, H.items, sizeof(item) * (size_t)H.n_items);
    qsort(sorted, (size_t)H.n_items, sizeof(item), by_place);
    out[0] = 0;
    for (i = 0; i < H.n_items; i++) {
        const char *sep = i == 0 ? "" : sorted[i].y == sorted[i - 1].y ? "  " : "\n";
        len += (size_t)snprintf(out + len, cap - len, "%s%s", sep, sorted[i].text);
        if (len >= cap - 1)
            break;
    }
}

static void log_screen(void)
{
    static char text[sizeof H.last_dump];
    char *line, *save = NULL;
    if (!H.log || !H.dirty)
        return;
    H.dirty = 0;
    screen_text(text, sizeof text);
    if (strcmp(text, H.last_dump) == 0)
        return;
    strcpy(H.last_dump, text);
    fprintf(H.log, "@%u SCREEN\n", H.now);
    for (line = strtok_r(text, "\n", &save); line; line = strtok_r(NULL, "\n", &save))
        fprintf(H.log, "| %s\n", line);
}

static void die(int code, const char *why, const char *detail)
{
    static char text[sizeof H.last_dump];
    screen_text(text, sizeof text);
    fprintf(stderr, "flamingo_host: %s%s%s at t=%u ms, script line %d\nscreen:\n%s\n", why, detail ? ": " : "",
            detail ? detail : "", H.now, H.pc + 1, text);
    if (H.log) {
        H.dirty = 1;
        log_screen();
        fprintf(H.log, "@%u EXIT %d\n", H.now, code);
        fclose(H.log);
    }
    if (!H.no_peer) {
        printf("Q %u %d\n", H.now, code);
        fflush(stdout);
    }
    exit(code);
}

void badge_clear(uint16_t rgb565)
{
    (void)rgb565;
    H.n_items = 0;
    H.dirty = 1;
}

void badge_fill_rect(int x, int y, int w, int h, uint16_t rgb565)
{
    int i, kept = 0;
    (void)rgb565;
    for (i = 0; i < H.n_items; i++) {
        const item *it = &H.items[i];
        if (!(it->x >= x && it->x < x + w && it->y >= y && it->y < y + h))
            H.items[kept++] = *it;
    }
    if (kept != H.n_items)
        H.dirty = 1;
    H.n_items = kept;
}

void badge_draw_text(int x, int y, const char *text, uint16_t rgb565, int size)
{
    static const int GW[3] = { 7, 10, 14 }, GH[3] = { 17, 22, 33 };
    item *it;
    (void)rgb565;
    if (!text || size < 0 || size > 2)
        die(3, "badge_draw_text misuse", NULL);
    if (!text[0])
        return;
    if (x < 0 || y < 0 || x + (int)strlen(text) * GW[size] > SCREEN_W || y + GH[size] > SCREEN_H) {
        H.overflows++;
        if (H.log)
            fprintf(H.log, "@%u OVERFLOW x=%d y=%d size=%d %s\n", H.now, x, y, size, text);
    }
    if (H.n_items >= MAX_ITEMS || strlen(text) >= MAX_TEXT)
        die(3, "screen stand-in is full", text);
    it = &H.items[H.n_items++];
    it->x = x;
    it->y = y;
    it->size = size;
    strcpy(it->text, text);
    H.dirty = 1;
}

int badge_screen_width(void)
{
    return SCREEN_W;
}

int badge_screen_height(void)
{
    return SCREEN_H;
}

const char *badge_name(void)
{
    return "HostTengu00";
}

/* ------------------------------------------------------------------------------------------- script */
static int key_code(const char *name)
{
    size_t i;
    for (i = 0; i < sizeof KEYS / sizeof KEYS[0]; i++)
        if (strcmp(KEYS[i].name, name) == 0)
            return KEYS[i].code;
    return -1;
}

static const char *key_name(int code)
{
    size_t i;
    for (i = 0; i < sizeof KEYS / sizeof KEYS[0]; i++)
        if (KEYS[i].code == code)
            return KEYS[i].name;
    return "?";
}

static void add_cmd(int op, int key, unsigned ms, const char *text, int line_no)
{
    cmd *c;
    if (H.n_cmds >= MAX_CMDS || strlen(text) >= MAX_TEXT) {
        fprintf(stderr, "flamingo_host: script too long at line %d\n", line_no);
        exit(2);
    }
    c = &H.cmds[H.n_cmds++];
    c->op = op;
    c->key = key;
    c->ms = ms;
    strcpy(c->text, text);
}

static void load_script(const char *path)
{
    char line[512];
    int line_no = 0;
    FILE *f = fopen(path, "r");
    if (!f) {
        fprintf(stderr, "flamingo_host: cannot open script %s\n", path);
        exit(2);
    }
    while (fgets(line, sizeof line, f)) {
        char word[32], *rest, *end;
        int used = 0, key;
        line_no++;
        line[strcspn(line, "\r\n")] = 0;
        if (sscanf(line, " %31s %n", word, &used) < 1 || word[0] == '#')
            continue;
        rest = line + used;
        for (end = rest + strlen(rest); end > rest && end[-1] == ' '; end--)
            end[-1] = 0;
        key = key_code(rest);
        if (!strcmp(word, "press") && key >= 0) {
            add_cmd(OP_PRESS, key, 0, "", line_no);
        } else if (!strcmp(word, "times")) {
            char name[32];
            int n = 0, i;
            if (sscanf(rest, "%d %31s", &n, name) != 2 || key_code(name) < 0 || n < 0)
                goto bad;
            for (i = 0; i < n; i++)
                add_cmd(OP_PRESS, key_code(name), 0, "", line_no);
        } else if (!strcmp(word, "down") && key >= 0) {
            add_cmd(OP_DOWN, key, 0, "", line_no);
        } else if (!strcmp(word, "up") && key >= 0) {
            add_cmd(OP_UP, key, 0, "", line_no);
        } else if (!strcmp(word, "wait") && rest[0]) {
            add_cmd(OP_WAIT, 0, (unsigned)strtoul(rest, NULL, 10), "", line_no);
        } else if (!strcmp(word, "until") && rest[0]) {
            add_cmd(OP_UNTIL, 0, 0, rest, line_no);
        } else if (!strcmp(word, "expect") && rest[0]) {
            add_cmd(OP_EXPECT, 0, 0, rest, line_no);
        } else if (!strcmp(word, "expectnot") && rest[0]) {
            add_cmd(OP_EXPECTNOT, 0, 0, rest, line_no);
        } else if (!strcmp(word, "mark") && rest[0]) {
            add_cmd(OP_MARK, 0, 0, rest, line_no);
        } else if (!strcmp(word, "snap") && rest[0]) {
            add_cmd(OP_SNAP, 0, 0, rest, line_no);
        } else if (!strcmp(word, "await") && rest[0]) {
            add_cmd(OP_AWAIT, 0, 0, rest, line_no);
        } else {
bad:
            fprintf(stderr, "flamingo_host: script line %d not understood: %s\n", line_no, line);
            exit(2);
        }
    }
    fclose(f);
}

static void key_event(const char *what, int code)
{
    if (H.log)
        fprintf(H.log, "@%u KEY %s %s\n", H.now, what, key_name(code));
}

static void queue_key(int code)
{
    if (H.keyq_len < KEYQ)
        H.keyq[H.keyq_len++] = code;
}

static int screen_has(const char *text)
{
    static char now[sizeof H.last_dump];
    screen_text(now, sizeof now);
    return strstr(now, text) != NULL;
}

/* Run the script as far as the virtual clock and the screen allow. */
static void pump(void)
{
    for (;;) {
        cmd *c;
        if (H.pc >= H.n_cmds) {
            if (!H.ended) {
                H.ended = 1;
                H.end_t = H.now;
            } else if ((uint32_t)(H.now - H.end_t) > END_GRACE_MS) {
                die(4, "the script ended and the app did not quit", NULL);
            }
            return;
        }
        if ((int32_t)(H.now - H.ready_at) < 0)
            return;
        c = &H.cmds[H.pc];
        switch (c->op) {
        case OP_PRESS:
            queue_key(c->key);
            H.held_until[c->key] = H.now + PRESS_HOLD_MS;
            H.ready_at = H.now + PRESS_GAP_MS;
            key_event("press", c->key);
            break;
        case OP_DOWN:
            queue_key(c->key);
            H.held[c->key] = 1;
            H.ready_at = H.now + 20u;
            key_event("down", c->key);
            break;
        case OP_UP:
            H.held[c->key] = 0;
            H.ready_at = H.now + 20u;
            key_event("up", c->key);
            break;
        case OP_WAIT:
            H.ready_at = H.now + c->ms;
            break;
        case OP_UNTIL:
            if (!screen_has(c->text)) {
                if (!H.until_started) {
                    H.until_started = 1;
                    H.until_t0 = H.now;
                } else if ((uint32_t)(H.now - H.until_t0) > UNTIL_LIMIT_MS) {
                    die(3, "the screen never showed", c->text);
                }
                return;
            }
            H.until_started = 0;
            break;
        case OP_EXPECT:
            if (!screen_has(c->text))
                die(3, "the screen does not show", c->text);
            break;
        case OP_EXPECTNOT:
            if (screen_has(c->text))
                die(3, "the screen shows", c->text);
            break;
        case OP_AWAIT: {
            int i, found = 0;
            for (i = 0; i < H.n_go; i++)
                found |= !strcmp(H.go[i], c->text);
            if (!found)
                return;
            break;
        }
        case OP_MARK:
            if (H.log)
                fprintf(H.log, "@%u MARK %s\n", H.now, c->text);
            if (!H.no_peer) {
                printf("S %u %s\n", H.now, c->text);
                fflush(stdout);
            }
            break;
        default:
            if (H.log) {
                fprintf(H.log, "@%u SNAP %s\n", H.now, c->text);
                H.last_dump[0] = 0;
                H.dirty = 1;
                log_screen();
            }
            break;
        }
        H.pc++;
    }
}

/* ------------------------------------------------------------------------------------------- keys, time */
int badge_key_pressed(void)
{
    int code;
    pump();
    if (!H.keyq_len)
        return BADGE_NO_KEY;
    code = H.keyq[0];
    memmove(H.keyq, H.keyq + 1, sizeof(int) * (size_t)--H.keyq_len);
    return code;
}

bool badge_key_held(int code)
{
    if (code < 0 || code >= KEY_CODES)
        return false;
    return H.held[code] || (int32_t)(H.now - H.held_until[code]) < 0;
}

uint32_t badge_millis(void)
{
    if (++H.stall > STALL_LIMIT)
        die(6, "the app reads the clock in a loop that never waits", NULL);
    return H.now;
}

static void advance(uint32_t ms)
{
    H.now += ms;
    if (ms)
        H.stall = 0;
}

/* When a wait of ms that starts now ends: the tick after the last one that has to pass. */
static uint32_t wait_end(uint32_t ms)
{
    uint32_t ticks = (ms + H.tick - 1u) / H.tick;
    return ms ? (H.now / H.tick + ticks) * H.tick - H.now : 0u;
}

void badge_delay_ms(uint32_t ms)
{
    log_screen();
    advance(wait_end(ms));
    pump();
}

/* ------------------------------------------------------------------------------------------- IR */
static int hex_val(int c)
{
    return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

static void put_hex(FILE *f, const uint8_t *data, size_t len)
{
    size_t i;
    for (i = 0; i < len; i++)
        fprintf(f, "%02x", data[i]);
}

int badge_ir_version(void)
{
    return BADGE_IR_API_VERSION;
}

int badge_ir_send(const uint8_t *data, size_t len)
{
    if (!data || len == 0 || len > BADGE_IR_MAX_SEND)
        return BADGE_IR_ERROR;
    if (H.log) {
        fprintf(H.log, "@%u TX ", H.now);
        put_hex(H.log, data, len);
        fputc('\n', H.log);
    }
    if (!H.no_peer) {
        printf("T %u ", H.now);
        put_hex(stdout, data, len);
        putchar('\n');
        fflush(stdout);
    }
    advance((uint32_t)((len * 10u * 1000u + 2999u) / 3000u));      /* returns when the last bit has left */
    return (int)len;
}

static void ask_peer(uint32_t timeout_ms)
{
    static char line[2 * RXQ + 64];
    unsigned t2 = 0;
    int used = 0;
    const char *p;
    timeout_ms = wait_end(timeout_ms);
    if (H.no_peer) {
        advance(timeout_ms);
        return;
    }
    printf("R %u %u\n", H.now, timeout_ms);
    fflush(stdout);
    for (;;) {
        if (!fgets(line, sizeof line, stdin))
            die(5, "the peer closed the link", NULL);
        if (line[0] != 'G')
            break;
        line[strcspn(line, "\r\n")] = 0;
        if (H.n_go < MAX_GO && strlen(line) > 2 && strlen(line + 2) < MAX_TEXT)
            strcpy(H.go[H.n_go++], line + 2);
    }
    if (line[0] == 'N') {
        advance(timeout_ms);
        return;
    }
    if (sscanf(line, "D %u %n", &t2, &used) < 1 || (int32_t)(t2 - H.now) < 0 || t2 - H.now > timeout_ms)
        die(5, "bad answer from the peer", line);
    advance(t2 - H.now);
    for (p = line + used; hex_val(p[0]) >= 0 && hex_val(p[1]) >= 0; p += 2) {
        if (H.rxq_len >= RXQ)
            die(5, "receive queue overflow", NULL);
        H.rxq[H.rxq_len++] = (uint8_t)(hex_val(p[0]) * 16 + hex_val(p[1]));
    }
}

int badge_ir_recv(uint8_t *buf, size_t cap, uint32_t timeout_ms)
{
    size_t n;
    if (!buf || cap == 0)
        return BADGE_IR_ERROR;
    if (!H.rxq_len)
        ask_peer(timeout_ms);
    n = H.rxq_len < cap ? H.rxq_len : cap;
    if (!n)
        return 0;
    memcpy(buf, H.rxq, n);
    memmove(H.rxq, H.rxq + n, H.rxq_len - n);
    H.rxq_len -= n;
    if (H.log) {
        fprintf(H.log, "@%u RX ", H.now);
        put_hex(H.log, buf, n);
        fputc('\n', H.log);
    }
    return (int)n;
}

void badge_ir_flush(void)
{
    H.rxq_len = 0;
    if (!H.no_peer) {
        printf("F %u\n", H.now);
        fflush(stdout);
    }
}

/* ------------------------------------------------------------------------------------------- main */
int main(int argc, char **argv)
{
    const char *script = NULL, *log = NULL;
    int i, code;
    H.tick = 10;
    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--script") && i + 1 < argc)
            script = argv[++i];
        else if (!strcmp(argv[i], "--log") && i + 1 < argc)
            log = argv[++i];
        else if (!strcmp(argv[i], "--no-peer"))
            H.no_peer = 1;
        else if (!strcmp(argv[i], "--tick") && i + 1 < argc)
            H.tick = (uint32_t)strtoul(argv[++i], NULL, 10);
        else
            script = NULL, i = argc;
    }
    if (!script || H.tick == 0) {
        fprintf(stderr, "usage: flamingo_host --script FILE [--log FILE] [--no-peer] [--tick MS]\n");
        return 2;
    }
    load_script(script);
    if (log) {
        H.log = strcmp(log, "-") ? fopen(log, "w") : stderr;
        if (!H.log) {
            fprintf(stderr, "flamingo_host: cannot write %s\n", log);
            return 2;
        }
    }
    code = app_main();
    if (H.log) {
        H.dirty = 1;
        log_screen();
        fprintf(H.log, "@%u OVERFLOWS %lu\n", H.now, H.overflows);
        fprintf(H.log, "@%u EXIT %d\n", H.now, code);
        if (H.log != stderr)
            fclose(H.log);
    }
    if (!H.no_peer) {
        printf("Q %u %d\n", H.now, code);
        fflush(stdout);
    }
    return code;
}
