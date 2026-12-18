/* oracle_scan: recover a Cyphercon 5.3 badge key from one sniffed vending transaction.
 *
 * What a sniffer has, all in the clear except the 10-byte blocks:
 *   - the badge's type-2 dump just before the purchase  -> badge id, badge "once"
 *   - the vendo's type-3 spend request                    -> ciphertext C3
 *   - the badge's type-4 confirmation (optional)          -> ciphertext C4
 *   - the item price (shown on the display; or try every price in the table)
 *
 * Plaintext of C3:  idH idL onceH onceL credH | credL v2 v1 v0 chk   (sum of all ten = 0)
 * so the whole low word (40 bits) is known, plus credL and the checksum relation.
 *
 * Keys were generated as ten consecutive int(rand(255)) draws per badge from Perl's
 * drand48 with a 32-bit seed, so the search space is seed32 x (badge index in session).
 *
 * Search order. Operators restarted the programmer often, so most badges sit early in a
 * session (in the 2022 key file: median position 12, mean 20, maximum 99). The default order is
 * therefore position-major: positions 0..7 for every seed, then 8..15, and so on, stopping at the
 * first match. Worst case is unchanged; the average case is several times faster than seed-major.
 *
 * Build: make        Run: ./oracle_scan --help
 */
#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "speck40.h"

#if defined(__aarch64__) && !defined(NO_NEON)
#include <arm_neon.h>
#define USE_NEON 1
#endif

#define LANES 16         /* candidates evaluated together (8 NEON vectors: the stored-round-key kernel is port-bound from ~14) */
#define CHUNK_BITS 16    /* seeds per work unit = 2^16 (x LANES keys) */
#define MAX_CREDITS 16

typedef struct {
    uint64_t c3y, c3x;           /* type-3 ciphertext words */
    int have_c4;
    uint64_t c4y, c4x;
    uint64_t y_known32;          /* idH idL onceH onceL as the low 32 bits of the y word */
    uint16_t badge_id, once;
    int ncred;
    uint16_t cred[MAX_CREDITS];
    uint32_t keys_per_seed;      /* rounded up to a multiple of LANES internally */
    uint32_t first_key;          /* first session position to try (multiple of LANES) */
    int seed_major;              /* 1 = old order: all positions of a seed before the next seed */
    uint64_t skip_units;         /* resume: work units already done */
    uint64_t seed_lo, seed_hi;   /* inclusive */
    int nthreads;
    int stop_on_first;
    int quiet;
} cfg_t;

static cfg_t G;
static atomic_uint_fast64_t next_unit;
static atomic_uint_fast64_t keys_done;
static uint64_t n_chunks, n_blocks, n_units;
static atomic_int stop_flag;
static atomic_uint_fast64_t *in_flight;   /* per thread: the unit it holds (or last held) */
static atomic_int hits;
static pthread_mutex_t print_mu = PTHREAD_MUTEX_INITIALIZER;

/* affine jump x -> a*x + c for "advance n steps" */
typedef struct { uint64_t a, c; } jump_t;
static jump_t jump_n(uint64_t n) {
    jump_t r = {1, 0}, s = {LCG_A, LCG_C};
    while (n) {
        if (n & 1) { r.c = (s.a * r.c + s.c) & M48; r.a = (s.a * r.a) & M48; }
        s.c = (s.a * s.c + s.c) & M48; s.a = (s.a * s.a) & M48;
        n >>= 1;
    }
    return r;
}
static jump_t *pos_jump;          /* [position] seed state -> state just before that key's ten draws */

static double now_s(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec * 1e-9;
}

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Whole-string number parse with a range check; base 0 = C syntax. Returns 0 on success. */
static int parse_num(const char *s, int base, uint64_t max, uint64_t *out) {
    char *end; errno = 0;
    if (!*s || *s == '-' || *s == '+' || *s == ' ') return -1;
    unsigned long long v = strtoull(s, &end, base);
    if (errno || end == s || *end || v > max) return -1;
    *out = v; return 0;
}
/* Badge id: 0x01b5 or decimal 437. A leading zero ("0437", "01b5") is refused instead of being
 * read as octal: dumps print the id as four hex digits, so that form is almost always a mistake. */
static int parse_id(const char *s, uint64_t *out) {
    if (s[0] == '0' && s[1] && s[1] != 'x' && s[1] != 'X') return -1;
    return parse_num(s, 0, 0xFFFF, out);
}
static int frame_type = -1, frame_id = -1;   /* set by parse_block when a whole frame was given */

/* Accept either a bare 20-hex-digit block or a whole "Smash?" frame; return the 10 data bytes. */
static int parse_block(const char *s, uint8_t out[10]) {
    uint8_t buf[512]; size_t n = 0; int hi = -1;
    for (; *s; s++) {
        int v = hexval((unsigned char)*s);
        if (v < 0) continue;
        if (hi < 0) hi = v; else { if (n >= sizeof buf) return -1; buf[n++] = (uint8_t)(hi << 4 | v); hi = -1; }
    }
    if (hi >= 0) return -1;
    frame_type = frame_id = -1;
    if (n == 10) { memcpy(out, buf, 10); return 0; }
    if (n == 21 && memcmp(buf, "Smash?", 6) == 0) {
        frame_type = buf[7]; frame_id = buf[8] << 8 | buf[9];
        unsigned sum = 0; for (size_t i = 0; i < n; i++) sum += buf[i];
        if (sum & 0xFF) { fprintf(stderr, "frame checksum is wrong\n"); return -1; }
        memcpy(out, buf + 10, 10); return 0;
    }
    return -1;
}

static void report_hit(uint32_t seed, uint32_t idx, const uint8_t key[10], uint64_t py, uint64_t px, int strict) {
    uint8_t p[10]; store40(p, py); store40(p + 5, px);
    pthread_mutex_lock(&print_mu);
    printf("%s seed32=%" PRIu32 " (0x%08" PRIx32 ") key_index=%" PRIu32 " key=", strict ? "MATCH" : "CANDIDATE", seed, seed, idx);
    for (int i = 0; i < 10; i++) printf("%02x", key[i]);
    printf(" type3_plain=");
    for (int i = 0; i < 10; i++) printf("%02x", p[i]);
    printf(" credits=%u vendo_once=%02x%02x%02x\n", (unsigned)(p[4] << 8 | p[5]), p[6], p[7], p[8]);
    fflush(stdout);
    pthread_mutex_unlock(&print_mu);
}

/* Full check of one surviving candidate. Returns 1 if it should be reported as a strict match. */
static int confirm(uint32_t seed, uint32_t idx, uint64_t k, uint64_t l) {
    uint64_t rk[SPECK_ROUNDS];
    speck40_schedule(k, l, rk);
    uint64_t y = G.c3y, x = G.c3x;
    speck40_decrypt(rk, &y, &x);
    uint8_t p[10]; store40(p, y); store40(p + 5, x);
    unsigned sum = 0; for (int i = 0; i < 10; i++) sum += p[i];
    if (sum & 0xFF) return 0;
    uint16_t cr = (uint16_t)(p[4] << 8 | p[5]);
    int ok = 0;
    for (int i = 0; i < G.ncred; i++) if (G.cred[i] == cr) ok = 1;
    if (G.ncred && !ok) return 0;
    uint8_t key[10]; store40(key, k); store40(key + 5, l);
    int strict = 1;
    if (G.have_c4) {
        uint64_t y4 = G.c4y, x4 = G.c4x;
        speck40_decrypt(rk, &y4, &x4);
        uint8_t q[10]; store40(q, y4); store40(q + 5, x4);
        unsigned s4 = 0; for (int i = 0; i < 10; i++) s4 += q[i];
        /* type 4: idH idL v2 v1 v0 | credH credL n1 n0 chk */
        if ((s4 & 0xFF) || q[0] != p[0] || q[1] != p[1] || q[2] != p[6] || q[3] != p[7] || q[4] != p[8] ||
            q[5] != p[4] || q[6] != p[5])
            return 0;
    } else if (!G.ncred) {
        strict = 0;   /* only 40 + 8 bits checked: say so */
    }
    report_hit(seed, idx, key, y, x, strict);
    return 1;
}

static void *worker(void *arg) {
    atomic_uint_fast64_t *mine = arg;
    const uint64_t c3y = G.c3y, c3x = G.c3x, want = G.y_known32;
    uint64_t k[LANES], l[LANES], k0[LANES], l0[LANES], gx[10][LANES], gp[10][LANES];
#ifndef USE_NEON
    uint64_t a[LANES], b[LANES];
#endif

    for (;;) {
        if (atomic_load_explicit(&stop_flag, memory_order_relaxed)) break;
        uint64_t u = atomic_fetch_add(&next_unit, 1);
        if (mine) atomic_store(mine, u);   /* until this store the old (lower) value is shown: safe */
        if (u >= n_units) break;
        /* position-major: every seed chunk for block 0, then block 1, ...; seed-major: the reverse */
        uint64_t blk = G.seed_major ? u % n_blocks : u / n_chunks;
        uint64_t ch = G.seed_major ? u / n_blocks : u % n_chunks;
        uint64_t s0 = G.seed_lo + (ch << CHUNK_BITS);
        uint64_t s1 = s0 + (1ull << CHUNK_BITS) - 1;
        if (s1 > G.seed_hi) s1 = G.seed_hi;
        const uint32_t pos0 = G.first_key + (uint32_t)blk * LANES;
        const jump_t *jp = &pos_jump[pos0 - G.first_key];

        /* For a fixed draw number the generator state is linear in the seed:
         *   x_n(s+1) = x_n(s) + (A^n << 16)  (mod 2^48).
         * Keep each of the ten states of every lane left-aligned in 64 bits (X = x << 16, so the
         * mod 2^48 is the natural wrap) and step the seed with one add per draw: no multiply chain.
         * int(rand(255)) = floor(255 * x / 2^48) = high 64 bits of X * 255. */
        for (int j = 0; j < LANES; j++) {
            uint64_t x = (jp[j].a * lcg_seed((uint32_t)s0) + jp[j].c) & M48, an = jp[j].a;
            for (int i = 0; i < 10; i++) {
                x = lcg_step(x); an = (an * LCG_A) & M48;
                gx[i][j] = x << 16; gp[i][j] = an << 32;
            }
        }

        for (uint64_t s = s0; s <= s1; s++) {
            {
                for (int j = 0; j < LANES; j++) {
                    uint64_t kk = 0, ll = 0;
                    for (int i = 0; i < 5; i++) {
                        kk |= (uint64_t)(((unsigned __int128)gx[i][j] * 255) >> 64) << (8 * i); gx[i][j] += gp[i][j];
                        ll |= (uint64_t)(((unsigned __int128)gx[5 + i][j] * 255) >> 64) << (8 * i); gx[5 + i][j] += gp[5 + i][j];
                    }
                    k[j] = k0[j] = kk; l[j] = l0[j] = ll;
                }

                /* Decrypt needs round keys last-first, so run the schedule to the end keeping only
                 * the final (k,l), then walk it backwards in step with the decryption rounds. */
                uint64_t any = 0;
#ifdef USE_NEON
                /* Values live in the low 40 bits of each 64-bit lane. Every rotation is built with
                 * shift-right + shift-left-insert, which only ever reads bits 0..39 of its input, and
                 * add/sub/xor/shl never move bits downward. So junk above bit 39 is harmless and no
                 * masking is needed until the final compare. */
#define ROL40(v, r) vsliq_n_u64(vshrq_n_u64((v), 40 - (r)), (v), (r))
#define ROR40(v, r) vsliq_n_u64(vshrq_n_u64((v), (r)), (v), 40 - (r))
                /* A rotation by 8 of a 40-bit word is a byte permutation: one TBL instead of
                 * shift + insert. Index 255 writes zero, so bytes 5..7 come out clean. */
                static const uint8_t ror8_idx[16] = {1, 2, 3, 4, 0, 255, 255, 255, 9, 10, 11, 12, 8, 255, 255, 255};
                static const uint8_t rol8_idx[16] = {4, 0, 1, 2, 3, 255, 255, 255, 12, 8, 9, 10, 11, 255, 255, 255};
                const uint8x16_t tr = vld1q_u8(ror8_idx), tl = vld1q_u8(rol8_idx);
#define ROR8(v) vreinterpretq_u64_u8(vqtbl1q_u8(vreinterpretq_u8_u64(v), tr))
#define ROL8(v) vreinterpretq_u64_u8(vqtbl1q_u8(vreinterpretq_u8_u64(v), tl))
                uint64x2_t vk[LANES / 2], vl[LANES / 2], va[LANES / 2], vb[LANES / 2], rk[SPECK_ROUNDS][LANES / 2];
                for (int j = 0; j < LANES / 2; j++) { vk[j] = vld1q_u64(&k[2 * j]); vl[j] = vld1q_u64(&l[2 * j]); }
                /* forward schedule, keeping round keys 0..24 (key 25 stays in vk) */
                for (int i = 0; i < SPECK_ROUNDS - 1; i++) {
                    const uint64x2_t ci = vdupq_n_u64((uint64_t)i);
                    for (int j = 0; j < LANES / 2; j++) {
                        rk[i][j] = vk[j];
                        vl[j] = veorq_u64(vaddq_u64(vk[j], ROR8(vl[j])), ci);
                        vk[j] = veorq_u64(ROL40(vk[j], 3), vl[j]);
                    }
                }
                /* round 25: its a-half does not depend on the key */
                const uint64x2_t cx = vdupq_n_u64(c3x), a25 = ROR40(veorq_u64(vdupq_n_u64(c3y), cx), 3);
                for (int j = 0; j < LANES / 2; j++) { va[j] = a25; vb[j] = ROL8(vsubq_u64(veorq_u64(cx, vk[j]), a25)); }
                for (int i = SPECK_ROUNDS - 2; i >= 1; i--)
                    for (int j = 0; j < LANES / 2; j++) {
                        va[j] = ROR40(veorq_u64(va[j], vb[j]), 3);
                        vb[j] = ROL8(vsubq_u64(veorq_u64(vb[j], rk[i][j]), va[j]));
                    }
                /* round 0: only y is compared, and y needs no round key */
                for (int j = 0; j < LANES / 2; j++) va[j] = ROR40(veorq_u64(va[j], vb[j]), 3);
                {
                    const uint32x4_t w = vdupq_n_u32((uint32_t)want);
                    for (int j = 0; j < LANES / 2; j++) {
                        /* low 32 bits of each 64-bit lane are u32 lanes 0 and 2 */
                        uint32x4_t eq = vceqq_u32(vreinterpretq_u32_u64(va[j]), w);
                        any |= (uint64_t)(vgetq_lane_u32(eq, 0) & 1) << (2 * j);
                        any |= (uint64_t)(vgetq_lane_u32(eq, 2) & 1) << (2 * j + 1);
                    }
                }
#undef ROL40
#undef ROR40
#undef ROR8
#undef ROL8
#else
                for (int i = 0; i < SPECK_ROUNDS - 1; i++)
                    for (int j = 0; j < LANES; j++) {
                        l[j] = ((k[j] + (((l[j] >> 8) | (l[j] << 32)) & M40)) & M40) ^ (uint64_t)i;
                        k[j] = (((k[j] << 3) | (k[j] >> 37)) & M40) ^ l[j];
                    }
                for (int j = 0; j < LANES; j++) { a[j] = c3y; b[j] = c3x; }
                for (int i = SPECK_ROUNDS - 1; i >= 0; i--) {
                    for (int j = 0; j < LANES; j++) {
                        uint64_t t = a[j] ^ b[j];
                        a[j] = ((t >> 3) | (t << 37)) & M40;
                        t = ((b[j] ^ k[j]) - a[j]) & M40;
                        b[j] = ((t << 8) | (t >> 32)) & M40;
                    }
                    if (i)   /* undo schedule round i-1: (k_i, l_i) -> (k_{i-1}, l_{i-1}) */
                        for (int j = 0; j < LANES; j++) {
                            uint64_t t = k[j] ^ l[j];
                            uint64_t kp = ((t >> 3) | (t << 37)) & M40;
                            uint64_t u = ((l[j] ^ (uint64_t)(i - 1)) - kp) & M40;
                            l[j] = ((u << 8) | (u >> 32)) & M40;
                            k[j] = kp;
                        }
                }
                for (int j = 0; j < LANES; j++) any |= (uint64_t)(((a[j] ^ want) & 0xFFFFFFFFull) == 0) << j;
#endif
                if (__builtin_expect(any != 0, 0)) {
                    for (int j = 0; j < LANES; j++)
                        if (any >> j & 1)
                            if (confirm((uint32_t)s, pos0 + (uint32_t)j, k0[j], l0[j])) {
                                atomic_fetch_add(&hits, 1);
                                if (G.stop_on_first) atomic_store(&stop_flag, 1);
                            }
                }
            }
        }
        atomic_fetch_add(&keys_done, (s1 - s0 + 1) * LANES);
    }
    return NULL;
}

/* Units are handed out in increasing order and a thread finishes its unit before taking the next,
 * so everything below the smallest unit still held by any thread is complete. */
static uint64_t resume_units(void) {
    uint64_t lo = UINT64_MAX;
    for (int i = 0; i < G.nthreads; i++) { uint64_t u = atomic_load(&in_flight[i]); if (u < lo) lo = u; }
    return lo < n_units ? lo : n_units;
}

static void usage(void) {
    fprintf(stderr,
        "usage: oracle_scan --type3 HEX --badge-id 0xNNNN --dump-once HHHH [options]\n"
        "  --type3 HEX          type-3 frame (21 bytes, Smash? header) or its 10-byte block\n"
        "  --type4 HEX          matching type-4 frame/block; strongly confirms a hit\n"
        "  --badge-id N         id of the badge being charged (from its dump)\n"
        "  --dump-once HHHH     the two once bytes from the dump sent just before the request\n"
        "  --credits A,B,..     candidate prices (default: every price in the 2022 table)\n"
        "  --start N --end N    seed32 range, inclusive (default 0 .. 0xffffffff)\n"
        "  --seeds A,B,..       test only these seeds\n"
        "  --keys-per-seed N    session positions to try, 0..N-1 (default 104; the 2022 maximum was 99)\n"
        "  --first-key N        start at session position N (default 0)\n"
        "  --seed-major         old order: finish each seed before the next (default is position-major)\n"
        "  --skip-units N       resume a run: skip the first N work units (printed in the progress line)\n"
        "  --threads N          default: all cores\n"
        "  --all                keep going after the first match\n"
        "  --selftest           run the built-in vectors and exit\n");
}

static int selftest(void) {
    /* vending log vector, cyphercon_ir/decoded_credit_spent */
    static const uint8_t key[10] = {0xe9,0x2f,0xd2,0x28,0x7e,0xdc,0xa7,0xe2,0xb1,0x8c};
    static const uint8_t pt[10]  = {0x02,0x0D,0x99,0x44,0x00,0x02,0x5B,0xCE,0xFC,0xED};
    static const uint8_t ct[10]  = {0x82,0x36,0x28,0x97,0xD7,0xBB,0xD2,0xAC,0x86,0xCF};
    uint64_t rk[SPECK_ROUNDS];
    speck40_schedule(load40(key), load40(key + 5), rk);
    uint64_t y = load40(pt), x = load40(pt + 5);
    speck40_encrypt(rk, &y, &x);
    if (y != load40(ct) || x != load40(ct + 5)) { puts("selftest: encrypt FAILED"); return 1; }
    speck40_decrypt(rk, &y, &x);
    if (y != load40(pt) || x != load40(pt + 5)) { puts("selftest: decrypt FAILED"); return 1; }
    /* perl -e 'srand(4245513479); printf "%02x", int(rand(255)) for 1..10' */
    static const uint8_t k428[10] = {0x27,0xde,0x61,0x43,0x13,0xf7,0x0a,0x41,0x47,0xea};
    uint64_t s = lcg_seed(4245513479u);
    for (int i = 0; i < 10; i++) { s = lcg_step(s); if (lcg_byte255(s) != k428[i]) { puts("selftest: rng FAILED"); return 1; } }
    /* jump tables agree with stepping */
    uint64_t a = lcg_seed(12345), bq = a; jump_t j = jump_n(1000);
    for (int i = 0; i < 1000; i++) a = lcg_step(a);
    if (((j.a * bq + j.c) & M48) != a) { puts("selftest: jump FAILED"); return 1; }
    puts("selftest: ok");
    return 0;
}

int main(int argc, char **argv) {
    static const uint16_t default_cred[] = {1, 10, 15, 25, 37, 50, 75, 0x1000};
    uint8_t blk[10];
    const char *seeds_arg = NULL;
    int have3 = 0, have_id = 0, have_once = 0, cred_given = 0, t4_id = -1;
    uint64_t num = 0;
    G.keys_per_seed = 104; G.seed_lo = 0; G.seed_hi = 0xFFFFFFFFull; G.stop_on_first = 1;
    G.nthreads = (int)sysconf(_SC_NPROCESSORS_ONLN);

    for (int i = 1; i < argc; i++) {
        const char *o = argv[i];
        const char *v = (i + 1 < argc) ? argv[i + 1] : NULL;
        if (!strcmp(o, "--selftest")) return selftest();
        else if (!strcmp(o, "--help") || !strcmp(o, "-h")) { usage(); return 0; }
        else if (!strcmp(o, "--all")) G.stop_on_first = 0;
        else if (!strcmp(o, "--seed-major")) G.seed_major = 1;
        else if (!strcmp(o, "--quiet")) G.quiet = 1;
        else if (!v) { usage(); return 2; }
        else if (!strcmp(o, "--type3")) { if (parse_block(v, blk) || (frame_type >= 0 && frame_type != 3)) { fprintf(stderr, "bad --type3 (need 20 hex digits or a whole type-3 frame)\n"); return 2; } G.c3y = load40(blk); G.c3x = load40(blk + 5); have3 = 1; i++; }
        else if (!strcmp(o, "--type4")) { if (parse_block(v, blk) || (frame_type >= 0 && frame_type != 4)) { fprintf(stderr, "bad --type4 (need 20 hex digits or a whole type-4 frame)\n"); return 2; } t4_id = frame_id; G.c4y = load40(blk); G.c4x = load40(blk + 5); G.have_c4 = 1; i++; }
        else if (!strcmp(o, "--badge-id")) { if (parse_id(v, &num)) { fprintf(stderr, "bad --badge-id '%s': write 0x01b5 or 437\n", v); return 2; } G.badge_id = (uint16_t)num; have_id = 1; i++; }
        else if (!strcmp(o, "--dump-once")) { if (strlen(v) != 4 || parse_num(v, 16, 0xFFFF, &num)) { fprintf(stderr, "bad --dump-once '%s': exactly four hex digits\n", v); return 2; } G.once = (uint16_t)num; have_once = 1; i++; }
        else if (!strcmp(o, "--credits")) {
            char *dup = strdup(v), *tok, *sv; G.ncred = 0;
            for (tok = strtok_r(dup, ",", &sv); tok; tok = strtok_r(NULL, ",", &sv)) {
                if (G.ncred == MAX_CREDITS || parse_num(tok, 0, 0xFFFF, &num)) { fprintf(stderr, "bad --credits (at most %d values, each 0..65535)\n", MAX_CREDITS); return 2; }
                G.cred[G.ncred++] = (uint16_t)num;
            }
            free(dup); cred_given = 1; i++;
        }
        else if (!strcmp(o, "--start")) { if (parse_num(v, 0, 0xFFFFFFFFull, &G.seed_lo)) { fprintf(stderr, "bad --start\n"); return 2; } i++; }
        else if (!strcmp(o, "--end")) { if (parse_num(v, 0, 0xFFFFFFFFull, &G.seed_hi)) { fprintf(stderr, "bad --end\n"); return 2; } i++; }
        else if (!strcmp(o, "--seeds")) { seeds_arg = v; i++; }
        else if (!strcmp(o, "--keys-per-seed")) { if (parse_num(v, 0, 1u << 20, &num)) { fprintf(stderr, "bad --keys-per-seed\n"); return 2; } G.keys_per_seed = (uint32_t)num; i++; }
        else if (!strcmp(o, "--first-key")) { if (parse_num(v, 0, 1u << 20, &num)) { fprintf(stderr, "bad --first-key\n"); return 2; } G.first_key = (uint32_t)num; i++; }
        else if (!strcmp(o, "--skip-units")) { G.skip_units = strtoull(v, NULL, 0); i++; }
        else if (!strcmp(o, "--threads")) { if (parse_num(v, 0, 1024, &num)) { fprintf(stderr, "bad --threads\n"); return 2; } G.nthreads = (int)num; i++; }
        else { usage(); return 2; }
    }
    if (!have3 || !have_id || !have_once) { usage(); return 2; }
    if (t4_id >= 0 && t4_id != G.badge_id) { fprintf(stderr, "--badge-id 0x%04x is not the sender of the type-4 frame (0x%04x)\n", G.badge_id, t4_id); return 2; }
    /* Without type-4 the price is the only extra filter, so fall back to the price table. With type-4
     * (64 more bits) an unlisted price must not hide the key: the designer test tool charges 2. */
    if (!cred_given && !G.have_c4) { G.ncred = (int)(sizeof default_cred / sizeof default_cred[0]); memcpy(G.cred, default_cred, sizeof default_cred); }
    if (G.seed_hi > 0xFFFFFFFFull) G.seed_hi = 0xFFFFFFFFull;
    if (G.seed_lo > G.seed_hi) { fprintf(stderr, "--start is above --end\n"); return 2; }
    if (G.nthreads < 1) G.nthreads = 1;
    G.first_key -= G.first_key % LANES;
    if (G.keys_per_seed <= G.first_key) G.keys_per_seed = G.first_key + LANES;
    n_blocks = (G.keys_per_seed - G.first_key + LANES - 1) / LANES;
    G.keys_per_seed = G.first_key + (uint32_t)n_blocks * LANES;

    G.y_known32 = (uint64_t)(G.badge_id >> 8) | ((uint64_t)(G.badge_id & 0xFF) << 8) |
                  ((uint64_t)(G.once >> 8) << 16) | ((uint64_t)(G.once & 0xFF) << 24);
    pos_jump = malloc(sizeof *pos_jump * n_blocks * LANES);
    for (uint64_t p = 0; p < n_blocks * LANES; p++) pos_jump[p] = jump_n(10ull * (G.first_key + p));

    double t0 = now_s();
    if (seeds_arg) {
        char *dup = strdup(seeds_arg), *tok, *sv; int n = 0;
        for (tok = strtok_r(dup, ",", &sv); tok; tok = strtok_r(NULL, ",", &sv)) {
            G.seed_lo = G.seed_hi = strtoull(tok, NULL, 0) & 0xFFFFFFFFull;
            n_chunks = 1; n_units = n_blocks;
            atomic_store(&next_unit, 0); atomic_store(&stop_flag, 0);
            worker(NULL); n++;
        }
        free(dup);
        fprintf(stderr, "tested %d seed(s) x positions %u..%u, %d match(es), %.3fs\n", n, G.first_key, G.keys_per_seed - 1, atomic_load(&hits), now_s() - t0);
        return atomic_load(&hits) ? 0 : 1;
    }

    const uint64_t n_seeds = G.seed_hi - G.seed_lo + 1;
    n_chunks = (n_seeds + (1ull << CHUNK_BITS) - 1) >> CHUNK_BITS;
    n_units = n_chunks * n_blocks;
    const double total_keys = (double)n_seeds * (double)(n_blocks * LANES);
    if (G.skip_units > n_units) G.skip_units = n_units;
    atomic_store(&next_unit, G.skip_units);
    if (!G.quiet)
        fprintf(stderr, "scanning seeds %" PRIu64 "..%" PRIu64 " x positions %u..%u, %s order, %d threads (badge 0x%04x once %04x)\n",
                G.seed_lo, G.seed_hi, G.first_key, G.keys_per_seed - 1, G.seed_major ? "seed-major" : "position-major",
                G.nthreads, G.badge_id, G.once);
    pthread_t *th = calloc((size_t)G.nthreads, sizeof *th);
    int started = 0;
    in_flight = calloc((size_t)G.nthreads, sizeof *in_flight);
    for (int i = 0; i < G.nthreads; i++) atomic_store(&in_flight[i], G.skip_units);
    for (int i = 0; i < G.nthreads; i++) started += pthread_create(&th[i], NULL, worker, &in_flight[i]) == 0;
    if (!started) { fprintf(stderr, "could not start any thread\n"); return 3; }

    /* progress on stderr; "resume" is a unit count every thread has certainly passed */
    for (int tick = 0;; tick++) {
        struct timespec ts = {0, 50 * 1000 * 1000}; nanosleep(&ts, NULL);
        uint64_t issued = atomic_load(&next_unit);
        if (issued >= n_units + (uint64_t)G.nthreads || atomic_load(&stop_flag)) break;
        if (issued >= n_units) { /* all handed out: wait for the last units to be counted */
            if ((double)atomic_load(&keys_done) + (double)G.skip_units * LANES * (1ull << CHUNK_BITS) >= total_keys) break;
        }
        if (G.quiet || tick % 40 != 39) continue;
        double d = (double)atomic_load(&keys_done), el = now_s() - t0;
        double frac = (double)(issued < n_units ? issued : n_units) / (double)n_units;
        uint64_t pos_now = G.seed_major ? G.keys_per_seed - 1 : G.first_key + (uint32_t)((issued < n_units ? issued : n_units - 1) / n_chunks) * LANES;
        fprintf(stderr, "\r%5.1f%%  position %s%" PRIu64 "  %.1fM keys/s  elapsed %.0fs  worst-case eta %.0fs  resume --skip-units %" PRIu64 "   ",
                100.0 * frac, G.seed_major ? "<=" : "", pos_now, d / el / 1e6, el,
                d > 0 ? el * ((total_keys - (double)G.skip_units * LANES * (1ull << CHUNK_BITS)) / d - 1.0) : 0.0,
                resume_units());
    }
    for (int i = 0; i < started; i++) pthread_join(th[i], NULL);
    double el = now_s() - t0;
    double d = (double)atomic_load(&keys_done);
    fprintf(stderr, "\n%s: %.3e keys tried of %.3e, %.1fs, %.1fM keys/s, %d match(es)\n",
            atomic_load(&hits) ? "done" : "no match", d, total_keys, el, d / el / 1e6, atomic_load(&hits));
    free(th);
    return atomic_load(&hits) ? 0 : 1;
}
