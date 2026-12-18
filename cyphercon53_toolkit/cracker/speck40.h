/* Speck round function on 40-bit words, 80-bit key, 26 rounds: the Cyphercon 5.3 badge cipher.
 *
 * Block b[0..9]: y = b[0..4] little-endian, x = b[5..9] little-endian. Key likewise
 * (k = key[0..4], l = key[5..9]). See analysis/proto/speck.py for the derivation.
 */
#ifndef SPECK40_H
#define SPECK40_H
#include <stdint.h>

#define SPECK_ROUNDS 26
#define M40 0xFFFFFFFFFFull

static inline uint64_t ror8_40(uint64_t v) { return ((v >> 8) | (v << 32)) & M40; }
static inline uint64_t rol8_40(uint64_t v) { return ((v << 8) | (v >> 32)) & M40; }
static inline uint64_t rol3_40(uint64_t v) { return ((v << 3) | (v >> 37)) & M40; }
static inline uint64_t ror3_40(uint64_t v) { return ((v >> 3) | (v << 37)) & M40; }

static inline uint64_t load40(const uint8_t *p) {
    return (uint64_t)p[0] | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) | ((uint64_t)p[4] << 32);
}
static inline void store40(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24); p[4] = (uint8_t)(v >> 32);
}

static inline void speck40_schedule(uint64_t k, uint64_t l, uint64_t rk[SPECK_ROUNDS]) {
    for (int i = 0; i < SPECK_ROUNDS; i++) {
        rk[i] = k;
        l = ((k + ror8_40(l)) & M40) ^ (uint64_t)i;
        k = rol3_40(k) ^ l;
    }
}

static inline void speck40_encrypt(const uint64_t rk[SPECK_ROUNDS], uint64_t *y, uint64_t *x) {
    uint64_t a = *y, b = *x;
    for (int i = 0; i < SPECK_ROUNDS; i++) {
        b = ((a + ror8_40(b)) & M40) ^ rk[i];
        a = rol3_40(a) ^ b;
    }
    *y = a; *x = b;
}

static inline void speck40_decrypt(const uint64_t rk[SPECK_ROUNDS], uint64_t *y, uint64_t *x) {
    uint64_t a = *y, b = *x;
    for (int i = SPECK_ROUNDS - 1; i >= 0; i--) {
        a = ror3_40(a ^ b);
        b = rol8_40(((b ^ rk[i]) - a) & M40);
    }
    *y = a; *x = b;
}

/* Perl >= 5.20 rand(): drand48 with a 32-bit seed. */
#define LCG_A 0x5DEECE66Dull
#define LCG_C 0xBull
#define M48 0xFFFFFFFFFFFFull
static inline uint64_t lcg_seed(uint32_t s) { return ((uint64_t)s << 16) | 0x330E; }
static inline uint64_t lcg_step(uint64_t x) { return (x * LCG_A + LCG_C) & M48; }
/* int(rand(255)) for the state after the step */
static inline uint8_t lcg_byte255(uint64_t x) { return (uint8_t)((x * 255) >> 48); }

#endif
