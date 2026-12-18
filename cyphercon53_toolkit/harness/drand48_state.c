/* drand48_state: recover the 48-bit state of Perl's rand() from a run of small outputs.
 *
 * Perl (5.20 and later) implements rand() as its own drand48:
 *     X' = (X * 0x5DEECE66D + 0xB) mod 2^48,   rand(n) = n * X' / 2^48
 * so int(rand(n)) is the top few bits of the state. One output of int(rand(10)) leaves 2^48 / 10
 * states; about fifteen of them leave one. This tool finds that state without knowing the seed or
 * how many draws were made before the first observation.
 *
 * usage: drand48_state T:N:V [T:N:V ...]
 *     T  index of the draw, counted from the first observation (the first must be 0; gaps are
 *        allowed and stand for draws whose result was not seen)
 *     N  the argument of int(rand(N)) for that draw
 *     V  the value that came out
 * output: one line "STATE <decimal>" per state consistent with every observation. The state printed
 *     is the generator state right after draw 0. Then a line "done: <n> state(s), <seconds>s".
 *
 * Method (meet in the middle on the two 24-bit halves of the state):
 *     X_t = A^t * X_0 + c_t (mod 2^48). Write X_0 = H * 2^24 + L. The H part of X_t is
 *     (A^t * H mod 2^24) * 2^24: it has no low bits, so the top 24 bits of X_t are exactly
 *         (A^t * H  +  top24(A^t * L + c_t))  mod 2^24
 *     with no carry to guess. Observation 0 limits H to 2^24 / N values. Those are put into buckets
 *     by the top three bits of A^t * H for seven further observations; every L then looks up only
 *     the buckets its own seven intervals can reach, and survivors are checked against everything.
 *
 * Build: cc -O3 -pthread -o drand48_state drand48_state.c
 */
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define MASK48 ((1ULL << 48) - 1)
#define MASK24 ((1ULL << 24) - 1)
#define MULT 0x5DEECE66DULL
#define INCR 0xBULL
#define MAXOBS 256
#define DIMS 7           /* bucket dimensions */
#define CELL_SHIFT 21    /* cells of 2^21: three bits per dimension */

typedef struct {
    uint64_t t, n, v;
    uint64_t a, c;       /* X_t = a * X_0 + c mod 2^48 */
    uint64_t lo, hi;     /* inclusive range of X_t */
    uint32_t tlo, w;     /* top-24 range starts at tlo, inclusive width w */
    uint32_t a24;
} obs_t;

static obs_t obs[MAXOBS];
static int nobs;
static int dim[DIMS];    /* observation index used for each bucket dimension */
static uint32_t *bucket_start, *bucket_items;
static pthread_mutex_t out_lock = PTHREAD_MUTEX_INITIALIZER;
static int found;

static int consistent(uint64_t x0) {
    for (int j = 0; j < nobs; j++) {
        uint64_t x = (obs[j].a * x0 + obs[j].c) & MASK48;
        if (((x * obs[j].n) >> 48) != obs[j].v) return 0;
    }
    return 1;
}

typedef struct { uint32_t l_from, l_to; } job_t;

static void *worker(void *arg) {
    job_t *job = (job_t *)arg;
    for (uint64_t l = job->l_from; l < job->l_to; l++) {
        uint32_t s[DIMS], cells[DIMS][2];
        int ncell[DIMS];
        for (int d = 0; d < DIMS; d++) {
            const obs_t *o = &obs[dim[d]];
            uint32_t q = (uint32_t)(((o->a * l + o->c) & MASK48) >> 24);
            s[d] = (o->tlo - q) & MASK24;
            uint32_t e = (s[d] + o->w) & MASK24;
            cells[d][0] = s[d] >> CELL_SHIFT;
            cells[d][1] = e >> CELL_SHIFT;
            ncell[d] = cells[d][0] == cells[d][1] ? 1 : 2;
        }
        int idx[DIMS] = {0};
        for (;;) {
            uint32_t key = 0;
            for (int d = 0; d < DIMS; d++) key |= cells[d][idx[d]] << (3 * d);
            for (uint32_t p = bucket_start[key]; p < bucket_start[key + 1]; p++) {
                uint32_t h = bucket_items[p];
                int ok = 1;
                for (int d = 0; d < DIMS && ok; d++) {
                    uint32_t v = (uint32_t)(((uint64_t)obs[dim[d]].a24 * h) & MASK24);
                    if (((v - s[d]) & MASK24) > obs[dim[d]].w) ok = 0;
                }
                if (ok) {
                    uint64_t x0 = ((uint64_t)h << 24) | l;
                    if (consistent(x0)) {
                        pthread_mutex_lock(&out_lock);
                        printf("STATE %llu\n", (unsigned long long)x0);
                        found++;
                        pthread_mutex_unlock(&out_lock);
                    }
                }
            }
            int d = 0;
            while (d < DIMS && ++idx[d] == ncell[d]) idx[d++] = 0;
            if (d == DIMS) break;
        }
    }
    return NULL;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: drand48_state T:N:V [T:N:V ...]   (see the comment at the top of the source)\n");
        return 2;
    }
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (int i = 1; i < argc && nobs < MAXOBS; i++) {
        unsigned long long t, n, v;
        if (sscanf(argv[i], "%llu:%llu:%llu", &t, &n, &v) != 3 || n < 2 || n > 65535 || v >= n) {
            fprintf(stderr, "bad observation '%s'\n", argv[i]);
            return 2;
        }
        obs[nobs].t = t; obs[nobs].n = n; obs[nobs].v = v;
        nobs++;
    }
    if (obs[0].t != 0) { fprintf(stderr, "the first observation must have T = 0\n"); return 2; }
    for (int j = 0; j < nobs; j++) {
        if (j && obs[j].t <= obs[j - 1].t) { fprintf(stderr, "T must increase\n"); return 2; }
        uint64_t a = 1, c = 0;
        for (uint64_t k = 0; k < obs[j].t; k++) { a = (a * MULT) & MASK48; c = (c * MULT + INCR) & MASK48; }
        obs[j].a = a; obs[j].c = c; obs[j].a24 = (uint32_t)(a & MASK24);
        /* X in [ceil(v * 2^48 / n), ceil((v + 1) * 2^48 / n) - 1] */
        obs[j].lo = ((obs[j].v << 48) + obs[j].n - 1) / obs[j].n;
        obs[j].hi = (((obs[j].v + 1) << 48) + obs[j].n - 1) / obs[j].n - 1;
        obs[j].tlo = (uint32_t)(obs[j].lo >> 24);
        obs[j].w = (uint32_t)(obs[j].hi >> 24) - obs[j].tlo;
    }
    int nd = 0;
    for (int j = 1; j < nobs && nd < DIMS; j++)
        if (obs[j].w <= (1u << CELL_SHIFT)) dim[nd++] = j;
    if (nd < DIMS) {
        fprintf(stderr, "need at least %d observations with N >= 8 after the first\n", DIMS);
        return 2;
    }

    /* bucket every H allowed by observation 0 */
    uint32_t h_lo = obs[0].tlo, h_hi = obs[0].tlo + obs[0].w;
    uint32_t nh = h_hi - h_lo + 1, nbuckets = 1u << (3 * DIMS);
    bucket_start = calloc(nbuckets + 2, sizeof(uint32_t));
    bucket_items = malloc((size_t)nh * sizeof(uint32_t));
    uint32_t *keys = malloc((size_t)nh * sizeof(uint32_t));
    if (!bucket_start || !bucket_items || !keys) { fprintf(stderr, "out of memory\n"); return 1; }
    for (uint32_t i = 0; i < nh; i++) {
        uint32_t h = h_lo + i, key = 0;
        for (int d = 0; d < DIMS; d++)
            key |= (uint32_t)((((uint64_t)obs[dim[d]].a24 * h) & MASK24) >> CELL_SHIFT) << (3 * d);
        keys[i] = key;
        bucket_start[key + 2]++;
    }
    for (uint32_t k = 2; k < nbuckets + 2; k++) bucket_start[k] += bucket_start[k - 1];
    for (uint32_t i = 0; i < nh; i++) bucket_items[bucket_start[keys[i] + 1]++] = h_lo + i;
    free(keys);

    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    int nthreads = ncpu < 1 ? 1 : ncpu > 64 ? 64 : (int)ncpu;
    pthread_t th[64];
    job_t jobs[64];
    uint32_t per = (1u << 24) / nthreads;
    for (int i = 0; i < nthreads; i++) {
        jobs[i].l_from = i * per;
        jobs[i].l_to = i == nthreads - 1 ? (1u << 24) : (i + 1) * per;
        pthread_create(&th[i], NULL, worker, &jobs[i]);
    }
    for (int i = 0; i < nthreads; i++) pthread_join(th[i], NULL);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    printf("done: %d state(s), %.2fs\n", found, (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) / 1e9);
    return 0;
}
