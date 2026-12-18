/* gpu_scan: the same search as oracle_scan, on the Apple GPU through Metal.
 *
 * The GPU does only the cheap-to-state part: for every (seed32, key index) derive the key,
 * decrypt the type-3 block and compare the 32 known bits (badge id + badge once). Survivors
 * (about one per 2^32 candidates) come back to the CPU, which applies the full checks with the
 * same code as oracle_scan (checksum, price, type-4 cross-check).
 *
 * The shader is compiled from the string below at run time, so only the Command Line Tools
 * are needed.    Build: make gpu_scan     Run: ./gpu_scan --help
 */
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "speck40.h"

/* 40-bit words are carried as (lo: 32 bits, hi: 8 bits) so every operation is native 32-bit
 * work on the GPU; only the generator multiply is 64-bit. */
static NSString *const kShader = @
"#include <metal_stdlib>\n"
"using namespace metal;\n"
"struct Params { ulong c3y; ulong c3x; ulong ja; ulong jc; uint want; uint base; uint keys; uint max_hits; uint key0; uint pad0; uint pad1; uint pad2; };\n"
"constant ulong LA = 0x5DEECE66DUL;\n"
"constant ulong M48 = 0xFFFFFFFFFFFFUL;\n"
"kernel void scan(constant Params &p [[buffer(0)]],\n"
"                 device atomic_uint *count [[buffer(1)]],\n"
"                 device uint *hits [[buffer(2)]],\n"
"                 uint gid [[thread_position_in_grid]]) {\n"
"    const uint seed = p.base + gid;\n"
"    const uint cyl = (uint)p.c3y, cyh = (uint)(p.c3y >> 32), cxl = (uint)p.c3x, cxh = (uint)(p.c3x >> 32);\n"
"    ulong st = ((((ulong)seed << 16) | 0x330EUL) * p.ja + p.jc) & M48;   /* jump to this pass's first position */\n"
"    const uint a25tl = cyl ^ cxl, a25th = cyh ^ cxh;\n"
"    const uint a25l = (a25tl >> 3) | (a25th << 29), a25h = (a25th >> 3) | ((a25tl & 7u) << 5);\n"
"    for (uint j = 0; j < p.keys; j++) {\n"
"        uint kl = 0, kh, ll = 0, lh;\n"
"        for (uint i = 0; i < 4; i++) { st = (st * LA + 0xBUL) & M48; kl |= (uint)(((st << 8) - st) >> 48) << (8 * i); }\n"
"        st = (st * LA + 0xBUL) & M48; kh = (uint)(((st << 8) - st) >> 48);\n"
"        for (uint i = 0; i < 4; i++) { st = (st * LA + 0xBUL) & M48; ll |= (uint)(((st << 8) - st) >> 48) << (8 * i); }\n"
"        st = (st * LA + 0xBUL) & M48; lh = (uint)(((st << 8) - st) >> 48);\n"
"        uint rkl[25], rkh[25];\n"
"        for (uint i = 0; i < 25; i++) {\n"
"            rkl[i] = kl; rkh[i] = kh;\n"
"            uint rl = (ll >> 8) | (lh << 24), rh = ll & 0xFFu;\n"
"            uint sl = kl + rl;\n"
"            lh = (kh + rh + (uint)(sl < kl)) & 0xFFu;\n"
"            ll = sl ^ i;\n"
"            uint tl = (kl << 3) | (kh >> 5), th = ((kh << 3) | (kl >> 29)) & 0xFFu;\n"
"            kl = tl ^ ll; kh = th ^ lh;\n"
"        }\n"
"        /* round 25: a-half is key independent (a25l/a25h hoisted), b uses k25 = (kl,kh) */\n"
"        uint al = a25l, ah = a25h;\n"
"        uint xl = cxl ^ kl, xh = cxh ^ kh;\n"
"        uint dl = xl - al, dh = (xh - ah - (uint)(xl < al)) & 0xFFu;\n"
"        uint bh = dl >> 24, bl = (dl << 8) | dh;\n"
"        for (int i = 24; i >= 1; i--) {\n"
"            uint tl = al ^ bl, th = ah ^ bh;\n"
"            al = (tl >> 3) | (th << 29); ah = (th >> 3) | ((tl & 7u) << 5);\n"
"            xl = bl ^ rkl[i]; xh = bh ^ rkh[i];\n"
"            dl = xl - al; dh = (xh - ah - (uint)(xl < al)) & 0xFFu;\n"
"            bh = dl >> 24; bl = (dl << 8) | dh;\n"
"        }\n"
"        /* round 0: only the low 32 bits of y are compared; they need no round key */\n"
"        { uint tl = al ^ bl, th = ah ^ bh; al = (tl >> 3) | (th << 29); }\n"
"        if (al == p.want) {\n"
"            uint n = atomic_fetch_add_explicit(count, 1, memory_order_relaxed);\n"
"            if (n < p.max_hits) { hits[2 * n] = seed; hits[2 * n + 1] = p.key0 + j; }\n"
"        }\n"
"    }\n"
"}\n";

typedef struct { uint64_t c3y, c3x, ja, jc; uint32_t want, base, keys, max_hits, key0, pad0, pad1, pad2; } Params;

/* affine jump for "advance n generator steps" */
static void jump_n(uint64_t n, uint64_t *ja, uint64_t *jc) {
    uint64_t ra = 1, rc = 0, sa = LCG_A, sc = LCG_C;
    while (n) {
        if (n & 1) { rc = (sa * rc + sc) & M48; ra = (sa * ra) & M48; }
        sc = (sa * sc + sc) & M48; sa = (sa * sa) & M48;
        n >>= 1;
    }
    *ja = ra; *jc = rc;
}

#define MAX_HITS 4096
#define MAX_CREDITS 16

static uint64_t c3y, c3x, c4y, c4x;
static int have_c4, ncred;
static uint16_t cred[MAX_CREDITS];

static double now_s(void) { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return ts.tv_sec + ts.tv_nsec * 1e-9; }

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static int frame_type = -1, frame_id = -1;   /* set when a whole frame was given */
static int parse_block(const char *s, uint8_t out[10]) {
    uint8_t buf[64]; size_t n = 0; int hi = -1;
    for (; *s; s++) { int v = hexval((unsigned char)*s); if (v < 0) continue;
        if (hi < 0) hi = v; else { if (n >= sizeof buf) return -1; buf[n++] = (uint8_t)(hi << 4 | v); hi = -1; } }
    frame_type = frame_id = -1;
    if (hi >= 0) return -1;                                  /* odd number of hex digits, e.g. a 0x prefix */
    if (n == 10) { memcpy(out, buf, 10); return 0; }
    if (n == 21 && memcmp(buf, "Smash?", 6) == 0) {
        unsigned sum = 0; for (size_t i = 0; i < n; i++) sum += buf[i];
        if (sum & 0xFF) { fprintf(stderr, "frame checksum is wrong\n"); return -1; }
        frame_type = buf[7]; frame_id = buf[8] << 8 | buf[9];
        memcpy(out, buf + 10, 10); return 0;
    }
    return -1;
}
static int parse_num(const char *s, int base, uint64_t max, uint64_t *out) {
    char *end; errno = 0;
    if (!*s || *s == '-' || *s == '+' || *s == ' ') return -1;
    unsigned long long v = strtoull(s, &end, base);
    if (errno || end == s || *end || v > max) return -1;
    *out = v; return 0;
}

/* identical acceptance rule to oracle_scan's confirm() */
static int confirm(uint32_t seed, uint32_t idx) {
    uint64_t x = lcg_seed(seed); uint8_t key[10];
    for (uint32_t s = 0; s < 10 * idx; s++) x = lcg_step(x);
    for (int i = 0; i < 10; i++) { x = lcg_step(x); key[i] = lcg_byte255(x); }
    uint64_t rk[SPECK_ROUNDS];
    speck40_schedule(load40(key), load40(key + 5), rk);
    uint64_t y = c3y, xx = c3x; speck40_decrypt(rk, &y, &xx);
    uint8_t p[10]; store40(p, y); store40(p + 5, xx);
    unsigned sum = 0; for (int i = 0; i < 10; i++) sum += p[i];
    if (sum & 0xFF) return 0;
    uint16_t cr = (uint16_t)(p[4] << 8 | p[5]); int ok = 0;
    for (int i = 0; i < ncred; i++) if (cred[i] == cr) ok = 1;
    if (ncred && !ok) return 0;
    if (have_c4) {
        uint64_t y4 = c4y, x4 = c4x; speck40_decrypt(rk, &y4, &x4);
        uint8_t q[10]; store40(q, y4); store40(q + 5, x4);
        unsigned s4 = 0; for (int i = 0; i < 10; i++) s4 += q[i];
        if ((s4 & 0xFF) || q[0] != p[0] || q[1] != p[1] || q[2] != p[6] || q[3] != p[7] || q[4] != p[8] || q[5] != p[4] || q[6] != p[5]) return 0;
    }
    printf("MATCH seed32=%" PRIu32 " (0x%08" PRIx32 ") key_index=%" PRIu32 " key=", seed, seed, idx);
    for (int i = 0; i < 10; i++) printf("%02x", key[i]);
    printf(" type3_plain=");
    for (int i = 0; i < 10; i++) printf("%02x", p[i]);
    printf(" credits=%u vendo_once=%02x%02x%02x\n", cr, p[6], p[7], p[8]);
    fflush(stdout);
    return 1;
}

static void usage(void) {
    fprintf(stderr,
        "usage: gpu_scan --type3 HEX --badge-id 0xNNNN --dump-once HHHH [--type4 HEX] [--credits A,B,..]\n"
        "                [--start N] [--end N] [--keys-per-seed N] [--first-key N] [--pass-keys N]\n"
        "                [--batch-bits N] [--all] [--quiet]\n"
        "Same inputs and output lines as oracle_scan. Order is position-major: session positions\n"
        "0..pass-1 for every seed, then the next pass (default 8 positions per pass).\n");
}

int main(int argc, char **argv) {
    @autoreleasepool {
        static const uint16_t default_cred[] = {1, 10, 15, 25, 37, 50, 75, 0x1000};
        uint8_t blk[10]; int have3 = 0, have_id = 0, have_once = 0, all = 0, quiet = 0, batch_bits = 24;
        uint16_t badge_id = 0, once = 0; uint32_t keys = 104, first_key = 0, pass_keys = 8; uint64_t lo = 0, hi = 0xFFFFFFFFull, pass_start = 0, num = 0; int cred_given = 0, t4_id = -1;
        for (int i = 1; i < argc; i++) {
            const char *o = argv[i]; const char *v = (i + 1 < argc) ? argv[i + 1] : NULL;
            if (!strcmp(o, "--all")) all = 1;
            else if (!strcmp(o, "--quiet")) quiet = 1;
            else if (!strcmp(o, "--help")) { usage(); return 0; }
            else if (!v) { usage(); return 2; }
            else if (!strcmp(o, "--type3")) { if (parse_block(v, blk) || (frame_type >= 0 && frame_type != 3)) { fprintf(stderr, "bad --type3\n"); return 2; } c3y = load40(blk); c3x = load40(blk + 5); have3 = 1; i++; }
            else if (!strcmp(o, "--type4")) { if (parse_block(v, blk) || (frame_type >= 0 && frame_type != 4)) { fprintf(stderr, "bad --type4\n"); return 2; } t4_id = frame_id; c4y = load40(blk); c4x = load40(blk + 5); have_c4 = 1; i++; }
            else if (!strcmp(o, "--badge-id")) { if ((v[0] == '0' && v[1] && v[1] != 'x' && v[1] != 'X') || parse_num(v, 0, 0xFFFF, &num)) { fprintf(stderr, "bad --badge-id '%s': write 0x01b5 or 437\n", v); return 2; } badge_id = (uint16_t)num; have_id = 1; i++; }
            else if (!strcmp(o, "--dump-once")) { if (strlen(v) != 4 || parse_num(v, 16, 0xFFFF, &num)) { fprintf(stderr, "bad --dump-once '%s': exactly four hex digits\n", v); return 2; } once = (uint16_t)num; have_once = 1; i++; }
            else if (!strcmp(o, "--credits")) { char *d = strdup(v), *t, *sv; ncred = 0;
                for (t = strtok_r(d, ",", &sv); t; t = strtok_r(NULL, ",", &sv)) {
                    if (ncred == MAX_CREDITS || parse_num(t, 0, 0xFFFF, &num)) { fprintf(stderr, "bad --credits\n"); return 2; }
                    cred[ncred++] = (uint16_t)num; }
                free(d); cred_given = 1; i++; }
            else if (!strcmp(o, "--start")) { lo = strtoull(v, NULL, 0); i++; }
            else if (!strcmp(o, "--end")) { hi = strtoull(v, NULL, 0); i++; }
            else if (!strcmp(o, "--keys-per-seed")) { keys = (uint32_t)strtoul(v, NULL, 0); i++; }
            else if (!strcmp(o, "--batch-bits")) { if (parse_num(v, 0, 30, &num) || num < 8) { fprintf(stderr, "--batch-bits must be 8..30\n"); return 2; } batch_bits = (int)num; i++; }
            else if (!strcmp(o, "--pass-start")) { if (parse_num(v, 0, 0xFFFFFFFFull, &pass_start)) { fprintf(stderr, "bad --pass-start\n"); return 2; } i++; }
            else if (!strcmp(o, "--first-key")) { first_key = (uint32_t)strtoul(v, NULL, 0); i++; }
            else if (!strcmp(o, "--pass-keys")) { pass_keys = (uint32_t)strtoul(v, NULL, 0); i++; }
            else { usage(); return 2; }
        }
        if (!have3 || !have_id || !have_once) { usage(); return 2; }
        if (!cred_given && !have_c4) { ncred = (int)(sizeof default_cred / sizeof default_cred[0]); memcpy(cred, default_cred, sizeof default_cred); }
        if (t4_id >= 0 && t4_id != badge_id) { fprintf(stderr, "--badge-id 0x%04x is not the sender of the type-4 frame (0x%04x)\n", badge_id, t4_id); return 2; }
        if (hi > 0xFFFFFFFFull) hi = 0xFFFFFFFFull;
        uint32_t want = (uint32_t)(badge_id >> 8) | ((uint32_t)(badge_id & 0xFF) << 8) | ((uint32_t)(once >> 8) << 16) | ((uint32_t)(once & 0xFF) << 24);

        id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
        if (!dev) { fprintf(stderr, "no Metal device\n"); return 3; }
        NSError *err = nil;
        id<MTLLibrary> lib = [dev newLibraryWithSource:kShader options:[MTLCompileOptions new] error:&err];
        if (!lib) { fprintf(stderr, "shader compile failed: %s\n", err.localizedDescription.UTF8String); return 3; }
        id<MTLComputePipelineState> pso = [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"scan"] error:&err];
        if (!pso) { fprintf(stderr, "pipeline failed: %s\n", err.localizedDescription.UTF8String); return 3; }
        id<MTLCommandQueue> q = [dev newCommandQueue];
        id<MTLBuffer> bp = [dev newBufferWithLength:sizeof(Params) options:MTLResourceStorageModeShared];
        id<MTLBuffer> bc = [dev newBufferWithLength:sizeof(uint32_t) options:MTLResourceStorageModeShared];
        id<MTLBuffer> bh = [dev newBufferWithLength:2 * MAX_HITS * sizeof(uint32_t) options:MTLResourceStorageModeShared];
        if (pass_keys < 1) pass_keys = 1;
        if (keys <= first_key) keys = first_key + pass_keys;
        if (lo > hi) { fprintf(stderr, "--start is above --end\n"); return 2; }
        if (!quiet) fprintf(stderr, "device: %s, seeds %" PRIu64 "..%" PRIu64 " x positions %u..%u, %u per pass, batch 2^%d seeds\n",
                            dev.name.UTF8String, lo, hi, first_key, keys - 1, pass_keys, batch_bits);

        const uint64_t batch = 1ull << batch_bits, n_seeds = hi - lo + 1;
        const double total = (double)n_seeds * (double)(keys - first_key);
        NSUInteger tg = pso.maxTotalThreadsPerThreadgroup;
        double t0 = now_s(), last = t0, done = 0; int matches = 0; uint64_t survivors = 0; int stop = 0;
        for (uint32_t k0 = first_key; k0 < keys && !stop; k0 += pass_keys) {
            uint32_t nk = (keys - k0 < pass_keys) ? keys - k0 : pass_keys;
            uint64_t ja, jc; jump_n(10ull * k0, &ja, &jc);
            /* --pass-start applies to the first pass only: later passes cover the whole seed range again */
            for (uint64_t s = (k0 == first_key && pass_start > lo) ? pass_start : lo; s <= hi; s += batch) {
                uint64_t n = (hi - s + 1 < batch) ? hi - s + 1 : batch;
                Params *P = (Params *)bp.contents;
                memset(P, 0, sizeof *P);
                P->c3y = c3y; P->c3x = c3x; P->ja = ja; P->jc = jc; P->want = want; P->base = (uint32_t)s;
                P->keys = nk; P->max_hits = MAX_HITS; P->key0 = k0;
                *(uint32_t *)bc.contents = 0;
                id<MTLCommandBuffer> cb = [q commandBuffer];
                id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
                [enc setComputePipelineState:pso];
                [enc setBuffer:bp offset:0 atIndex:0];
                [enc setBuffer:bc offset:0 atIndex:1];
                [enc setBuffer:bh offset:0 atIndex:2];
                [enc dispatchThreads:MTLSizeMake((NSUInteger)n, 1, 1) threadsPerThreadgroup:MTLSizeMake(tg, 1, 1)];
                [enc endEncoding];
                [cb commit];
                [cb waitUntilCompleted];
                if (cb.error) { fprintf(stderr, "\nGPU error: %s\n", cb.error.localizedDescription.UTF8String); return 3; }
                uint32_t c = *(uint32_t *)bc.contents;
                if (c > MAX_HITS) { fprintf(stderr, "\nhit buffer overflow (%u); lower --batch-bits\n", c); return 3; }
                const uint32_t *H = (const uint32_t *)bh.contents;
                survivors += c;
                for (uint32_t i = 0; i < c; i++) matches += confirm(H[2 * i], H[2 * i + 1]);
                done += (double)n * nk;
                double t = now_s();
                if (!quiet && t - last > 2.0) {
                    last = t;
                    fprintf(stderr, "\r%5.1f%%  positions %u..%u  %.1fM keys/s  elapsed %.0fs  worst-case eta %.0fs  resume --first-key %u --pass-start %" PRIu64 "   ",
                            100.0 * done / total, k0, k0 + nk - 1, done / (t - t0) / 1e6, t - t0, (t - t0) * (total / done - 1), k0, s + n);
                }
                if (matches && !all) { stop = 1; break; }
                if (s + n - 1 >= hi) break;
            }
        }
        double el = now_s() - t0;
        fprintf(stderr, "\n%s: %.3e keys tried of %.3e, %.1fs, %.1fM keys/s, %" PRIu64 " GPU survivors, %d match(es)\n",
                matches ? "done" : "no match", done, total, el, done / el / 1e6, survivors, matches);
        return matches ? 0 : 1;
    }
}
