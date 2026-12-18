#include "gauss.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------------ */
/* 384-bit unsigned integers, little-endian 64-bit words. Sizes stay well
 * inside the range (see lhbts_gauss_sample); overflow aborts.               */

#define W LHBTS_GAUSS_WORDS

typedef struct { uint64_t w[W]; } big;

static void overflow(void) {
    fprintf(stderr, "lhbts_gauss: 384-bit overflow\n");
    abort();
}

static big from_u128(u128 x) {
    big r = {{0}};
    r.w[0] = (uint64_t)x;
    r.w[1] = (uint64_t)(x >> 64);
    return r;
}

static int is_zero(const big *a) {
    for (int i = 0; i < W; i++)
        if (a->w[i]) return 0;
    return 1;
}

static int cmp(const big *a, const big *b) {
    for (int i = W - 1; i >= 0; i--)
        if (a->w[i] != b->w[i]) return a->w[i] < b->w[i] ? -1 : 1;
    return 0;
}

static unsigned bit_length(const big *a) {
    for (int i = W - 1; i >= 0; i--)
        if (a->w[i]) {
            unsigned bits = 0;
            while (bits < 64 && a->w[i] >> bits) bits++;
            return 64 * (unsigned)i + bits;
        }
    return 0;
}

/* r = a - b, for a >= b. */
static big sub(const big *a, const big *b) {
    big r;
    uint64_t borrow = 0;
    for (int i = 0; i < W; i++) {
        uint64_t x = a->w[i], y = b->w[i];
        r.w[i] = x - y - borrow;
        borrow = (x < y) || (x == y && borrow);
    }
    return r;
}

static big mul_u64(const big *a, uint64_t m) {
    big r;
    u128 carry = 0;
    for (int i = 0; i < W; i++) {
        u128 t = (u128)a->w[i] * m + carry;
        r.w[i] = (uint64_t)t;
        carry = t >> 64;
    }
    if (carry) overflow();
    return r;
}

static big mul(const big *a, const big *b) {
    uint64_t t[2 * W] = {0};
    for (int i = 0; i < W; i++) {
        u128 carry = 0;
        for (int j = 0; j < W; j++) {
            u128 v = (u128)a->w[i] * b->w[j] + t[i + j] + carry;
            t[i + j] = (uint64_t)v;
            carry = v >> 64;
        }
        t[i + W] = (uint64_t)carry;
    }
    for (int i = W; i < 2 * W; i++)
        if (t[i]) overflow();
    big r;
    memcpy(r.w, t, sizeof r.w);
    return r;
}

static big shift_left(const big *a, unsigned s) {
    big r = {{0}};
    const unsigned words = s / 64, bits = s % 64;
    for (int i = W - 1; i >= (int)words; i--) {
        r.w[i] = a->w[i - words] << bits;
        if (bits && i - (int)words - 1 >= 0) r.w[i] |= a->w[i - words - 1] >> (64 - bits);
    }
    return r;
}

static void shift_right1(big *a) {
    for (int i = 0; i < W; i++) a->w[i] = a->w[i] >> 1 | (i + 1 < W ? a->w[i + 1] << 63 : 0);
}

/* Quotient (< 2^128) and remainder of a / b, b > 0. */
static u128 divmod(big *rem, const big *a, const big *b) {
    *rem = *a;
    if (cmp(a, b) < 0) return 0;
    const unsigned s = bit_length(a) - bit_length(b);
    if (s >= 128) overflow();
    big d = shift_left(b, s);
    u128 q = 0;
    for (int i = (int)s; i >= 0; i--) {
        if (cmp(rem, &d) >= 0) {
            *rem = sub(rem, &d);
            q |= (u128)1 << i;
        }
        shift_right1(&d);
    }
    return q;
}

/* DeterministicRandomSource.randbelow for a 384-bit bound >= 1. */
static big below(lhbts_rng *rng, const big *bound) {
    big one = from_u128(1), r;
    big top = sub(bound, &one);
    if (is_zero(&top)) return top;
    const unsigned bits = bit_length(&top), nbytes = (bits + 7) / 8;
    uint8_t bytes[8 * W];
    for (;;) {
        memset(&r, 0, sizeof r);
        lhbts_rng_bytes(rng, bytes, nbytes);
        for (unsigned i = 0; i < nbytes; i++) { /* big-endian */
            unsigned bit = 8 * (nbytes - 1 - i);
            r.w[bit / 64] |= (uint64_t)bytes[i] << (bit % 64);
        }
        if (bits % 64) r.w[bits / 64] &= ((uint64_t)1 << (bits % 64)) - 1;
        for (unsigned i = (bits + 63) / 64; i < W; i++) r.w[i] = 0;
        if (cmp(&r, bound) < 0) return r;
    }
}

/* ------------------------------------------------------------------------ */
/* CKS Algorithms 1-3                                                       */

/* Bernoulli(exp(-n/d)) for 0 <= n <= d: the parity of a run whose kth
 * continuation has probability (n/d)/k. */
static int bernoulli_unit(lhbts_rng *rng, const big *n, const big *d) {
    if (is_zero(n)) return 1;
    for (uint64_t run = 0;; run++) {
        big threshold = mul_u64(d, run + 1);
        if (cmp(n, &threshold) != 0) {
            big x = below(rng, &threshold);
            if (cmp(&x, n) >= 0) return run % 2 == 0;
        }
    }
}

/* Bernoulli(exp(-n/d)) for n >= 0: exp(-1) for each whole unit, then the rest. */
static int bernoulli_exp(lhbts_rng *rng, const big *n, const big *d) {
    big rem, one = from_u128(1);
    u128 whole = divmod(&rem, n, d);
    for (u128 i = 0; i < whole; i++)
        if (!bernoulli_unit(rng, &one, &one)) return 0;
    return bernoulli_unit(rng, &rem, d);
}

/* ------------------------------------------------------------------------ */
/* Fast paths. They draw exactly the bytes the general code above would:
 * one-word Bernoulli denominators (every Laplace step) in native 128-bit
 * arithmetic, and the acceptance test in 256 bits when its denominator has
 * at most 192 bits, as for the paper's variances. The general 384-bit path
 * remains for larger variances and for magnitudes of 2^64 or more.          */

static unsigned bits64(uint64_t x) { return x ? 64 - (unsigned)__builtin_clzll(x) : 0; }

static unsigned bits128(u128 x) {
    const uint64_t hi = (uint64_t)(x >> 64);
    return hi ? 64 + bits64(hi) : bits64((uint64_t)x);
}

/* below() for a bound < 2^128. */
static u128 below128(lhbts_rng *rng, u128 bound) {
    if (bound <= 1) return 0;
    const unsigned bits = bits128(bound - 1), nbytes = (bits + 7) / 8;
    const u128 mask = bits == 128 ? ~(u128)0 : ((u128)1 << bits) - 1;
    uint8_t b[16];
    for (;;) {
        u128 x = 0;
        lhbts_rng_bytes(rng, b, nbytes);
        for (unsigned i = 0; i < nbytes; i++) x = x << 8 | b[i]; /* big-endian */
        x &= mask;
        if (x < bound) return x;
    }
}

/* bernoulli_unit() for 0 <= n <= d < 2^64: thresholds d (run + 1) < 2^128. */
static int bernoulli_small(lhbts_rng *rng, uint64_t n, uint64_t d) {
    if (!n) return 1;
    for (uint64_t run = 0;; run++) {
        const u128 threshold = (u128)d * (run + 1);
        if ((u128)n != threshold && below128(rng, threshold) >= n) return run % 2 == 0;
    }
}

typedef struct { uint64_t w[4]; } w4; /* 256-bit, little-endian words */

static int w4_cmp(const w4 *a, const w4 *b) {
    for (int i = 3; i >= 0; i--)
        if (a->w[i] != b->w[i]) return a->w[i] < b->w[i] ? -1 : 1;
    return 0;
}

static unsigned w4_bits(const w4 *a) {
    for (int i = 3; i >= 0; i--)
        if (a->w[i]) return 64 * (unsigned)i + bits64(a->w[i]);
    return 0;
}

static w4 w4_sub(const w4 *a, const w4 *b) {
    w4 r;
    uint64_t borrow = 0;
    for (int i = 0; i < 4; i++) {
        uint64_t x = a->w[i], y = b->w[i];
        r.w[i] = x - y - borrow;
        borrow = (x < y) || (x == y && borrow);
    }
    return r;
}

static w4 w4_mul_u64(const w4 *a, uint64_t m) {
    w4 r;
    u128 carry = 0;
    for (int i = 0; i < 4; i++) {
        u128 t = (u128)a->w[i] * m + carry;
        r.w[i] = (uint64_t)t;
        carry = t >> 64;
    }
    if (carry) overflow();
    return r;
}

/* x^2 for x < 2^128. */
static w4 w4_square(u128 x) {
    const uint64_t lo = (uint64_t)x, hi = (uint64_t)(x >> 64);
    const u128 ll = (u128)lo * lo, hl = (u128)hi * lo, hh = (u128)hi * hi;
    w4 r;
    u128 t = ll;
    r.w[0] = (uint64_t)t;
    t = (t >> 64) + (uint64_t)hl + (uint64_t)hl;
    r.w[1] = (uint64_t)t;
    t = (t >> 64) + (hl >> 64) + (hl >> 64) + (uint64_t)hh;
    r.w[2] = (uint64_t)t;
    t = (t >> 64) + (hh >> 64);
    r.w[3] = (uint64_t)t;
    return r;
}

static w4 w4_shift_left(const w4 *a, unsigned s) {
    w4 r = {{0}};
    const unsigned words = s / 64, bits = s % 64;
    for (int i = 3; i >= (int)words; i--) {
        r.w[i] = a->w[i - words] << bits;
        if (bits && i - (int)words - 1 >= 0) r.w[i] |= a->w[i - words - 1] >> (64 - bits);
    }
    return r;
}

static void w4_shift_right1(w4 *a) {
    for (int i = 0; i < 4; i++) a->w[i] = a->w[i] >> 1 | (i < 3 ? a->w[i + 1] << 63 : 0);
}

/* divmod() in 256 bits. */
static u128 w4_divmod(w4 *rem, const w4 *a, const w4 *b) {
    *rem = *a;
    if (w4_cmp(a, b) < 0) return 0;
    const unsigned s = w4_bits(a) - w4_bits(b);
    if (s >= 128) overflow();
    w4 d = w4_shift_left(b, s);
    u128 q = 0;
    for (int i = (int)s; i >= 0; i--) {
        if (w4_cmp(rem, &d) >= 0) {
            *rem = w4_sub(rem, &d);
            q |= (u128)1 << i;
        }
        w4_shift_right1(&d);
    }
    return q;
}

/* below() for a 256-bit bound. */
static w4 w4_below(lhbts_rng *rng, const w4 *bound) {
    const w4 one = {{1, 0, 0, 0}};
    const w4 top = w4_sub(bound, &one);
    const unsigned bits = w4_bits(&top), nbytes = (bits + 7) / 8;
    w4 r = {{0}};
    if (!bits) return r;
    uint8_t bytes[32];
    for (;;) {
        memset(&r, 0, sizeof r);
        lhbts_rng_bytes(rng, bytes, nbytes);
        for (unsigned i = 0; i < nbytes; i++) { /* big-endian */
            const unsigned bit = 8 * (nbytes - 1 - i);
            r.w[bit / 64] |= (uint64_t)bytes[i] << (bit % 64);
        }
        if (bits % 64) r.w[bits / 64] &= ((uint64_t)1 << (bits % 64)) - 1;
        if (w4_cmp(&r, bound) < 0) return r;
    }
}

/* bernoulli_unit() for n <= d < 2^192: thresholds d (run + 1) < 2^256. */
static int w4_bernoulli_unit(lhbts_rng *rng, const w4 *n, const w4 *d) {
    if (!w4_bits(n)) return 1;
    for (uint64_t run = 0;; run++) {
        const w4 threshold = w4_mul_u64(d, run + 1);
        if (w4_cmp(n, &threshold) != 0) {
            const w4 x = w4_below(rng, &threshold);
            if (w4_cmp(&x, n) >= 0) return run % 2 == 0;
        }
    }
}

/* The acceptance test for a candidate y < 2^64 when 2 v t^2 < 2^192:
 * |y| t < 2^127, so the numerator (|y| t - v)^2 is below 2^254. */
static int accept_fast(const lhbts_gauss *g, lhbts_rng *rng, uint64_t y) {
    const u128 yt = (u128)y * g->scale, v = g->variance;
    const w4 num = w4_square(yt >= v ? yt - v : v - yt);
    w4 den, rem;
    memcpy(den.w, g->den, sizeof den.w);
    const u128 whole = w4_divmod(&rem, &num, &den);
    for (u128 i = 0; i < whole; i++)
        if (!bernoulli_small(rng, 1, 1)) return 0;
    return w4_bernoulli_unit(rng, &rem, &den);
}

/* Mass proportional to exp(-|x|/t). */
static void laplace(lhbts_rng *rng, uint64_t t, int *negative, u128 *magnitude) {
    for (;;) {
        uint64_t remainder;
        do remainder = lhbts_rng_below(rng, t);
        while (!bernoulli_small(rng, remainder, t));
        uint64_t blocks = 0;
        while (bernoulli_small(rng, 1, 1))
            if (++blocks >> 40) {
                fprintf(stderr, "lhbts_gauss: 2^40 consecutive geometric successes\n");
                abort();
            }
        const u128 x = (u128)blocks * t + remainder;
        const int neg = lhbts_rng_below(rng, 2) == 1;
        if (x == 0 && neg) continue; /* zero has one representation */
        *negative = neg;
        *magnitude = x;
        return;
    }
}

static uint64_t isqrt128(u128 v) {
    uint64_t lo = 0, hi = UINT64_MAX;
    while (lo < hi) {
        uint64_t mid = lo + (hi - lo) / 2 + 1;
        if ((u128)mid * mid <= v) lo = mid; else hi = mid - 1;
    }
    return lo;
}

int lhbts_gauss_init(lhbts_gauss *g, u128 variance) {
    memset(g, 0, sizeof *g);
    if (variance < 1 || variance >> 126) return -1;
    g->variance = variance;
    g->scale = isqrt128(variance) + 1; /* <= 2^63 */
    big t = from_u128(g->scale), v = from_u128(variance);
    big den = mul(&t, &t);
    den = mul(&den, &v);
    den = mul_u64(&den, 2);
    memcpy(g->den, den.w, sizeof g->den);
    g->fast = bit_length(&den) <= 192;
    return 0;
}

void lhbts_gauss_sample(const lhbts_gauss *g, lhbts_rng *rng, int *negative, u128 *magnitude) {
    big den, v = from_u128(g->variance), t = from_u128(g->scale);
    memcpy(den.w, g->den, sizeof den.w);
    for (;;) {
        laplace(rng, g->scale, negative, magnitude);
        if (g->fast && !(*magnitude >> 64)) {
            if (accept_fast(g, rng, (uint64_t)*magnitude)) return;
            continue;
        }
        /* |y| < t (2^40 + 1) < 2^104, so |y| t < 2^167 and the numerator,
         * (|y| t - v)^2, stays below 2^334. */
        big y = from_u128(*magnitude);
        big yt = mul(&y, &t);
        big diff = cmp(&yt, &v) >= 0 ? sub(&yt, &v) : sub(&v, &yt);
        big num = mul(&diff, &diff);
        if (bernoulli_exp(rng, &num, &den)) return;
    }
}

uint64_t lhbts_gauss_sample_mod(const lhbts_gauss *g, lhbts_rng *rng, uint64_t q) {
    int negative;
    u128 magnitude;
    lhbts_gauss_sample(g, rng, &negative, &magnitude);
    uint64_t r = (uint64_t)(magnitude % q);
    return negative && r ? q - r : r;
}

/* ------------------------------------------------------------------------ */
/* Self-test of the fast paths against the general 384-bit code: arithmetic
 * on edge and pseudo-random operands, and draws from copies of the same
 * generator state. Sampling vectors alone cannot pin down arithmetic that
 * only matters on improbable paths (a huge numerator is rejected whatever its
 * top word). Returns the number of mismatches.                              */

static uint64_t xs(uint64_t *s) { *s ^= *s << 13; *s ^= *s >> 7; *s ^= *s << 17; return *s; }

/* A random value with a random bit length below `bits`, or an edge value. */
static u128 rand128(uint64_t *s, unsigned bits) {
    const u128 edges[] = {0, 1, 2, ((u128)1 << 64) - 1, (u128)1 << 64, ((u128)1 << 127) - 1};
    if (xs(s) % 8 == 0) return edges[xs(s) % 6] >> (128 - bits);
    const u128 x = (u128)xs(s) << 64 | xs(s);
    const unsigned len = (unsigned)(xs(s) % bits) + 1;
    return len >= 128 ? x : x & (((u128)1 << len) - 1);
}

static int same_w4(const w4 *a, const big *b) {
    return !memcmp(a->w, b->w, sizeof a->w) && !b->w[4] && !b->w[5];
}

/* A numerator n <= d for the self-test's Bernoulli trials. */
static w4 rem4_or(w4 d, uint64_t *s) {
    w4 n = {{(uint64_t)rand128(s, 64), (uint64_t)rand128(s, 64), (uint64_t)rand128(s, 64), 0}};
    while (w4_cmp(&n, &d) > 0) w4_shift_right1(&n);
    return n;
}

int lhbts_gauss_selftest(void) {
    int bad = 0;
    uint64_t s = 0x9E3779B97F4A7C15ULL;
    lhbts_rng *r1 = malloc(sizeof *r1), *r2 = malloc(sizeof *r2);
    if (!r1 || !r2) { free(r1); free(r2); return 1; }
    lhbts_rng_init(r1, (const uint8_t *)"lhbts gauss selftest", 20);
    for (int i = 0; i < 20000; i++) {
        /* x^2 for x < 2^127, as the fast path uses it. */
        const u128 x = rand128(&s, 127);
        const big bx = from_u128(x), bsq = mul(&bx, &bx);
        const w4 sq = w4_square(x);
        bad += !same_w4(&sq, &bsq);

        /* divmod with a denominator below 2^192 and a quotient below 2^128. */
        w4 d4 = {{(uint64_t)rand128(&s, 64), (uint64_t)rand128(&s, 64), (uint64_t)rand128(&s, 64), 0}};
        if (!w4_bits(&d4)) d4.w[0] = 1;
        big dbig = {{d4.w[0], d4.w[1], d4.w[2], 0, 0, 0}};
        if (w4_bits(&sq) - (w4_bits(&sq) > w4_bits(&d4) ? w4_bits(&d4) : w4_bits(&sq)) < 128) {
            w4 rem4;
            big rem;
            const u128 q4 = w4_divmod(&rem4, &sq, &d4), q = divmod(&rem, &bsq, &dbig);
            bad += q4 != q || !same_w4(&rem4, &rem);
        }

        /* Threshold products d (run + 1) for d < 2^192 and run + 1 >= 1. */
        const uint64_t m = (uint64_t)rand128(&s, 64) | 1;
        const w4 p4 = w4_mul_u64(&d4, m);
        const big p = mul_u64(&dbig, m);
        bad += !same_w4(&p4, &p);

        /* Draws: same generator state, same (nonzero) bound, same value and
         * bytes used. */
        *r2 = *r1;
        const w4 x4 = w4_below(r1, &p4);
        const big xb = below(r2, &p);
        bad += !same_w4(&x4, &xb) || r1->counter != r2->counter || r1->pos != r2->pos;
        const u128 bound = rand128(&s, 128) | 1;
        *r2 = *r1;
        const u128 y = below128(r1, bound);
        const big yb = below(r2, (const big[]){from_u128(bound)});
        bad += from_u128(y).w[0] != yb.w[0] || from_u128(y).w[1] != yb.w[1] || r1->pos != r2->pos;

        /* Bernoulli trials, one-word and 256-bit, against the general code. */
        const uint64_t dd = (uint64_t)rand128(&s, 63) | 1, nn = (uint64_t)(rand128(&s, 64) % ((u128)dd + 1));
        *r2 = *r1;
        const big bn = from_u128(nn), bd = from_u128(dd);
        bad += bernoulli_small(r1, nn, dd) != bernoulli_unit(r2, &bn, &bd) || r1->pos != r2->pos;
        w4 n4 = rem4_or(d4, &s);
        big nb = {{n4.w[0], n4.w[1], n4.w[2], n4.w[3], 0, 0}};
        *r2 = *r1;
        bad += w4_bernoulli_unit(r1, &n4, &d4) != bernoulli_unit(r2, &nb, &dbig) || r1->pos != r2->pos ||
               r1->counter != r2->counter;
    }
    free(r1);
    free(r2);
    return bad;
}
