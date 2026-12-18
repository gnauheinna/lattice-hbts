/* Arithmetic in Z_q[X]/(X^n + 1) for an odd prime q < 2^63 with
 * q = 1 mod 2n, using Montgomery multiplication with R = 2^64 and a
 * negacyclic NTT. Requires unsigned __int128 (GCC, Clang).
 *
 * Polynomials are arrays of n canonical residues in [0, q). The NTT domain
 * is internal: products computed there agree with the Python reference's
 * ring.mul, but its transformed values (and their order) do not. */
#ifndef LHBTS_RING_H
#define LHBTS_RING_H

#include <stdint.h>

#define LHBTS_MAX_DEGREE 1024

typedef unsigned __int128 u128;

typedef struct {
    unsigned n;
    unsigned log_n;
    uint64_t q;
    uint64_t qinv_neg;  /* -q^{-1} mod 2^64 */
    uint64_t r2;        /* R^2 mod q */
    uint64_t inv_scale; /* R^2 / n mod q: undoes the inverse NTT's factor n and one 1/R */
    uint64_t zetas[LHBTS_MAX_DEGREE]; /* psi^brv(k) * R mod q */
    /* Lazy transforms (Harvey) for q < 2^62: values stay below 4q between
     * stages, and twiddles w carry Shoup's floor(w 2^64 / q). Inputs and
     * outputs are canonical either way; lazy = 0 selects the Montgomery
     * reference transforms, with identical results. */
    int lazy;
    uint64_t fwd[LHBTS_MAX_DEGREE], fwd_shoup[LHBTS_MAX_DEGREE]; /* psi^brv(k) */
    uint64_t inv[LHBTS_MAX_DEGREE], inv_shoup[LHBTS_MAX_DEGREE]; /* q - psi^brv(k) */
    uint64_t scale, scale_shoup;      /* R / n mod q: undoes n and one 1/R */
} ring_t;

/* 0 on success; -1 if q or n is unsupported. */
int ring_init(ring_t *r, unsigned n, uint64_t q);

static inline uint64_t mont_mul(const ring_t *r, uint64_t a, uint64_t b) {
    /* a*b/R mod q for a, b < q < 2^63: t + m*q < 2^128, result < 2q. */
    u128 t = (u128)a * b;
    uint64_t m = (uint64_t)t * r->qinv_neg;
    uint64_t u = (uint64_t)((t + (u128)m * r->q) >> 64);
    return u >= r->q ? u - r->q : u;
}

/* t / R mod q, canonical, for t < q 2^64 (then t + m q < 2^128 and the
 * result before the final subtraction is below 2q). */
static inline uint64_t mont_reduce(const ring_t *r, u128 t) {
    uint64_t m = (uint64_t)t * r->qinv_neg;
    uint64_t u = (uint64_t)((t + (u128)m * r->q) >> 64);
    return u >= r->q ? u - r->q : u;
}

static inline uint64_t mod_add(uint64_t a, uint64_t b, uint64_t q) {
    uint64_t s = a + b; /* no overflow: a, b < q < 2^63 */
    return s >= q ? s - q : s;
}

static inline uint64_t mod_sub(uint64_t a, uint64_t b, uint64_t q) {
    return a >= b ? a - b : a + q - b;
}

/* a*b mod q for canonical a, b. */
static inline uint64_t mul_mod(const ring_t *r, uint64_t a, uint64_t b) {
    return mont_mul(r, mont_mul(r, a, b), r->r2);
}

/* Montgomery form a*R mod q, used for constants multiplied with mont_mul. */
static inline uint64_t to_mont(const ring_t *r, uint64_t a) { return mont_mul(r, a, r->r2); }

uint64_t pow_mod(const ring_t *r, uint64_t base, uint64_t exponent);

/* Forward NTT in place (coefficients -> evaluations, bit-reversed order). */
void ring_ntt(const ring_t *r, uint64_t *a);
/* Inverse NTT in place. If the input is a sum of mont_mul(x_hat, y_hat)
 * products, the output is the corresponding sum of ring products x*y. */
void ring_invntt(const ring_t *r, uint64_t *a);
/* acc += a_hat * b_hat / R pointwise (the pre-inverse form of a product). */
void ring_pointwise_acc(const ring_t *r, uint64_t *acc, const uint64_t *a, const uint64_t *b);
/* out = a * b, through the NTT; out may alias a or b. */
void ring_mul(const ring_t *r, uint64_t *out, const uint64_t *a, const uint64_t *b);

#endif
