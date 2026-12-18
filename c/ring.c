#include "ring.h"

#include <string.h>

uint64_t pow_mod(const ring_t *r, uint64_t base, uint64_t exponent) {
    uint64_t result = to_mont(r, 1), x = to_mont(r, base % r->q);
    while (exponent) {
        if (exponent & 1) result = mont_mul(r, result, x);
        x = mont_mul(r, x, x);
        exponent >>= 1;
    }
    return mont_mul(r, result, 1); /* leave Montgomery form */
}

/* Deterministic Miller-Rabin below 2^64, with the bases of lhbts/ring.py. */
static int is_prime(const ring_t *r) {
    static const uint64_t bases[] = {2, 325, 9375, 28178, 450775, 9780504, 1795265022};
    const uint64_t q = r->q;
    uint64_t d = q - 1;
    unsigned s = 0;
    while (!(d & 1)) { d >>= 1; s++; }
    for (unsigned i = 0; i < sizeof bases / sizeof *bases; i++) {
        uint64_t a = bases[i] % q;
        if (!a) continue;
        uint64_t x = pow_mod(r, a, d);
        if (x == 1 || x == q - 1) continue;
        unsigned k = 1;
        for (; k < s; k++) {
            x = mul_mod(r, x, x);
            if (x == q - 1) break;
        }
        if (k == s) return 0;
    }
    return 1;
}

static unsigned bit_reverse(unsigned x, unsigned bits) {
    unsigned y = 0;
    for (unsigned i = 0; i < bits; i++) y |= ((x >> i) & 1u) << (bits - 1 - i);
    return y;
}

int ring_init(ring_t *r, unsigned n, uint64_t q) {
    memset(r, 0, sizeof *r);
    if (n < 2 || n > LHBTS_MAX_DEGREE || (n & (n - 1))) return -1;
    if (q < 3 || !(q & 1) || q >> 63 || (q - 1) % (2 * (uint64_t)n)) return -1;
    r->n = n;
    r->q = q;
    while ((1u << r->log_n) < n) r->log_n++;
    /* Newton iteration for q^{-1} mod 2^64; each step doubles the correct bits. */
    uint64_t inv = q;
    for (int i = 0; i < 6; i++) inv *= 2 - q * inv;
    r->qinv_neg = (uint64_t)0 - inv;
    uint64_t r1 = (uint64_t)(((u128)1 << 64) % q);
    r->r2 = (uint64_t)((u128)r1 * r1 % q);
    if (!is_prime(r)) return -1;
    /* A primitive 2n-th root: g^((q-1)/2n) has order 2n iff its n-th power is
     * -1, i.e. iff g is a non-residue, so the search ends almost at once.
     * Any such root gives the same ring products. */
    uint64_t psi = 0;
    for (uint64_t g = 2; g < q && g < 100000; g++) {
        psi = pow_mod(r, g, (q - 1) / (2 * (uint64_t)n));
        if (pow_mod(r, psi, n) == q - 1) break;
        psi = 0;
    }
    if (!psi) return -1;
    for (unsigned k = 0; k < n; k++) {
        const uint64_t w = pow_mod(r, psi, bit_reverse(k, r->log_n));
        r->zetas[k] = to_mont(r, w);
        r->fwd[k] = w;
        r->fwd_shoup[k] = (uint64_t)(((u128)w << 64) / q);
        r->inv[k] = q - w;
        r->inv_shoup[k] = (uint64_t)(((u128)r->inv[k] << 64) / q);
    }
    /* Pointwise products carry 1/R; the inverse transform multiplies by n. */
    r->inv_scale = mul_mod(r, r->r2, pow_mod(r, n, q - 2));
    r->scale = mul_mod(r, r1, pow_mod(r, n, q - 2));
    r->scale_shoup = (uint64_t)(((u128)r->scale << 64) / q);
    r->lazy = q < (uint64_t)1 << 62;
    return 0;
}

/* x w mod q, in [0, 2q), for x < 2^64 and w < q with wp = floor(w 2^64 / q). */
static inline uint64_t mul_shoup(uint64_t x, uint64_t w, uint64_t wp, uint64_t q) {
    const uint64_t qhat = (uint64_t)(((u128)x * wp) >> 64);
    return x * w - qhat * q;
}

/* Cooley-Tukey with values in [0, 4q) between stages (q < 2^62). */
static void ntt_lazy(const ring_t *r, uint64_t *a) {
    const uint64_t q = r->q, q2 = 2 * q;
    unsigned k = 0;
    for (unsigned len = r->n / 2; len >= 1; len >>= 1) {
        for (unsigned start = 0; start < r->n; start += 2 * len) {
            const uint64_t w = r->fwd[++k], wp = r->fwd_shoup[k];
            for (unsigned j = start; j < start + len; j++) {
                uint64_t x = a[j];
                x = x >= q2 ? x - q2 : x;                      /* [0, 2q) */
                const uint64_t t = mul_shoup(a[j + len], w, wp, q); /* [0, 2q) */
                a[j] = x + t;                                  /* [0, 4q) */
                a[j + len] = x - t + q2;                       /* (0, 4q) */
            }
        }
    }
    for (unsigned j = 0; j < r->n; j++) {
        uint64_t x = a[j];
        x = x >= q2 ? x - q2 : x;
        a[j] = x >= q ? x - q : x;
    }
}

/* Gentleman-Sande with values in [0, 2q) between stages (q < 2^62). */
static void invntt_lazy(const ring_t *r, uint64_t *a) {
    const uint64_t q = r->q, q2 = 2 * q;
    unsigned k = r->n;
    for (unsigned len = 1; len < r->n; len <<= 1) {
        for (unsigned start = 0; start < r->n; start += 2 * len) {
            const uint64_t w = r->inv[--k], wp = r->inv_shoup[k];
            for (unsigned j = start; j < start + len; j++) {
                const uint64_t x = a[j], y = a[j + len], s = x + y;
                a[j] = s >= q2 ? s - q2 : s;                   /* [0, 2q) */
                a[j + len] = mul_shoup(x - y + q2, w, wp, q);  /* [0, 2q) */
            }
        }
    }
    for (unsigned j = 0; j < r->n; j++) {
        const uint64_t x = mul_shoup(a[j], r->scale, r->scale_shoup, q);
        a[j] = x >= q ? x - q : x;
    }
}

void ring_ntt(const ring_t *r, uint64_t *a) {
    if (r->lazy) {
        ntt_lazy(r, a);
        return;
    }
    const uint64_t q = r->q;
    unsigned k = 0;
    for (unsigned len = r->n / 2; len >= 1; len >>= 1) {
        for (unsigned start = 0; start < r->n; start += 2 * len) {
            uint64_t zeta = r->zetas[++k];
            for (unsigned j = start; j < start + len; j++) {
                uint64_t t = mont_mul(r, zeta, a[j + len]);
                a[j + len] = mod_sub(a[j], t, q);
                a[j] = mod_add(a[j], t, q);
            }
        }
    }
}

void ring_invntt(const ring_t *r, uint64_t *a) {
    if (r->lazy) {
        invntt_lazy(r, a);
        return;
    }
    const uint64_t q = r->q;
    unsigned k = r->n;
    for (unsigned len = 1; len < r->n; len <<= 1) {
        for (unsigned start = 0; start < r->n; start += 2 * len) {
            uint64_t zeta = q - r->zetas[--k];
            for (unsigned j = start; j < start + len; j++) {
                uint64_t t = a[j];
                a[j] = mod_add(t, a[j + len], q);
                a[j + len] = mont_mul(r, zeta, mod_sub(t, a[j + len], q));
            }
        }
    }
    for (unsigned j = 0; j < r->n; j++) a[j] = mont_mul(r, a[j], r->inv_scale);
}

void ring_pointwise_acc(const ring_t *r, uint64_t *acc, const uint64_t *a, const uint64_t *b) {
    for (unsigned j = 0; j < r->n; j++) acc[j] = mod_add(acc[j], mont_mul(r, a[j], b[j]), r->q);
}

void ring_mul(const ring_t *r, uint64_t *out, const uint64_t *a, const uint64_t *b) {
    uint64_t x[LHBTS_MAX_DEGREE], y[LHBTS_MAX_DEGREE];
    memcpy(x, a, r->n * sizeof *x);
    memcpy(y, b, r->n * sizeof *y);
    ring_ntt(r, x);
    ring_ntt(r, y);
    for (unsigned j = 0; j < r->n; j++) out[j] = mont_mul(r, x[j], y[j]);
    ring_invntt(r, out);
}
