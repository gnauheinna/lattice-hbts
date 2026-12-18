/* Exact discrete Gaussian sampler: mass proportional to exp(-x^2 / (2v)) over
 * the integers, for an integer variance parameter 1 <= v < 2^126 (width
 * sqrt(2 pi v) in the paper's convention).
 *
 * Canonne, Kamath, Steinke, "The Discrete Gaussian for Differential Privacy"
 * (NeurIPS 2020), Algorithms 1-3, as in GaussianSampler of
 * ../lhbts/sampling.py: a discrete Laplace proposal with scale
 * t = isqrt(v) + 1, accepted with probability
 * exp(-(|y| t - v)^2 / (2 v t^2)). All ratios are evaluated exactly in 384-bit
 * integers, and randomness is consumed exactly as in the reference, so both
 * produce the same samples from the same lhbts_rng stream.
 *
 * Exactness: the only departure from the ideal distribution is an abort if
 * the Laplace proposal's geometric part reaches 2^40 consecutive successes,
 * which has probability e^(-2^40). Variable time: not for side-channel
 * sensitive use. */
#ifndef LHBTS_GAUSS_H
#define LHBTS_GAUSS_H

#include <stdint.h>

#include "ring.h"
#include "rng.h"

#define LHBTS_GAUSS_WORDS 6 /* 384-bit integers */

typedef struct {
    u128 variance;
    uint64_t scale;                     /* Laplace scale t = isqrt(v) + 1 */
    uint64_t den[LHBTS_GAUSS_WORDS];    /* 2 v t^2, the acceptance denominator */
    int fast;                           /* den < 2^192: 256-bit acceptance path */
} lhbts_gauss;

/* 0 on success; -1 unless 1 <= variance < 2^126. */
int lhbts_gauss_init(lhbts_gauss *g, u128 variance);
/* One sample x: *negative = (x < 0), *magnitude = |x|. */
void lhbts_gauss_sample(const lhbts_gauss *g, lhbts_rng *rng, int *negative, u128 *magnitude);
/* One sample, as its canonical residue mod q. */
uint64_t lhbts_gauss_sample_mod(const lhbts_gauss *g, lhbts_rng *rng, uint64_t q);
/* Test hook: cross-check the fast arithmetic and draws against the general
 * 384-bit code; returns the number of mismatches (0 expected). */
int lhbts_gauss_selftest(void);

#endif
