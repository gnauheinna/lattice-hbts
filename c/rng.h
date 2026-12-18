/* Randomness for the C core.
 *
 * lhbts_rng is the Python reference's DeterministicRandomSource
 * (lhbts/sampling.py): SHAKE256 over a framed seed and a block counter,
 * 4096-byte blocks, read sequentially. The same seed gives the same bytes and
 * the same lhbts_rng_below draws as the reference, which the known-answer
 * tests rely on. lhbts_rng_init_system seeds it with 32 bytes of operating
 * system entropy, for signing and benchmarks. */
#ifndef LHBTS_RNG_H
#define LHBTS_RNG_H

#include <stddef.h>
#include <stdint.h>

#include "fips202.h"

#define LHBTS_RNG_BLOCK 4096

typedef struct {
    shake256_ctx prefix;  /* SHAKE256 after absorbing the framed seed */
    uint64_t counter;     /* index of the next block */
    size_t pos;           /* bytes of block already returned */
    uint8_t block[LHBTS_RNG_BLOCK];
} lhbts_rng;

/* len >= 1, as in the reference. */
void lhbts_rng_init(lhbts_rng *rng, const uint8_t *seed, size_t len);
/* 0 on success, -1 if the operating system gives no entropy. */
int lhbts_rng_init_system(lhbts_rng *rng);
void lhbts_rng_bytes(lhbts_rng *rng, uint8_t *out, size_t len);
/* DeterministicRandomSource.randbelow: a uniform value in [0, bound), bound >= 1,
 * from ceil(bits/8) big-endian bytes, masked, with rejection. */
uint64_t lhbts_rng_below(lhbts_rng *rng, uint64_t bound);

#endif
