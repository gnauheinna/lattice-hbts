#define _DEFAULT_SOURCE /* getentropy on glibc */
#include "rng.h"

#include <string.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <sys/random.h>
#endif

/* b"LHBTS/test-random/v1\x00" */
static const uint8_t PREFIX[21] = "LHBTS/test-random/v1";

void lhbts_rng_init(lhbts_rng *rng, const uint8_t *seed, size_t len) {
    uint8_t length[8];
    for (int i = 0; i < 8; i++) length[i] = (uint8_t)((uint64_t)len >> (56 - 8 * i));
    memset(rng, 0, sizeof *rng);
    shake256_init(&rng->prefix);
    shake256_absorb(&rng->prefix, PREFIX, sizeof PREFIX);
    shake256_absorb(&rng->prefix, length, 8);
    shake256_absorb(&rng->prefix, seed, len);
    rng->pos = LHBTS_RNG_BLOCK; /* empty: the first read derives block 0 */
}

int lhbts_rng_init_system(lhbts_rng *rng) {
    uint8_t seed[32];
    if (getentropy(seed, sizeof seed)) return -1;
    lhbts_rng_init(rng, seed, sizeof seed);
    memset(seed, 0, sizeof seed);
    return 0;
}

static void refill(lhbts_rng *rng) {
    /* block = SHAKE256(prefix || counter as 16 bytes big-endian)[0:4096] */
    uint8_t counter[16] = {0};
    for (int i = 0; i < 8; i++) counter[8 + i] = (uint8_t)(rng->counter >> (56 - 8 * i));
    shake256_ctx x = rng->prefix;
    shake256_absorb(&x, counter, sizeof counter);
    shake256_finalize(&x);
    shake256_squeeze(&x, rng->block, LHBTS_RNG_BLOCK);
    rng->counter++;
    rng->pos = 0;
}

void lhbts_rng_bytes(lhbts_rng *rng, uint8_t *out, size_t len) {
    while (len) {
        if (rng->pos == LHBTS_RNG_BLOCK) refill(rng);
        size_t take = LHBTS_RNG_BLOCK - rng->pos;
        if (take > len) take = len;
        memcpy(out, rng->block + rng->pos, take);
        rng->pos += take;
        out += take;
        len -= take;
    }
}

uint64_t lhbts_rng_below(lhbts_rng *rng, uint64_t bound) {
    if (bound <= 1) return 0;
    unsigned bits = 0;
    while (bits < 64 && (bound - 1) >> bits) bits++;
    const unsigned nbytes = (bits + 7) / 8;
    const uint64_t mask = bits == 64 ? ~(uint64_t)0 : ((uint64_t)1 << bits) - 1;
    for (;;) {
        uint8_t b[8];
        uint64_t v = 0;
        lhbts_rng_bytes(rng, b, nbytes);
        for (unsigned i = 0; i < nbytes; i++) v = v << 8 | b[i];
        v &= mask;
        if (v < bound) return v;
    }
}
