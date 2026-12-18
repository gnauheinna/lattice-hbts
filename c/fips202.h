/* SHAKE256 (FIPS 202), the extendable-output function behind every random
 * oracle of the Python reference (lhbts/encoding.py). The Keccak-p[1600]
 * permutation is portable C, written from the specification, or with
 * KECCAK=armv8-sha3 the vendored SHA3-instruction cores in third_party/xkcp. */
#ifndef LHBTS_FIPS202_H
#define LHBTS_FIPS202_H

#include <stddef.h>
#include <stdint.h>

#define SHAKE256_RATE 136

typedef struct {
    uint64_t state[25];
    unsigned pos;      /* byte offset within the current block */
} shake256_ctx;

void shake256_init(shake256_ctx *ctx);
void shake256_absorb(shake256_ctx *ctx, const uint8_t *data, size_t len);
/* Pad and switch to squeezing; absorbing afterwards is not allowed. */
void shake256_finalize(shake256_ctx *ctx);
/* Squeeze the next len bytes of the output stream. */
void shake256_squeeze(shake256_ctx *ctx, uint8_t *out, size_t len);

/* Two SHAKE256 instances squeezed together, for independent streams such as
 * the pairwise masks. The states are interleaved lane by lane, as the two-way
 * SHA3-instruction permutation expects, and each step permutes both. Between
 * calls, both states hold their next unread output block. */
typedef struct {
    _Alignas(32) uint64_t lanes[50]; /* lanes[2 i + k] is lane i of instance k */
} shake256x2_ctx;

/* Start from two instances just finalized (nothing squeezed yet). */
void shake256x2_init(shake256x2_ctx *x2, const shake256_ctx *a, const shake256_ctx *b);
/* The next nblocks whole blocks (SHAKE256_RATE bytes each) of both streams. */
void shake256x2_squeezeblocks(shake256x2_ctx *x2, uint8_t *out0, uint8_t *out1, size_t nblocks);
/* Instance k alone, continuing its stream exactly where the pair stands. */
void shake256x2_get(const shake256x2_ctx *x2, unsigned k, shake256_ctx *out);

/* The Keccak-p[1600] backend of this build: "portable" or "armv8-sha3". */
const char *shake256_backend(void);

#endif
