#include "fips202.h"

#include <string.h>

static const uint64_t round_constants[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808AULL,
    0x8000000080008000ULL, 0x000000000000808BULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008AULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000AULL,
    0x000000008000808BULL, 0x800000000000008BULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800AULL, 0x800000008000000AULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
};

#if defined(LHBTS_KECCAK_ARMV8_SHA3)
/* Vendored XKCP/mlkem-native cores (third_party/xkcp): the same permutation,
 * using the ARMv8 SHA3 instructions. */
#if !defined(__ARM_FEATURE_SHA3)
#error "KECCAK=armv8-sha3 needs -march=armv8.2-a+sha3 (or later)"
#endif
extern void KeccakP1600_v84a_permute24(uint64_t state[25], const uint64_t rc[24]);
extern void KeccakP1600times2_v84a_permute24(void *lanes, const uint64_t rc[24]);

static void keccak_f1600(uint64_t a[25]) { KeccakP1600_v84a_permute24(a, round_constants); }
static void keccak_f1600_x2(uint64_t lanes[50]) { KeccakP1600times2_v84a_permute24(lanes, round_constants); }

const char *shake256_backend(void) { return "armv8-sha3"; }
#else
static uint64_t rotl(uint64_t x, unsigned n) { return (x << n) | (x >> (64 - n)); }

/* One round per iteration, fully unrolled: theta, rho and pi into b (lane
 * (x, y) moves to (y, 2x + 3y) after rotating by r[x][y]), chi back into a,
 * iota. Generated from the specification's rotation table. */
static void keccak_f1600(uint64_t a[25]) {
    uint64_t b[25], c[5], d[5];
    for (int round = 0; round < 24; round++) {
        c[0] = a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20];
        c[1] = a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21];
        c[2] = a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22];
        c[3] = a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23];
        c[4] = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24];
        d[0] = c[4] ^ rotl(c[1], 1);
        d[1] = c[0] ^ rotl(c[2], 1);
        d[2] = c[1] ^ rotl(c[3], 1);
        d[3] = c[2] ^ rotl(c[4], 1);
        d[4] = c[3] ^ rotl(c[0], 1);
        b[0] = a[0] ^ d[0];
        b[10] = rotl(a[1] ^ d[1], 1);
        b[20] = rotl(a[2] ^ d[2], 62);
        b[5] = rotl(a[3] ^ d[3], 28);
        b[15] = rotl(a[4] ^ d[4], 27);
        b[16] = rotl(a[5] ^ d[0], 36);
        b[1] = rotl(a[6] ^ d[1], 44);
        b[11] = rotl(a[7] ^ d[2], 6);
        b[21] = rotl(a[8] ^ d[3], 55);
        b[6] = rotl(a[9] ^ d[4], 20);
        b[7] = rotl(a[10] ^ d[0], 3);
        b[17] = rotl(a[11] ^ d[1], 10);
        b[2] = rotl(a[12] ^ d[2], 43);
        b[12] = rotl(a[13] ^ d[3], 25);
        b[22] = rotl(a[14] ^ d[4], 39);
        b[23] = rotl(a[15] ^ d[0], 41);
        b[8] = rotl(a[16] ^ d[1], 45);
        b[18] = rotl(a[17] ^ d[2], 15);
        b[3] = rotl(a[18] ^ d[3], 21);
        b[13] = rotl(a[19] ^ d[4], 8);
        b[14] = rotl(a[20] ^ d[0], 18);
        b[24] = rotl(a[21] ^ d[1], 2);
        b[9] = rotl(a[22] ^ d[2], 61);
        b[19] = rotl(a[23] ^ d[3], 56);
        b[4] = rotl(a[24] ^ d[4], 14);
        a[0] = b[0] ^ (~b[1] & b[2]);
        a[1] = b[1] ^ (~b[2] & b[3]);
        a[2] = b[2] ^ (~b[3] & b[4]);
        a[3] = b[3] ^ (~b[4] & b[0]);
        a[4] = b[4] ^ (~b[0] & b[1]);
        a[5] = b[5] ^ (~b[6] & b[7]);
        a[6] = b[6] ^ (~b[7] & b[8]);
        a[7] = b[7] ^ (~b[8] & b[9]);
        a[8] = b[8] ^ (~b[9] & b[5]);
        a[9] = b[9] ^ (~b[5] & b[6]);
        a[10] = b[10] ^ (~b[11] & b[12]);
        a[11] = b[11] ^ (~b[12] & b[13]);
        a[12] = b[12] ^ (~b[13] & b[14]);
        a[13] = b[13] ^ (~b[14] & b[10]);
        a[14] = b[14] ^ (~b[10] & b[11]);
        a[15] = b[15] ^ (~b[16] & b[17]);
        a[16] = b[16] ^ (~b[17] & b[18]);
        a[17] = b[17] ^ (~b[18] & b[19]);
        a[18] = b[18] ^ (~b[19] & b[15]);
        a[19] = b[19] ^ (~b[15] & b[16]);
        a[20] = b[20] ^ (~b[21] & b[22]);
        a[21] = b[21] ^ (~b[22] & b[23]);
        a[22] = b[22] ^ (~b[23] & b[24]);
        a[23] = b[23] ^ (~b[24] & b[20]);
        a[24] = b[24] ^ (~b[20] & b[21]);
        a[0] ^= round_constants[round];
    }
}

static void keccak_f1600_x2(uint64_t lanes[50]) {
    uint64_t a[25], b[25];
    for (int i = 0; i < 25; i++) { a[i] = lanes[2 * i]; b[i] = lanes[2 * i + 1]; }
    keccak_f1600(a);
    keccak_f1600(b);
    for (int i = 0; i < 25; i++) { lanes[2 * i] = a[i]; lanes[2 * i + 1] = b[i]; }
}

const char *shake256_backend(void) { return "portable"; }
#endif

void shake256_init(shake256_ctx *ctx) {
    memset(ctx, 0, sizeof *ctx);
}

/* Lanes are little-endian: byte k of the block is byte k%8 of lane k/8. On
 * little-endian machines that is the state's memory order, so whole runs of
 * bytes are XORed or copied directly; the shifts are the portable fallback. */
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define LANES_ARE_MEMORY_ORDER 1
#endif

static void xor_bytes(uint64_t *state, unsigned pos, const uint8_t *data, size_t n) {
#ifdef LANES_ARE_MEMORY_ORDER
    uint8_t *s = (uint8_t *)state + pos;
    for (size_t i = 0; i < n; i++) s[i] ^= data[i];
#else
    for (size_t i = 0; i < n; i++, pos++) state[pos >> 3] ^= (uint64_t)data[i] << (8 * (pos & 7));
#endif
}

static void extract_bytes(const uint64_t *state, unsigned pos, uint8_t *out, size_t n) {
#ifdef LANES_ARE_MEMORY_ORDER
    memcpy(out, (const uint8_t *)state + pos, n);
#else
    for (size_t i = 0; i < n; i++, pos++) out[i] = (uint8_t)(state[pos >> 3] >> (8 * (pos & 7)));
#endif
}

void shake256_absorb(shake256_ctx *ctx, const uint8_t *data, size_t len) {
    while (len) {
        size_t n = SHAKE256_RATE - ctx->pos;
        if (n > len) n = len;
        xor_bytes(ctx->state, ctx->pos, data, n);
        ctx->pos += (unsigned)n;
        data += n;
        len -= n;
        if (ctx->pos == SHAKE256_RATE) {
            keccak_f1600(ctx->state);
            ctx->pos = 0;
        }
    }
}

void shake256_finalize(shake256_ctx *ctx) {
    /* SHAKE domain bits 1111 then pad10*1. */
    const uint8_t first = 0x1F, last = 0x80;
    xor_bytes(ctx->state, ctx->pos, &first, 1);
    xor_bytes(ctx->state, SHAKE256_RATE - 1, &last, 1);
    keccak_f1600(ctx->state);
    ctx->pos = 0;
}

void shake256_squeeze(shake256_ctx *ctx, uint8_t *out, size_t len) {
    while (len) {
        if (ctx->pos == SHAKE256_RATE) {
            keccak_f1600(ctx->state);
            ctx->pos = 0;
        }
        size_t n = SHAKE256_RATE - ctx->pos;
        if (n > len) n = len;
        extract_bytes(ctx->state, ctx->pos, out, n);
        ctx->pos += (unsigned)n;
        out += n;
        len -= n;
    }
}

void shake256x2_init(shake256x2_ctx *x2, const shake256_ctx *a, const shake256_ctx *b) {
    for (int i = 0; i < 25; i++) {
        x2->lanes[2 * i] = a->state[i];
        x2->lanes[2 * i + 1] = b->state[i];
    }
}

void shake256x2_squeezeblocks(shake256x2_ctx *x2, uint8_t *out0, uint8_t *out1, size_t nblocks) {
    uint64_t lane[2][SHAKE256_RATE / 8];
    for (size_t blk = 0; blk < nblocks; blk++) {
        for (int i = 0; i < SHAKE256_RATE / 8; i++) {
            lane[0][i] = x2->lanes[2 * i];
            lane[1][i] = x2->lanes[2 * i + 1];
        }
        extract_bytes(lane[0], 0, out0 + blk * SHAKE256_RATE, SHAKE256_RATE);
        extract_bytes(lane[1], 0, out1 + blk * SHAKE256_RATE, SHAKE256_RATE);
        keccak_f1600_x2(x2->lanes);
    }
}

void shake256x2_get(const shake256x2_ctx *x2, unsigned k, shake256_ctx *out) {
    for (int i = 0; i < 25; i++) out->state[i] = x2->lanes[2 * i + k];
    out->pos = 0;
}
