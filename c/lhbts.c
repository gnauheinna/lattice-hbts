#include "lhbts.h"

#include <stdlib.h>
#include <string.h>

#include "fips202.h"

/* ------------------------------------------------------------------------ */
/* Small helpers                                                            */

static unsigned bit_length(uint64_t x) {
    unsigned n = 0;
    while (x) { n++; x >>= 1; }
    return n;
}

static uint64_t *alloc_polys(const lhbts_params *p, size_t count) {
    return calloc(count * p->degree ? count * p->degree : 1, sizeof(uint64_t));
}

static int canonical(const uint64_t *v, size_t count, uint64_t modulus) {
    for (size_t i = 0; i < count; i++)
        if (v[i] >= modulus) return 0;
    return 1;
}

static uint64_t rounded_modulus(uint64_t q, unsigned nu) {
    /* floor(q / 2^nu + 1/2) */
    return (q + (nu ? (uint64_t)1 << (nu - 1) : 0)) >> nu;
}

uint64_t lhbts_round(uint64_t x, uint64_t q, unsigned nu) {
    /* Ties round upward, then reduce mod q_nu (needed at the wraparound). */
    return ((x + (nu ? (uint64_t)1 << (nu - 1) : 0)) >> nu) % rounded_modulus(q, nu);
}

static size_t packed_len(size_t count, uint64_t modulus) {
    return (count * bit_length(modulus - 1) + 7) / 8;
}

/* encoding.pack_values: least-significant bit first, ceil(log2 modulus) bits each. */
static void pack(uint8_t *out, const uint64_t *values, size_t count, uint64_t modulus) {
    unsigned width = bit_length(modulus - 1), bits = 0;
    u128 acc = 0; /* at most 7 + 63 pending bits */
    for (size_t i = 0; i < count; i++) {
        acc |= (u128)values[i] << bits;
        bits += width;
        while (bits >= 8) { *out++ = (uint8_t)acc; acc >>= 8; bits -= 8; }
    }
    if (bits) *out = (uint8_t)acc;
}

/* ------------------------------------------------------------------------ */
/* Framing and hash streams (lhbts/encoding.py)                             */

/* frame(tag, *parts) = PREFIX || for p in (tag, *parts): len(p) as 8 bytes BE || p */
static const uint8_t FRAME_PREFIX[19] = "LHBTS-reference-v1"; /* includes the NUL */

static uint64_t frame_size(size_t tag_len, size_t parts, uint64_t part_bytes) {
    return sizeof FRAME_PREFIX + 8 + tag_len + 8 * (uint64_t)parts + part_bytes;
}

static void absorb_len(shake256_ctx *x, uint64_t len) {
    uint8_t b[8];
    for (int i = 0; i < 8; i++) b[i] = (uint8_t)(len >> (56 - 8 * i));
    shake256_absorb(x, b, 8);
}

static void frame_begin(shake256_ctx *x, const char *tag) {
    shake256_absorb(x, FRAME_PREFIX, sizeof FRAME_PREFIX);
    absorb_len(x, strlen(tag));
    shake256_absorb(x, (const uint8_t *)tag, strlen(tag));
}

static void frame_part(shake256_ctx *x, const uint8_t *data, size_t len) {
    absorb_len(x, len);
    shake256_absorb(x, data, len);
}

/* Absorb pack(values), packing it through a bounded buffer. */
static void absorb_packed(shake256_ctx *x, const uint64_t *values, size_t count, uint64_t modulus) {
    uint8_t buf[1024];
    size_t used = 0;
    unsigned width = bit_length(modulus - 1), bits = 0;
    u128 acc = 0;
    for (size_t i = 0; i < count; i++) {
        acc |= (u128)values[i] << bits;
        bits += width;
        while (bits >= 8) {
            buf[used++] = (uint8_t)acc;
            acc >>= 8;
            bits -= 8;
        }
        if (used > sizeof buf - 16) { /* room for the next value's bytes */
            shake256_absorb(x, buf, used);
            used = 0;
        }
    }
    if (bits) buf[used++] = (uint8_t)acc;
    shake256_absorb(x, buf, used);
}

/* Wire header b"LHB1" || kind || parameter_id (Scheme._header). */
static void absorb_header(shake256_ctx *x, const lhbts_params *p, char kind) {
    uint8_t h[5] = {'L', 'H', 'B', '1', (uint8_t)kind};
    shake256_absorb(x, h, 5);
    shake256_absorb(x, p->parameter_id, 16);
}

/* A HashStream: SHAKE256 output read in order, one whole block at a time. */
typedef struct {
    shake256_ctx x;
    unsigned pos; /* next unread byte of buf; SHAKE256_RATE when empty */
    uint8_t buf[SHAKE256_RATE];
} xof_reader;

static void xof_begin(xof_reader *r) { shake256_init(&r->x); }

static void xof_finish(xof_reader *r) {
    shake256_finalize(&r->x);
    r->pos = SHAKE256_RATE;
}

static void xof_bytes(xof_reader *r, uint8_t *out, unsigned n) {
    while (n) {
        if (r->pos == SHAKE256_RATE) {
            shake256_squeeze(&r->x, r->buf, SHAKE256_RATE);
            r->pos = 0;
        }
        unsigned k = SHAKE256_RATE - r->pos;
        if (k > n) k = n;
        memcpy(out, r->buf + r->pos, k);
        r->pos += k;
        out += k;
        n -= k;
    }
}

/* HashStream.randbelow: little-endian bytes, masked, rejection sampled. */
static uint64_t xof_randbelow(xof_reader *r, uint64_t bound) {
    if (bound == 1) return 0;
    unsigned width = bit_length(bound - 1), nbytes = (width + 7) / 8;
    uint64_t mask = width == 64 ? ~(uint64_t)0 : ((uint64_t)1 << width) - 1;
    for (;;) {
        uint8_t b[8];
        uint64_t v = 0;
        xof_bytes(r, b, nbytes);
        for (unsigned i = 0; i < nbytes; i++) v |= (uint64_t)b[i] << (8 * i);
        v &= mask;
        if (v < bound) return v;
    }
}

#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define LITTLE_ENDIAN_HOST 1
#endif

/* Up to count draws of HashStream.randbelow(q) from len contiguous stream
 * bytes, stopping when fewer than one draw's bytes remain. Returns the number
 * of values; *used is the number of bytes consumed, rejections included. */
static size_t decode_uniform(const uint8_t *buf, size_t len, size_t *used, uint64_t *out,
                             size_t count, uint64_t q) {
    const unsigned width = bit_length(q - 1), nbytes = (width + 7) / 8;
    const uint64_t mask = width == 64 ? ~(uint64_t)0 : ((uint64_t)1 << width) - 1;
    size_t pos = 0, i = 0;
    while (i < count && pos + nbytes <= len) {
        uint64_t v = 0;
#ifdef LITTLE_ENDIAN_HOST
        if (pos + 8 <= len) {
            memcpy(&v, buf + pos, 8); /* bytes past nbytes are masked off */
        } else
#endif
        {
            for (unsigned k = 0; k < nbytes; k++) v |= (uint64_t)buf[pos + k] << (8 * k);
        }
        pos += nbytes;
        v &= mask;
        if (v < q) out[i++] = v;
    }
    *used = pos;
    return i;
}

/* count draws of xof_randbelow(r, q): decoded straight from the buffer, with
 * the general path for a draw that straddles two blocks. Same bytes, same
 * rejections, same order. */
static void xof_uniform(xof_reader *r, uint64_t *out, size_t count, uint64_t q) {
    size_t i = 0;
    while (i < count) {
        size_t used;
        i += decode_uniform(r->buf + r->pos, SHAKE256_RATE - r->pos, &used, out + i, count - i, q);
        r->pos += (unsigned)used;
        if (i < count) out[i++] = xof_randbelow(r, q);
    }
}

/* ------------------------------------------------------------------------ */
/* Parameters                                                               */

int lhbts_params_init(lhbts_params *p) {
    if (!p || p->degree < 2 || (p->degree & (p->degree - 1))) return LHBTS_EINVAL;
    if (p->rows < 1 || p->cols < 1 || p->cols + 2 > LHBTS_MAX_TERMS) return LHBTS_EINVAL;
    if (p->threshold < 1 || p->threshold > p->parties || p->parties >= p->q) return LHBTS_EINVAL;
    if (p->weight < 1 || p->weight > p->degree) return LHBTS_EINVAL;
    if (p->seed_bytes < 16 || p->seed_bytes > 128) return LHBTS_EINVAL;
    const unsigned nus[3] = {p->nu1, p->nu2, p->nu_pk};
    for (int i = 0; i < 3; i++)
        if (nus[i] >= bit_length(p->q) || rounded_modulus(p->q, nus[i]) < 2) return LHBTS_EINVAL;
    /* The C core needs an NTT-friendly prime (q = 1 mod 2n), as in the paper. */
    if (ring_init(&p->ring, p->degree, p->q)) return LHBTS_EINVAL;
    p->optimized = p->optimized ? 1 : 0;
    p->q_commit = p->optimized ? rounded_modulus(p->q, p->nu1) : p->q;
    p->q_agg = p->optimized ? rounded_modulus(p->q, p->nu2) : p->q;
    p->q_pk = p->optimized ? rounded_modulus(p->q, p->nu_pk) : p->q;
    p->resp_polys = p->optimized ? p->cols + 1 : p->rows + p->cols + 1;
    p->fused = ((u128)(p->cols + 2) * p->q) >> 64 == 0;
    if (lhbts_gauss_init(&p->gauss_secret, p->var_secret) || lhbts_gauss_init(&p->gauss_nonce, p->var_nonce) ||
        lhbts_gauss_init(&p->gauss_nonce2, p->optimized ? p->var_nonce2 : p->var_nonce))
        return LHBTS_EINVAL;
    /* Theorem 4.2: hint recovery needs q_nu2 >= 2 beta_h + 3. */
    if (p->optimized && (u128)p->q_agg < 2 * (u128)p->bound_hint + 3) return LHBTS_EINVAL;
    return LHBTS_OK;
}

/* ------------------------------------------------------------------------ */
/* Random oracles                                                           */

void lhbts_expand_matrix(const lhbts_params *p, uint64_t *A, const uint8_t *seed) {
    xof_reader r;
    xof_begin(&r);
    frame_begin(&r.x, "H_A");
    frame_part(&r.x, p->parameter_id, 16);
    frame_part(&r.x, seed, p->seed_bytes);
    xof_finish(&r);
    xof_uniform(&r, A, (size_t)p->rows * p->cols * p->degree, p->q); /* row-major */
}

void lhbts_hash_message(const lhbts_params *p, uint64_t *b, const uint8_t *msg, size_t len) {
    xof_reader r;
    xof_begin(&r);
    frame_begin(&r.x, "H_b");
    frame_part(&r.x, p->parameter_id, 16);
    frame_part(&r.x, msg, len);
    xof_finish(&r);
    xof_uniform(&r, b, (size_t)p->rows * p->degree, p->q);
}

void lhbts_hash_challenge(const lhbts_params *p, int8_t *c, const uint64_t *commitment,
                          const uint8_t *msg, size_t len) {
    const size_t count = (size_t)p->rows * p->degree;
    unsigned positions[LHBTS_MAX_DEGREE];
    xof_reader r;
    xof_begin(&r);
    frame_begin(&r.x, "H_c");
    frame_part(&r.x, p->parameter_id, 16);
    absorb_len(&r.x, packed_len(count, p->q_agg));
    absorb_packed(&r.x, commitment, count, p->q_agg);
    frame_part(&r.x, msg, len);
    xof_finish(&r);
    /* Partial Fisher-Yates: a uniform weight-w support, then a sign each. */
    for (unsigned i = 0; i < p->degree; i++) { positions[i] = i; c[i] = 0; }
    for (unsigned i = 0; i < p->weight; i++) {
        unsigned j = i + (unsigned)xof_randbelow(&r, p->degree - i), t = positions[i];
        positions[i] = positions[j];
        positions[j] = t;
        c[positions[i]] = xof_randbelow(&r, 2) == 0 ? 1 : -1;
    }
}

/* ------------------------------------------------------------------------ */
/* Keys and shares                                                          */

int lhbts_pk_init(const lhbts_params *p, lhbts_pk *pk, const uint8_t *seed, const uint64_t *t) {
    const size_t n = p->degree, tlen = (size_t)p->rows * n;
    memset(pk, 0, sizeof *pk);
    if (!canonical(t, tlen, p->q_pk)) return LHBTS_EINVAL;
    pk->t = alloc_polys(p, p->rows);
    pk->A_hat = alloc_polys(p, (size_t)p->rows * p->cols);
    pk->key_hat = alloc_polys(p, p->rows);
    pk->encoded_len = 21 + p->seed_bytes + packed_len(tlen, p->q_pk);
    pk->encoded = malloc(pk->encoded_len);
    if (!pk->t || !pk->A_hat || !pk->key_hat || !pk->encoded) {
        lhbts_pk_free(pk);
        return LHBTS_ENOMEM;
    }
    memcpy(pk->seed, seed, p->seed_bytes);
    memcpy(pk->t, t, tlen * sizeof *t);
    lhbts_expand_matrix(p, pk->A_hat, seed);
    for (size_t i = 0; i < (size_t)p->rows * p->cols; i++) ring_ntt(&p->ring, pk->A_hat + i * n);
    /* The verifier's key vector: 2^nu_pk * t_hat (Fig. 3); 2^nu_pk t_hat < q. */
    for (size_t i = 0; i < tlen; i++) pk->key_hat[i] = p->optimized ? t[i] << p->nu_pk : t[i];
    for (size_t i = 0; i < p->rows; i++) ring_ntt(&p->ring, pk->key_hat + i * n);
    /* Scheme.encode_public_key: header || seed || pack(t, q_pk). */
    memcpy(pk->encoded, "LHB1P", 5);
    memcpy(pk->encoded + 5, p->parameter_id, 16);
    memcpy(pk->encoded + 21, seed, p->seed_bytes);
    pack(pk->encoded + 21 + p->seed_bytes, t, tlen, p->q_pk);
    return LHBTS_OK;
}

void lhbts_pk_free(lhbts_pk *pk) {
    free(pk->t);
    free(pk->A_hat);
    free(pk->key_hat);
    free(pk->encoded);
    memset(pk, 0, sizeof *pk);
}

int lhbts_share_init(const lhbts_params *p, lhbts_share *share, unsigned party, const uint64_t *s) {
    const size_t n = p->degree, slen = (size_t)(p->rows + p->cols) * n;
    /* Sign2 multiplies c with s_1,i (optimized) or the whole s_i (base). */
    const size_t offset = p->optimized ? (size_t)p->rows * n : 0;
    const size_t used = p->optimized ? p->cols : p->rows + p->cols;
    memset(share, 0, sizeof *share);
    if (party < 1 || party > p->parties || !canonical(s, slen, p->q)) return LHBTS_EINVAL;
    share->party = party;
    share->s_hat = alloc_polys(p, used);
    share->seed_out = calloc((size_t)(p->parties + 1) * p->seed_bytes, 1);
    share->seed_in = calloc((size_t)(p->parties + 1) * p->seed_bytes, 1);
    share->have_seed = calloc(p->parties + 1, 1);
    if (!share->s_hat || !share->seed_out || !share->seed_in || !share->have_seed) {
        lhbts_share_free(share);
        return LHBTS_ENOMEM;
    }
    memcpy(share->s_hat, s + offset, used * n * sizeof *s);
    for (size_t i = 0; i < used; i++) ring_ntt(&p->ring, share->s_hat + i * n);
    return LHBTS_OK;
}

int lhbts_share_set_seeds(const lhbts_params *p, lhbts_share *share, unsigned peer,
                          const uint8_t *seed_out, const uint8_t *seed_in) {
    if (peer < 1 || peer > p->parties || peer == share->party) return LHBTS_EINVAL;
    memcpy(share->seed_out + (size_t)peer * p->seed_bytes, seed_out, p->seed_bytes);
    memcpy(share->seed_in + (size_t)peer * p->seed_bytes, seed_in, p->seed_bytes);
    share->have_seed[peer] = 1;
    return LHBTS_OK;
}

void lhbts_share_free(lhbts_share *share) {
    free(share->s_hat);
    free(share->seed_out);
    free(share->seed_in);
    free(share->have_seed);
    memset(share, 0, sizeof *share);
}

/* ------------------------------------------------------------------------ */
/* Protocol                                                                 */

static int check_transcript(const lhbts_params *p, const lhbts_transcript *tr) {
    if (!tr || !tr->ids || !tr->commitments || tr->k < p->threshold || tr->k > p->parties)
        return LHBTS_EINVAL;
    for (size_t i = 0; i < tr->k; i++)
        if (tr->ids[i] < 1 || tr->ids[i] > p->parties || (i && tr->ids[i] <= tr->ids[i - 1]))
            return LHBTS_EINVAL;
    if (!canonical(tr->commitments, tr->k * p->rows * p->degree, p->q_commit)) return LHBTS_EINVAL;
    return LHBTS_OK;
}

static long position_of(const lhbts_transcript *tr, unsigned party) {
    for (size_t i = 0; i < tr->k; i++)
        if (tr->ids[i] == party) return (long)i;
    return -1;
}

/* out = sum_j x_j y_j / R mod q, pointwise over terms pairs of NTT-domain
 * polynomials with entries at most q: the pre-inverse form of a sum of ring
 * products. Fused: terms q^2 < q 2^64, so one reduction per coefficient is
 * exact and gives the same canonical value as reducing every product. */
static void pointwise_sum(const lhbts_params *p, uint64_t *out, const uint64_t *const *x,
                          const uint64_t *const *y, size_t terms) {
    const size_t n = p->degree;
    if (p->fused) {
        u128 acc[LHBTS_MAX_DEGREE];
        for (size_t k = 0; k < n; k++) acc[k] = (u128)x[0][k] * y[0][k];
        for (size_t j = 1; j < terms; j++)
            for (size_t k = 0; k < n; k++) acc[k] += (u128)x[j][k] * y[j][k];
        for (size_t k = 0; k < n; k++) out[k] = mont_reduce(&p->ring, acc[k]);
    } else {
        memset(out, 0, n * sizeof *out);
        for (size_t j = 0; j < terms; j++) ring_pointwise_acc(&p->ring, out, x[j], y[j]);
    }
}

static void challenge_ntt(const lhbts_params *p, uint64_t *c_hat, const int8_t *c) {
    for (unsigned k = 0; k < p->degree; k++) c_hat[k] = c[k] > 0 ? 1 : c[k] < 0 ? p->q - 1 : 0;
    ring_ntt(&p->ring, c_hat);
}

int lhbts_sign1(const lhbts_params *p, const lhbts_pk *pk, lhbts_rng *rng, const uint8_t *msg,
                size_t len, uint64_t *nonce, uint64_t *commitment) {
    /* (r_0, r_1) with v_r, then r_2 with v_r' (v_r in L-HBTS). */
    const size_t first = (size_t)(p->rows + p->cols) * p->degree;
    for (size_t i = 0; i < first; i++) nonce[i] = lhbts_gauss_sample_mod(&p->gauss_nonce, rng, p->q);
    for (size_t i = 0; i < p->degree; i++)
        nonce[first + i] = lhbts_gauss_sample_mod(&p->gauss_nonce2, rng, p->q);
    return lhbts_commit(p, pk, msg, len, nonce, commitment);
}

int lhbts_commit(const lhbts_params *p, const lhbts_pk *pk, const uint8_t *msg, size_t len,
                 const uint64_t *nonce, uint64_t *commitment) {
    const size_t n = p->degree, rows = p->rows, cols = p->cols;
    if (!canonical(nonce, (rows + cols + 1) * n, p->q)) return LHBTS_EINVAL;
    uint64_t *b = alloc_polys(p, rows), *r_hat = alloc_polys(p, cols + 1), *acc = alloc_polys(p, 1);
    int rc = LHBTS_ENOMEM;
    if (!b || !r_hat || !acc) goto done;
    lhbts_hash_message(p, b, msg, len);
    for (size_t i = 0; i < rows; i++) ring_ntt(&p->ring, b + i * n);
    /* r_hat = NTT(r_1 || r_2): the blocks multiplied by A and by b. */
    memcpy(r_hat, nonce + rows * n, (cols + 1) * n * sizeof *nonce);
    for (size_t j = 0; j <= cols; j++) ring_ntt(&p->ring, r_hat + j * n);
    const uint64_t *x[LHBTS_MAX_TERMS], *y[LHBTS_MAX_TERMS];
    for (size_t j = 0; j <= cols; j++) y[j] = r_hat + j * n;
    for (size_t i = 0; i < rows; i++) {
        /* w_i = r_0 + A r_1 + b r_2, with one inverse transform per row. */
        for (size_t j = 0; j < cols; j++) x[j] = pk->A_hat + (i * cols + j) * n;
        x[cols] = b + i * n;
        pointwise_sum(p, acc, x, y, cols + 1);
        ring_invntt(&p->ring, acc);
        for (size_t k = 0; k < n; k++) {
            uint64_t w = mod_add(acc[k], nonce[i * n + k], p->q);
            commitment[i * n + k] = p->optimized ? lhbts_round(w, p->q, p->nu1) : w;
        }
    }
    rc = LHBTS_OK;
done:
    free(b);
    free(r_hat);
    free(acc);
    return rc;
}

int lhbts_aggregate(const lhbts_params *p, uint64_t *out, const lhbts_transcript *tr) {
    const size_t count = (size_t)p->rows * p->degree;
    int rc = check_transcript(p, tr);
    if (rc) return rc;
    memset(out, 0, count * sizeof *out);
    for (size_t s = 0; s < tr->k; s++) {
        const uint64_t *w = tr->commitments + s * count;
        /* Lift rounded messages: 2^nu1 w < q for canonical w < q_nu1. */
        for (size_t i = 0; i < count; i++)
            out[i] = mod_add(out[i], p->optimized ? w[i] << p->nu1 : w[i], p->q);
    }
    if (p->optimized)
        for (size_t i = 0; i < count; i++) out[i] = lhbts_round(out[i], p->q, p->nu2);
    return LHBTS_OK;
}

/* SHAKE256(Scheme._request(pk, message, commitments)), 64 bytes, streamed:
 * request = frame("request", [encoded pk,] message, frame("commitments",
 *           frame("signer", i as 8 bytes BE, encode_commitment(w_i)) ...)). */
static void request_digest(const lhbts_params *p, const lhbts_pk *pk, const uint8_t *msg,
                           size_t len, const lhbts_transcript *tr, uint8_t digest[64]) {
    const size_t count = (size_t)p->rows * p->degree;
    const uint64_t encoded = 21 + packed_len(count, p->q_commit);
    const uint64_t signer = frame_size(6, 2, 8 + encoded);
    const uint64_t commitments = frame_size(11, tr->k, tr->k * signer);
    shake256_ctx x;
    shake256_init(&x);
    frame_begin(&x, "request");
    if (!p->optimized) frame_part(&x, pk->encoded, pk->encoded_len);
    frame_part(&x, msg, len);
    absorb_len(&x, commitments);
    frame_begin(&x, "commitments");
    for (size_t s = 0; s < tr->k; s++) {
        uint8_t index[8];
        for (int i = 0; i < 8; i++) index[i] = (uint8_t)((uint64_t)tr->ids[s] >> (56 - 8 * i));
        absorb_len(&x, signer);
        frame_begin(&x, "signer");
        frame_part(&x, index, 8);
        absorb_len(&x, encoded);
        absorb_header(&x, p, 'C');
        absorb_packed(&x, tr->commitments + s * count, count, p->q_commit);
    }
    shake256_finalize(&x);
    shake256_squeeze(&x, digest, 64);
}

int lhbts_mask(const lhbts_params *p, const lhbts_pk *pk, const lhbts_share *share,
               const uint8_t *msg, size_t len, const lhbts_transcript *tr, uint64_t *mask) {
    const size_t count = (size_t)p->resp_polys * p->degree;
    uint8_t digest[64];
    int rc = check_transcript(p, tr);
    if (rc) return rc;
    if (position_of(tr, share->party) < 0) return LHBTS_EREJECT;
    for (size_t s = 0; s < tr->k; s++)
        if (tr->ids[s] != share->party && !share->have_seed[tr->ids[s]]) return LHBTS_EINVAL;
    /* Blocks covering one stream's count draws when nothing is rejected. */
    const size_t nbytes = (bit_length(p->q - 1) + 7) / 8;
    const size_t nblocks = (count * nbytes + SHAKE256_RATE - 1) / SHAKE256_RATE;
    const size_t span = nblocks * SHAKE256_RATE;
    uint64_t *term = alloc_polys(p, 2 * (size_t)p->resp_polys);
    uint8_t *stream = malloc(2 * span);
    if (!term || !stream) {
        free(term);
        free(stream);
        return LHBTS_ENOMEM;
    }
    request_digest(p, pk, msg, len, tr, digest);
    memset(mask, 0, count * sizeof *mask);
    /* For each peer j: + H_msk(seed(i,j), req) - H_msk(seed(j,i), req). The two
     * streams are squeezed together, two Keccak states per permutation call. */
    for (size_t s = 0; s < tr->k; s++) {
        const unsigned j = tr->ids[s];
        if (j == share->party) continue;
        shake256_ctx x[2];
        shake256x2_ctx x2;
        for (int k = 0; k < 2; k++) {
            shake256_init(&x[k]);
            frame_begin(&x[k], "H_mask");
            frame_part(&x[k], p->parameter_id, 16);
            frame_part(&x[k], (k ? share->seed_in : share->seed_out) + (size_t)j * p->seed_bytes,
                       p->seed_bytes);
            frame_part(&x[k], digest, 64);
            shake256_finalize(&x[k]);
        }
        shake256x2_init(&x2, &x[0], &x[1]);
        shake256x2_squeezeblocks(&x2, stream, stream + span, nblocks);
        for (unsigned k = 0; k < 2; k++) {
            const uint8_t *out = stream + k * span;
            uint64_t *t = term + k * count;
            size_t used, got = decode_uniform(out, span, &used, t, count, p->q);
            if (got < count) {
                /* Rejections ran past the shared blocks: continue this stream
                 * alone, from the last block and the byte where it stopped. */
                xof_reader r;
                shake256x2_get(&x2, k, &r.x);
                memcpy(r.buf, out + span - SHAKE256_RATE, SHAKE256_RATE);
                r.pos = (unsigned)(used - (span - SHAKE256_RATE));
                xof_uniform(&r, t + got, count - got, p->q);
            }
        }
        for (size_t i = 0; i < count; i++)
            mask[i] = mod_sub(mod_add(mask[i], term[i], p->q), term[count + i], p->q);
    }
    free(term);
    free(stream);
    return LHBTS_OK;
}

/* lambda_i = prod_{j in SS, j != i} (-j) / (i - j) mod q. */
static uint64_t lagrange(const lhbts_params *p, const lhbts_transcript *tr, unsigned i) {
    const ring_t *r = &p->ring;
    uint64_t num = 1, den = 1;
    for (size_t s = 0; s < tr->k; s++) {
        uint64_t j = tr->ids[s];
        if (j == i) continue;
        num = mul_mod(r, num, p->q - j);
        den = mul_mod(r, den, i > j ? i - j : p->q - (j - i));
    }
    return mul_mod(r, num, pow_mod(r, den, p->q - 2));
}

int lhbts_sign2(const lhbts_params *p, const lhbts_pk *pk, const lhbts_share *share,
                const uint8_t *msg, size_t len, const uint64_t *nonce,
                const uint64_t *own_commitment, const lhbts_transcript *tr, uint64_t *z) {
    const size_t n = p->degree, count = (size_t)p->rows * n;
    int rc = check_transcript(p, tr);
    if (rc) return rc;
    long me = position_of(tr, share->party);
    if (me < 0) return LHBTS_EREJECT;
    if (memcmp(tr->commitments + (size_t)me * count, own_commitment, count * sizeof *own_commitment))
        return LHBTS_EREJECT;
    if (!canonical(nonce, (size_t)(p->rows + p->cols + 1) * n, p->q)) return LHBTS_EINVAL;

    uint64_t *aggregate = alloc_polys(p, p->rows), *c_hat = alloc_polys(p, 1);
    uint64_t *acc = alloc_polys(p, 1);
    int8_t c[LHBTS_MAX_DEGREE];
    rc = LHBTS_ENOMEM;
    if (!aggregate || !c_hat || !acc) goto done;
    if ((rc = lhbts_aggregate(p, aggregate, tr))) goto done;
    lhbts_hash_challenge(p, c, aggregate, msg, len);
    if ((rc = lhbts_mask(p, pk, share, msg, len, tr, z))) goto done;
    challenge_ntt(p, c_hat, c);
    /* z_i = r_i + c lambda_i (s_i, 0) + msk_i, without the r_0/s_0 block if optimized. */
    const uint64_t lam = to_mont(&p->ring, lagrange(p, tr, share->party));
    const uint64_t *r = nonce + (p->optimized ? count : 0);
    for (size_t ell = 0; ell < p->resp_polys; ell++) {
        uint64_t *out = z + ell * n;
        if (ell + 1 < p->resp_polys) {
            for (size_t k = 0; k < n; k++)
                acc[k] = mont_mul(&p->ring, mont_mul(&p->ring, c_hat[k], share->s_hat[ell * n + k]), lam);
            ring_invntt(&p->ring, acc);
        } else {
            memset(acc, 0, n * sizeof *acc); /* the r_2 block has no secret term */
        }
        for (size_t k = 0; k < n; k++)
            out[k] = mod_add(out[k], mod_add(r[ell * n + k], acc[k], p->q), p->q);
    }
    rc = LHBTS_OK;
done:
    free(aggregate);
    free(c_hat);
    free(acc);
    return rc;
}

/* y = A z_1 + b z_2 - c * key, key = 2^nu_pk t_hat (optimized) or t. */
static int compute_y(const lhbts_params *p, const lhbts_pk *pk, const uint8_t *msg, size_t len,
                     const int8_t *c, const uint64_t *z1, const uint64_t *z2, uint64_t *y) {
    const size_t n = p->degree, rows = p->rows, cols = p->cols;
    uint64_t *b = alloc_polys(p, rows), *z_hat = alloc_polys(p, cols + 1), *c_hat = alloc_polys(p, 1);
    uint64_t *neg_c = alloc_polys(p, 1);
    const uint64_t *x[LHBTS_MAX_TERMS], *yy[LHBTS_MAX_TERMS];
    int rc = LHBTS_ENOMEM;
    if (!b || !z_hat || !c_hat || !neg_c) goto done;
    lhbts_hash_message(p, b, msg, len);
    for (size_t i = 0; i < rows; i++) ring_ntt(&p->ring, b + i * n);
    memcpy(z_hat, z1, cols * n * sizeof *z1);
    memcpy(z_hat + cols * n, z2, n * sizeof *z2);
    for (size_t j = 0; j <= cols; j++) ring_ntt(&p->ring, z_hat + j * n);
    challenge_ntt(p, c_hat, c);
    /* -c key enters the fused sum as the product (q - c) key, entries <= q. */
    for (size_t k = 0; k < n; k++) neg_c[k] = p->q - c_hat[k];
    for (size_t j = 0; j <= cols; j++) yy[j] = z_hat + j * n;
    yy[cols + 1] = neg_c;
    for (size_t i = 0; i < rows; i++) {
        uint64_t *acc = y + i * n;
        for (size_t j = 0; j < cols; j++) x[j] = pk->A_hat + (i * cols + j) * n;
        x[cols] = b + i * n;
        x[cols + 1] = pk->key_hat + i * n;
        if (p->fused) {
            pointwise_sum(p, acc, x, yy, cols + 2);
        } else {
            pointwise_sum(p, acc, x, yy, cols + 1);
            for (size_t k = 0; k < n; k++)
                acc[k] = mod_sub(acc[k], mont_mul(&p->ring, c_hat[k], pk->key_hat[i * n + k]), p->q);
        }
        ring_invntt(&p->ring, acc);
    }
    rc = LHBTS_OK;
done:
    free(b);
    free(z_hat);
    free(c_hat);
    free(neg_c);
    return rc;
}

int lhbts_combine(const lhbts_params *p, const lhbts_pk *pk, const uint8_t *msg, size_t len,
                  const lhbts_transcript *tr, const uint64_t *responses,
                  int8_t *c, uint64_t *z, uint64_t *h) {
    const size_t count = (size_t)p->rows * p->degree, zlen = (size_t)p->resp_polys * p->degree;
    int rc = check_transcript(p, tr);
    if (rc) return rc;
    if (!canonical(responses, tr->k * zlen, p->q)) return LHBTS_EINVAL;
    uint64_t *aggregate = alloc_polys(p, p->rows), *y = alloc_polys(p, p->rows);
    rc = LHBTS_ENOMEM;
    if (!aggregate || !y) goto done;
    /* Honest masks cancel: z = sum r_i + c (s, 0). */
    memset(z, 0, zlen * sizeof *z);
    for (size_t s = 0; s < tr->k; s++)
        for (size_t i = 0; i < zlen; i++) z[i] = mod_add(z[i], responses[s * zlen + i], p->q);
    if ((rc = lhbts_aggregate(p, aggregate, tr))) goto done;
    lhbts_hash_challenge(p, c, aggregate, msg, len);
    if (p->optimized) {
        if ((rc = compute_y(p, pk, msg, len, c, z, z + (size_t)p->cols * p->degree, y))) goto done;
        /* h = w_hat - round(y, nu2) mod q_nu2 */
        for (size_t i = 0; i < count; i++)
            h[i] = mod_sub(aggregate[i], lhbts_round(y[i], p->q, p->nu2), p->q_agg);
    }
    rc = LHBTS_OK;
done:
    free(aggregate);
    free(y);
    return rc;
}

/* Squared Euclidean norm of centered residues, added to *acc; 0 once it
 * exceeds bound2. Overflow-free: *acc <= bound2 throughout. */
static int norm2_within(u128 *acc, const uint64_t *v, size_t count, uint64_t modulus, u128 bound2) {
    for (size_t i = 0; i < count; i++) {
        uint64_t m = 2 * (u128)v[i] > modulus ? modulus - v[i] : v[i];
        u128 square = (u128)m * m;
        if (square > bound2 - *acc) return 0;
        *acc += square;
    }
    return 1;
}

int lhbts_verify(const lhbts_params *p, const lhbts_pk *pk, const uint8_t *msg, size_t len,
                 const int8_t *c, const uint64_t *z, const uint64_t *h) {
    const size_t n = p->degree, count = (size_t)p->rows * n;
    const u128 bound2 = (u128)p->bound_response * p->bound_response;
    unsigned weight = 0;
    for (size_t k = 0; k < n; k++) {
        if (c[k] < -1 || c[k] > 1) return 0;
        weight += c[k] != 0;
    }
    if (weight != p->weight || !canonical(z, (size_t)p->resp_polys * n, p->q)) return 0;

    uint64_t *y = alloc_polys(p, p->rows), *w = alloc_polys(p, p->rows);
    int8_t expect[LHBTS_MAX_DEGREE];
    u128 acc = 0;
    int rc = LHBTS_ENOMEM;
    if (!y || !w) goto done;
    rc = 0;
    if (!p->optimized) {
        if (!norm2_within(&acc, z, (size_t)p->resp_polys * n, p->q, bound2)) goto done;
        /* z_0 + A z_1 + b z_2 - c t = sum_i w_i */
        if ((rc = compute_y(p, pk, msg, len, c, z + count, z + count + (size_t)p->cols * n, y))) goto done;
        for (size_t i = 0; i < count; i++) w[i] = mod_add(z[i], y[i], p->q);
    } else {
        const uint64_t *z2 = z + (size_t)p->cols * n;
        u128 acc2 = 0;
        if (!canonical(h, count, p->q_agg)) goto done;
        for (size_t i = 0; i < count; i++) {
            uint64_t m = 2 * (u128)h[i] > p->q_agg ? p->q_agg - h[i] : h[i];
            if (m > p->bound_hint) goto done;
        }
        if (!norm2_within(&acc2, z2, n, p->q, (u128)p->bound_nonce2 * p->bound_nonce2)) goto done;
        if ((rc = compute_y(p, pk, msg, len, c, z, z2, y))) goto done;
        /* w_hat = round(y, nu2) + h; z_0 = 2^nu2 w_hat - y, checked with z_1. */
        for (size_t i = 0; i < count; i++) {
            w[i] = mod_add(lhbts_round(y[i], p->q, p->nu2), h[i], p->q_agg);
            y[i] = mod_sub(w[i] << p->nu2, y[i], p->q);
        }
        if (!norm2_within(&acc, y, count, p->q, bound2)) goto done;
        if (!norm2_within(&acc, z, (size_t)p->cols * n, p->q, bound2)) goto done;
    }
    lhbts_hash_challenge(p, expect, w, msg, len);
    rc = memcmp(c, expect, n) == 0;
done:
    free(y);
    free(w);
    return rc;
}

/* ------------------------------------------------------------------------ */
/* Dealer key generation (Scheme.keygen)                                    */

void lhbts_dealer_free(lhbts_dealer *dealer) {
    free(dealer->t);
    free(dealer->shares);
    free(dealer->pair_seeds);
    memset(dealer, 0, sizeof *dealer);
}

int lhbts_keygen(const lhbts_params *p, lhbts_rng *rng, lhbts_dealer *dealer) {
    const size_t n = p->degree, rows = p->rows, cols = p->cols, parties = p->parties;
    const size_t slen = (rows + cols) * n, sb = p->seed_bytes;
    memset(dealer, 0, sizeof *dealer);
    dealer->t = alloc_polys(p, rows);
    dealer->shares = calloc(parties * slen, sizeof(uint64_t));
    dealer->pair_seeds = calloc(parties * parties * sb, 1);
    uint64_t *coeffs = calloc((size_t)p->threshold * slen, sizeof(uint64_t));
    uint64_t *A_hat = alloc_polys(p, rows * cols), *s1_hat = alloc_polys(p, cols);
    uint64_t *acc = alloc_polys(p, 1);
    int rc = LHBTS_ENOMEM;
    if (!dealer->t || !dealer->shares || !dealer->pair_seeds || !coeffs || !A_hat || !s1_hat || !acc)
        goto done;

    /* The matrix seed, then s from the secret-key Gaussian (coeffs[0] = s mod q). */
    lhbts_rng_bytes(rng, dealer->seed, sb);
    for (size_t i = 0; i < slen; i++) coeffs[i] = lhbts_gauss_sample_mod(&p->gauss_secret, rng, p->q);

    /* t = s_0 + A s_1, rounded by nu_pk in L-HBTSopt. */
    lhbts_expand_matrix(p, A_hat, dealer->seed);
    for (size_t i = 0; i < rows * cols; i++) ring_ntt(&p->ring, A_hat + i * n);
    memcpy(s1_hat, coeffs + rows * n, cols * n * sizeof *s1_hat);
    for (size_t j = 0; j < cols; j++) ring_ntt(&p->ring, s1_hat + j * n);
    const uint64_t *x[LHBTS_MAX_TERMS], *y[LHBTS_MAX_TERMS];
    for (size_t j = 0; j < cols; j++) y[j] = s1_hat + j * n;
    for (size_t i = 0; i < rows; i++) {
        for (size_t j = 0; j < cols; j++) x[j] = A_hat + (i * cols + j) * n;
        pointwise_sum(p, acc, x, y, cols);
        ring_invntt(&p->ring, acc);
        for (size_t k = 0; k < n; k++) {
            const uint64_t v = mod_add(acc[k], coeffs[i * n + k], p->q);
            dealer->t[i * n + k] = p->optimized ? lhbts_round(v, p->q, p->nu_pk) : v;
        }
    }

    /* The other coefficients of the sharing polynomial, uniform in R_q^(m+n). */
    for (size_t i = slen; i < (size_t)p->threshold * slen; i++) coeffs[i] = lhbts_rng_below(rng, p->q);

    /* seed(i, j) for every ordered pair, i outer and j inner. */
    for (size_t i = 0; i < parties; i++)
        for (size_t j = 0; j < parties; j++)
            if (i != j) lhbts_rng_bytes(rng, dealer->pair_seeds + (i * parties + j) * sb, sb);

    /* s_i = F(i) by Horner's rule, coefficients from the top down: N (T - 1)
     * steps per coefficient, so it dominates at full threshold. Blocked so a
     * slice of every coefficient stays in cache across all parties. */
    const size_t top = (size_t)(p->threshold - 1) * slen, block = 256;
    for (size_t e0 = 0; e0 < slen; e0 += block) {
        const size_t e1 = e0 + block < slen ? e0 + block : slen;
        for (size_t i = 0; i < parties; i++) {
            uint64_t *share = dealer->shares + i * slen;
            const uint64_t point = to_mont(&p->ring, i + 1); /* mont_mul by it multiplies by i + 1 */
            memcpy(share + e0, coeffs + top + e0, (e1 - e0) * sizeof *share);
            for (size_t k = p->threshold - 1; k-- > 0;) {
                const uint64_t *coefficient = coeffs + k * slen;
                for (size_t e = e0; e < e1; e++)
                    share[e] = mod_add(mont_mul(&p->ring, share[e], point), coefficient[e], p->q);
            }
        }
    }
    rc = LHBTS_OK;
done:
    if (coeffs) memset(coeffs, 0, (size_t)p->threshold * slen * sizeof *coeffs); /* the secret */
    free(coeffs);
    free(A_hat);
    free(s1_hat);
    free(acc);
    if (rc) lhbts_dealer_free(dealer);
    return rc;
}

int lhbts_dealer_share(const lhbts_params *p, const lhbts_dealer *dealer, unsigned party,
                       lhbts_share *share) {
    const size_t slen = (size_t)(p->rows + p->cols) * p->degree, sb = p->seed_bytes;
    if (party < 1 || party > p->parties) return LHBTS_EINVAL;
    int rc = lhbts_share_init(p, share, party, dealer->shares + (party - 1) * slen);
    for (unsigned j = 1; !rc && j <= p->parties; j++)
        if (j != party)
            rc = lhbts_share_set_seeds(p, share, j,
                                       dealer->pair_seeds + ((size_t)(party - 1) * p->parties + (j - 1)) * sb,
                                       dealer->pair_seeds + ((size_t)(j - 1) * p->parties + (party - 1)) * sb);
    if (rc) lhbts_share_free(share);
    return rc;
}

