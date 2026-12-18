/* C core of L-HBTSopt (the paper's L-HBTS, Fig. 3) and of L-HBTS (an earlier
 * variant without bit dropping), compatible byte for byte
 * with the Python reference in ../lhbts: the same random-oracle
 * instantiations (H_A, H_b, H_c, H_msk), framing, packing, and rounding, so
 * every intermediate value can be checked against it (see check.c).
 *
 * Scope of this core:
 * - Sign1 samples its nonce with the exact Gaussian sampler of gauss.h from a
 *   caller-supplied lhbts_rng; lhbts_commit is Sign1 given the nonce.
 * - Key generation is the paper's trusted dealer (lhbts_keygen), as in the
 *   reference; there is no distributed key generation.
 * - Execution state (the single-use rule for each Sign1 execution) is the
 *   caller's responsibility, as are key/share binding checks.
 * - Not constant time, and not reviewed for side channels.
 *
 * Vectors of polynomials are flat arrays of count * degree residues, in the
 * block order of the Python tuples. Unless stated otherwise, inputs must be
 * canonical (0 <= x < modulus); functions reject non-canonical protocol
 * messages with LHBTS_EINVAL. */
#ifndef LHBTS_H
#define LHBTS_H

#include <stddef.h>
#include <stdint.h>

#include "gauss.h"
#include "ring.h"
#include "rng.h"

enum { LHBTS_OK = 0, LHBTS_EINVAL = -1, LHBTS_EREJECT = -2, LHBTS_ENOMEM = -3 };

/* Most products in one matrix-vector row (cols + 2); bounds cols. */
#define LHBTS_MAX_TERMS 64

typedef struct {
    /* Inputs, as in lhbts/parameters.py; set before lhbts_params_init. */
    int optimized;
    unsigned degree, rows, cols, parties, threshold, weight;
    unsigned nu1, nu2, nu_pk, seed_bytes;
    uint64_t q;
    /* Integer variances of s, of (r_0, r_1), and of r_2 in L-HBTSopt
     * (Parameters.*_variance); L-HBTS samples r_2 with var_nonce. */
    u128 var_secret, var_nonce, var_nonce2;
    /* Parameters.bounds(optimized); nonce2 and hint are unused (0) for L-HBTS. */
    uint64_t bound_response, bound_nonce2, bound_hint;
    uint8_t parameter_id[16]; /* Scheme.parameter_id: domain separation for every hash */

    /* Derived by lhbts_params_init. */
    uint64_t q_commit;   /* first-round messages: q_nu1 (optimized) or q */
    uint64_t q_agg;      /* rounded aggregate and hint: q_nu2 (optimized) or q */
    uint64_t q_pk;       /* published key vector: q_nu_pk (optimized) or q */
    unsigned resp_polys; /* response polynomials: cols + 1 or rows + cols + 1 */
    lhbts_gauss gauss_secret;              /* sampler for the secret key s */
    lhbts_gauss gauss_nonce, gauss_nonce2; /* samplers for (r_0, r_1) and r_2 */
    /* (cols + 2) q < 2^64: a matrix-vector product accumulates each output
     * coefficient's products in 128 bits and reduces once. 0 selects the
     * reference arithmetic (one reduction per product); results are equal. */
    int fused;
    ring_t ring;
} lhbts_params;

typedef struct {
    uint8_t seed[128];  /* matrix seed (Remark 4.1) */
    uint64_t *t;        /* rows * n, mod q_pk: t_hat (optimized) or t */
    uint64_t *A_hat;    /* rows * cols * n: A in the NTT domain */
    uint64_t *key_hat;  /* rows * n: NTT of 2^nu_pk * t_hat (or of t) */
    uint8_t *encoded;   /* Scheme.encode_public_key(pk), hashed in L-HBTS masks */
    size_t encoded_len;
} lhbts_pk;

typedef struct {
    unsigned party;     /* 1..N */
    uint64_t *s_hat;    /* NTT of the block of s_i that Sign2 uses: s_1,i (optimized) or s_i */
    uint8_t *seed_out;  /* seed(i, j) at offset j * seed_bytes */
    uint8_t *seed_in;   /* seed(j, i) at offset j * seed_bytes */
    uint8_t *have_seed; /* have_seed[j]: both seeds for peer j were set */
} lhbts_share;

/* Validate the inputs and derive the rest (incl. q_nu2 >= 2 beta_h + 3). */
int lhbts_params_init(lhbts_params *p);

/* Canonical rounded high part of a canonical x mod q (ring.round_coeff). */
uint64_t lhbts_round(uint64_t x, uint64_t q, unsigned nu);

/* Random oracles. A: rows * cols * n coefficients; b: rows * n; c: degree
 * coefficients in {-1, 0, 1}; commitment: rows * n residues mod q_agg. */
void lhbts_expand_matrix(const lhbts_params *p, uint64_t *A, const uint8_t *seed);
void lhbts_hash_message(const lhbts_params *p, uint64_t *b, const uint8_t *msg, size_t len);
void lhbts_hash_challenge(const lhbts_params *p, int8_t *c, const uint64_t *commitment,
                          const uint8_t *msg, size_t len);

/* t: rows * n residues mod q_pk. */
int lhbts_pk_init(const lhbts_params *p, lhbts_pk *pk, const uint8_t *seed, const uint64_t *t);
void lhbts_pk_free(lhbts_pk *pk);

int lhbts_share_init(const lhbts_params *p, lhbts_share *share, unsigned party, const uint64_t *s);
int lhbts_share_set_seeds(const lhbts_params *p, lhbts_share *share, unsigned peer,
                          const uint8_t *seed_out, const uint8_t *seed_in);
void lhbts_share_free(lhbts_share *share);

/* A signer set: k distinct indices in increasing order, with T <= k <= N, and
 * their first-round messages (k * rows * n residues mod q_commit). */
typedef struct {
    size_t k;
    const unsigned *ids;
    const uint64_t *commitments;
} lhbts_transcript;

/* The dealer's output for all N parties (Scheme.keygen). */
typedef struct {
    uint8_t seed[128];   /* matrix seed of the public key */
    uint64_t *t;         /* rows * n, mod q_pk: the public key vector */
    uint64_t *shares;    /* party i's Shamir share s_i at (i - 1) * (rows + cols) * n */
    uint8_t *pair_seeds; /* seed(i, j) at ((i - 1) * N + (j - 1)) * seed_bytes */
} lhbts_dealer;

/* Dealer key generation: s from the secret-key Gaussian, t = s_0 + A s_1
 * (rounded by nu_pk in L-HBTSopt), Shamir shares of s at 1..N with a random
 * degree-(T-1) polynomial, and a fresh seed for every ordered pair. It draws
 * from rng exactly as Scheme.keygen does, so the same seed gives the same
 * key, shares, and seeds as the reference. Memory: about
 * N (rows + cols) n 8 + N^2 seed_bytes bytes. */
int lhbts_keygen(const lhbts_params *p, lhbts_rng *rng, lhbts_dealer *dealer);
void lhbts_dealer_free(lhbts_dealer *dealer);
/* Party `party`'s share with its seeds for every peer. */
int lhbts_dealer_share(const lhbts_params *p, const lhbts_dealer *dealer, unsigned party,
                       lhbts_share *share);

/* Sign1: sample the nonce r_i = (r_0, r_1, r_2) as Signer.sign1 does
 * ((rows + cols + 1) * n residues mod q, drawn in the reference's order), keep
 * it for Sign2, and compute the first-round message (rows * n residues mod
 * q_commit). */
int lhbts_sign1(const lhbts_params *p, const lhbts_pk *pk, lhbts_rng *rng, const uint8_t *msg,
                size_t len, uint64_t *nonce, uint64_t *commitment);
/* Sign1 given its randomness: nonce = r_i, (rows + cols + 1) * n residues mod q.
 * commitment: rows * n residues mod q_commit. */
int lhbts_commit(const lhbts_params *p, const lhbts_pk *pk, const uint8_t *msg, size_t len,
                 const uint64_t *nonce, uint64_t *commitment);
/* The aggregate that H_c hashes: rows * n residues mod q_agg. */
int lhbts_aggregate(const lhbts_params *p, uint64_t *out, const lhbts_transcript *tr);
/* msk_i for this transcript: resp_polys * n residues mod q. */
int lhbts_mask(const lhbts_params *p, const lhbts_pk *pk, const lhbts_share *share,
               const uint8_t *msg, size_t len, const lhbts_transcript *tr, uint64_t *mask);
/* Sign2: z_i, resp_polys * n residues mod q. Returns LHBTS_EREJECT if the
 * signer is absent or its own first-round message differs from commitment. */
int lhbts_sign2(const lhbts_params *p, const lhbts_pk *pk, const lhbts_share *share,
                const uint8_t *msg, size_t len, const uint64_t *nonce,
                const uint64_t *own_commitment, const lhbts_transcript *tr, uint64_t *z);
/* Combine: c (degree), z (resp_polys * n), h (rows * n mod q_agg; optimized only). */
int lhbts_combine(const lhbts_params *p, const lhbts_pk *pk, const uint8_t *msg, size_t len,
                  const lhbts_transcript *tr, const uint64_t *responses,
                  int8_t *c, uint64_t *z, uint64_t *h);
/* Ver: 1 to accept, 0 to reject, negative if memory ran out (treat any value
 * other than 1 as rejection); h is ignored for L-HBTS. */
int lhbts_verify(const lhbts_params *p, const lhbts_pk *pk, const uint8_t *msg, size_t len,
                 const int8_t *c, const uint64_t *z, const uint64_t *h);

#endif
