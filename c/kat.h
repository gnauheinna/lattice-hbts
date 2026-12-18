/* Reader for the known-answer vectors written by gen_vectors.py. Shared by
 * check.c and bench.c. Malformed files abort the program. */
#ifndef LHBTS_KAT_H
#define LHBTS_KAT_H

#include <stddef.h>
#include <stdint.h>

#include "lhbts.h"

typedef struct { uint64_t *a, *b, *ab; } kat_product;
typedef struct { uint64_t x, expected; unsigned nu; } kat_round;
typedef struct { uint8_t *msg; size_t len; uint64_t *b; } kat_hash_message;
typedef struct { uint64_t *commitment; uint8_t *msg; size_t len; int8_t *c; } kat_hash_challenge;
typedef struct { char label[64]; int expected; uint8_t *msg; size_t len; int8_t *c; uint64_t *z, *h; } kat_tamper;
typedef struct { u128 variance; uint8_t *seed; size_t seed_len, count; int *negative; u128 *magnitude; } kat_sampler;

typedef struct {
    unsigned party;
    uint8_t *rng_seed; /* this signer's generator: Sign1 draws its nonce from it */
    size_t rng_seed_len;
    uint64_t *share, *nonce, *commitment, *mask, *response;
    size_t nseeds;
    unsigned *peers;
    uint8_t **seed_out, **seed_in;
} kat_signer;

typedef struct {
    char name[128];
    lhbts_params p; /* inputs filled; call lhbts_params_init */
    uint64_t q_commit, q_agg, q_pk;
    unsigned resp_polys;
    size_t nproducts, nrounds, nhm, nhc, nsamplers, ntamper, k;
    kat_product *products;
    kat_round *rounds;
    uint8_t *keygen_seed, *pk_seed, *pk_encoded; /* keygen_seed: the dealer's generator */
    size_t keygen_seed_len, pk_encoded_len;
    uint64_t *pk_t, *matrix;
    kat_hash_message *hm;
    kat_hash_challenge *hc;
    kat_sampler *samplers;
    uint8_t *msg;
    size_t msg_len;
    unsigned *ids;
    kat_signer *signers;
    uint64_t *commitments, *responses; /* all signers, in id order */
    uint64_t *aggregate, *sig_z, *sig_h;
    int8_t *challenge, *sig_c;
    u128 norm_response, norm_nonce2; /* squared Euclidean norms of the honest signature */
    uint64_t norm_hint;              /* its hint's infinity norm */
    kat_tamper *tamper;
    void **allocations;
    size_t nallocations, cap;
} kat_t;

void kat_load(kat_t *kat, const char *path);
/* A parameter file: only the parameter block (name through derived) is set. */
void kat_load_params(kat_t *kat, const char *path);
void kat_free(kat_t *kat);

#endif
