/* Check the C core against known-answer vectors from the Python reference:
 *
 *     ./build/check build/vectors/<name>.kat ...
 *
 * Every intermediate value of a signing session is recomputed from the same
 * inputs and compared exactly; the verifier must reproduce the reference
 * verdict on each tampered signature. Exit status 1 if anything differs. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kat.h"
#include "lhbts.h"

static int checks, failures;
static const char *current;

#define CHECK(cond, ...)                                              \
    do {                                                              \
        checks++;                                                     \
        if (!(cond)) {                                                \
            if (++failures <= 25) {                                   \
                fprintf(stderr, "  FAIL %s: ", current);              \
                fprintf(stderr, __VA_ARGS__);                         \
                fputc('\n', stderr);                                  \
            }                                                         \
        }                                                             \
    } while (0)

static int same(const uint64_t *a, const uint64_t *b, size_t count) {
    return count == 0 || !memcmp(a, b, count * sizeof *a);
}

static void *must(void *ptr) {
    if (!ptr) { fprintf(stderr, "out of memory\n"); exit(2); }
    return ptr;
}

static const char *u128_str(char buf[48], u128 x) {
    char *p = buf + 47;
    *p = '\0';
    do { *--p = (char)('0' + (int)(x % 10)); x /= 10; } while (x);
    return p;
}

/* The exact sampler must reproduce the reference's samples draw for draw. */
static void check_samplers(const kat_t *kat) {
    lhbts_gauss g;
    char buf[48];
    for (size_t i = 0; i < kat->nsamplers; i++) {
        const kat_sampler *s = &kat->samplers[i];
        lhbts_rng *rng = must(malloc(sizeof *rng));
        CHECK(lhbts_gauss_init(&g, s->variance) == 0, "gauss_init(%s)", u128_str(buf, s->variance));
        lhbts_rng_init(rng, s->seed, s->seed_len);
        size_t first_mismatch = s->count;
        for (size_t j = 0; j < s->count && first_mismatch == s->count; j++) {
            int negative;
            u128 magnitude;
            lhbts_gauss_sample(&g, rng, &negative, &magnitude);
            if (negative != s->negative[j] || magnitude != s->magnitude[j]) first_mismatch = j;
        }
        CHECK(first_mismatch == s->count, "Gaussian sample %zu of %zu at variance %s differs",
              first_mismatch, s->count, u128_str(buf, s->variance));
        free(rng);
    }
    const int selftest = lhbts_gauss_selftest();
    CHECK(selftest == 0, "sampler fast paths disagree with the general code %d times", selftest);
    CHECK(lhbts_gauss_init(&g, 0) == -1, "variance 0 accepted");
    CHECK(lhbts_gauss_init(&g, (u128)1 << 126) == -1, "variance 2^126 accepted");
    CHECK(lhbts_gauss_init(&g, ((u128)1 << 126) - 1) == 0, "variance 2^126 - 1 rejected");
}

static uint64_t isqrt128(u128 x) {
    uint64_t lo = 0, hi = UINT64_MAX;
    while (lo < hi) {
        uint64_t mid = lo + (hi - lo) / 2 + 1;
        if ((u128)mid * mid <= x) lo = mid; else hi = mid - 1;
    }
    return lo;
}

/* Smallest integer bound b with b^2 >= squared norm: Ver must accept the
 * honest signature with b and reject it with b - 1. */
static uint64_t tight(u128 square) {
    uint64_t b = isqrt128(square);
    return (u128)b * b == square ? b : b + 1;
}

static void check_bounds(const kat_t *kat, const lhbts_pk *pk) {
    lhbts_params p = kat->p; /* a copy whose bounds are moved to the honest norms */
    struct { const char *name; uint64_t *bound; uint64_t value; } cases[3] = {
        {"response", &p.bound_response, tight(kat->norm_response)},
        {"nonce2", &p.bound_nonce2, tight(kat->norm_nonce2)},
        {"hint", &p.bound_hint, kat->norm_hint},
    };
    for (int i = 0; i < (p.optimized ? 3 : 1); i++) {
        const uint64_t saved = *cases[i].bound;
        *cases[i].bound = cases[i].value;
        CHECK(lhbts_verify(&p, pk, kat->msg, kat->msg_len, kat->sig_c, kat->sig_z, kat->sig_h) == 1,
              "%s bound at the honest norm: rejected", cases[i].name);
        if (cases[i].value) {
            *cases[i].bound = cases[i].value - 1;
            CHECK(lhbts_verify(&p, pk, kat->msg, kat->msg_len, kat->sig_c, kat->sig_z, kat->sig_h) == 0,
                  "%s bound just below the honest norm: accepted", cases[i].name);
        }
        *cases[i].bound = saved;
    }
}

/* mont_reduce must return the canonical t / 2^64 mod q for every t < q 2^64,
 * including the top of that range: the Montgomery transforms need canonical
 * inputs, so a sum left in [q, 2q) would be wrong there (it is harmless only
 * for the lazy transforms). Edge and pseudo-random t, against u128 % q. */
static void check_mont_reduce(const ring_t *r) {
    const uint64_t q = r->q, rinv = pow_mod(r, (uint64_t)(((u128)1 << 64) % q), q - 2);
    const u128 top = (u128)q << 64;
    uint64_t s = 0x2545F4914F6CDD1DULL;
    int bad = 0;
    for (int i = 0; i < 4000; i++) {
        u128 t;
        if (i < 6) {
            const u128 edges[6] = {0, 1, q, top - 1, top - q, top / 2};
            t = edges[i];
        } else {
            s ^= s << 13; s ^= s >> 7; s ^= s << 17;
            const uint64_t hi = s;
            s ^= s << 13; s ^= s >> 7; s ^= s << 17;
            t = ((u128)hi << 64 | s) % top;
        }
        const uint64_t got = mont_reduce(r, t), want = mul_mod(r, (uint64_t)(t % q), rinv);
        bad += got != want;
    }
    CHECK(bad == 0, "mont_reduce is wrong or not canonical for %d of 4000 inputs", bad);
}

static void init_share(const kat_t *kat, lhbts_share *share, const kat_signer *sg) {
    CHECK(lhbts_share_init(&kat->p, share, sg->party, sg->share) == LHBTS_OK, "share_init %u", sg->party);
    for (size_t j = 0; j < sg->nseeds; j++)
        CHECK(lhbts_share_set_seeds(&kat->p, share, sg->peers[j], sg->seed_out[j], sg->seed_in[j]) == LHBTS_OK,
              "set_seeds %u/%u", sg->party, sg->peers[j]);
}

static void check_file(const char *path) {
    kat_t kat;
    kat_load(&kat, path);
    current = kat.name;
    const int before_checks = checks, before_failures = failures;
    lhbts_params *p = &kat.p;
    int rc = lhbts_params_init(p);
    CHECK(rc == LHBTS_OK, "params_init returned %d", rc);
    if (rc) goto out_nopk;
    CHECK(p->q_commit == kat.q_commit && p->q_agg == kat.q_agg && p->q_pk == kat.q_pk &&
              p->resp_polys == kat.resp_polys, "derived moduli / response size");

    const size_t n = p->degree, rows = p->rows, cols = p->cols, resp = p->resp_polys;
    const size_t wlen = rows * n, zlen = resp * n;
    uint64_t *buf = must(calloc(rows * cols * n + zlen + wlen, sizeof *buf));
    uint64_t *z = must(calloc(zlen, sizeof *z)), *h = must(calloc(wlen, sizeof *h));
    int8_t c[LHBTS_MAX_DEGREE];

    /* Ring arithmetic and rounding. */
    check_mont_reduce(&p->ring);
    ring_t *montgomery = must(malloc(sizeof *montgomery));
    *montgomery = p->ring;
    montgomery->lazy = 0;
    for (size_t i = 0; i < kat.nproducts; i++) {
        ring_mul(&p->ring, buf, kat.products[i].a, kat.products[i].b);
        CHECK(same(buf, kat.products[i].ab, n), "ring product %zu", i);
        ring_mul(montgomery, buf, kat.products[i].a, kat.products[i].b);
        CHECK(same(buf, kat.products[i].ab, n), "ring product %zu, Montgomery transforms", i);
    }
    free(montgomery);
    for (size_t i = 0; i < kat.nrounds; i++) {
        const kat_round *t = &kat.rounds[i];
        CHECK(lhbts_round(t->x, p->q, t->nu) == t->expected, "round(%llu, nu=%u)",
              (unsigned long long)t->x, t->nu);
    }

    /* Public key, matrix expansion, and the random oracles. */
    lhbts_pk pk;
    rc = lhbts_pk_init(p, &pk, kat.pk_seed, kat.pk_t);
    CHECK(rc == LHBTS_OK, "pk_init returned %d", rc);
    if (rc) goto out;
    CHECK(pk.encoded_len == kat.pk_encoded_len && !memcmp(pk.encoded, kat.pk_encoded, pk.encoded_len),
          "encoded public key");
    lhbts_expand_matrix(p, buf, kat.pk_seed);
    CHECK(same(buf, kat.matrix, rows * cols * n), "expanded matrix A");
    for (size_t i = 0; i < kat.nhm; i++) {
        lhbts_hash_message(p, buf, kat.hm[i].msg, kat.hm[i].len);
        CHECK(same(buf, kat.hm[i].b, wlen), "H_b, message %zu", i);
    }
    for (size_t i = 0; i < kat.nhc; i++) {
        lhbts_hash_challenge(p, c, kat.hc[i].commitment, kat.hc[i].msg, kat.hc[i].len);
        CHECK(!memcmp(c, kat.hc[i].c, n), "H_c, case %zu", i);
    }

    check_samplers(&kat);

    /* Dealer key generation from the reference's seed: the same public key,
     * and for every session signer the same share and pairwise seeds. */
    {
        lhbts_dealer dealer;
        lhbts_rng *krng = must(malloc(sizeof *krng));
        lhbts_rng_init(krng, kat.keygen_seed, kat.keygen_seed_len);
        rc = lhbts_keygen(p, krng, &dealer);
        CHECK(rc == LHBTS_OK, "keygen returned %d", rc);
        if (rc == LHBTS_OK) {
            const size_t slen = (rows + cols) * n;
            CHECK(!memcmp(dealer.seed, kat.pk_seed, p->seed_bytes) && same(dealer.t, kat.pk_t, wlen),
                  "keygen: public key");
            for (size_t s = 0; s < kat.k; s++) {
                const kat_signer *sg = &kat.signers[s];
                CHECK(same(dealer.shares + (sg->party - 1) * slen, sg->share, slen), "keygen: share of party %u",
                      sg->party);
                int seeds_ok = 1;
                for (size_t j = 0; j < sg->nseeds; j++) {
                    const size_t out = ((size_t)(sg->party - 1) * p->parties + (sg->peers[j] - 1)) * p->seed_bytes;
                    const size_t in = ((size_t)(sg->peers[j] - 1) * p->parties + (sg->party - 1)) * p->seed_bytes;
                    seeds_ok &= !memcmp(dealer.pair_seeds + out, sg->seed_out[j], p->seed_bytes) &&
                                !memcmp(dealer.pair_seeds + in, sg->seed_in[j], p->seed_bytes);
                }
                CHECK(seeds_ok, "keygen: pairwise seeds of party %u", sg->party);
                /* The dealer's share object matches the one built from the vectors. */
                lhbts_share from_dealer;
                CHECK(lhbts_dealer_share(p, &dealer, sg->party, &from_dealer) == LHBTS_OK, "dealer_share");
                rc = lhbts_mask(p, &pk, &from_dealer, kat.msg, kat.msg_len,
                                &(lhbts_transcript){kat.k, kat.ids, kat.commitments}, buf);
                CHECK(rc == LHBTS_OK && same(buf, sg->mask, zlen), "mask of party %u from the dealer's share",
                      sg->party);
                lhbts_share_free(&from_dealer);
            }
            lhbts_dealer_free(&dealer);
        }
        free(krng);
    }

    /* The signing session. */
    lhbts_share *shares = must(calloc(kat.k, sizeof *shares));
    for (size_t s = 0; s < kat.k; s++) init_share(&kat, &shares[s], &kat.signers[s]);
    const size_t nlen = (rows + cols + 1) * n;
    uint64_t *nonce = must(calloc(nlen, sizeof *nonce));
    lhbts_rng *rng = must(malloc(sizeof *rng));
    for (size_t s = 0; s < kat.k; s++) {
        const kat_signer *sg = &kat.signers[s];
        rc = lhbts_commit(p, &pk, kat.msg, kat.msg_len, sg->nonce, buf);
        CHECK(rc == LHBTS_OK && same(buf, sg->commitment, wlen), "Sign1 of party %u, given its nonce", sg->party);
        /* Sign1 in full: the nonce is drawn from the signer's seeded generator. */
        lhbts_rng_init(rng, sg->rng_seed, sg->rng_seed_len);
        rc = lhbts_sign1(p, &pk, rng, kat.msg, kat.msg_len, nonce, buf);
        CHECK(rc == LHBTS_OK && same(nonce, sg->nonce, nlen), "sampled nonce of party %u", sg->party);
        CHECK(rc == LHBTS_OK && same(buf, sg->commitment, wlen), "Sign1 of party %u", sg->party);
    }
    free(rng);
    free(nonce);
    const lhbts_transcript tr = {kat.k, kat.ids, kat.commitments};
    rc = lhbts_aggregate(p, buf, &tr);
    CHECK(rc == LHBTS_OK && same(buf, kat.aggregate, wlen), "aggregate commitment");
    lhbts_hash_challenge(p, c, kat.aggregate, kat.msg, kat.msg_len);
    CHECK(!memcmp(c, kat.challenge, n), "session challenge");
    for (size_t s = 0; s < kat.k; s++) {
        const kat_signer *sg = &kat.signers[s];
        rc = lhbts_mask(p, &pk, &shares[s], kat.msg, kat.msg_len, &tr, buf);
        CHECK(rc == LHBTS_OK && same(buf, sg->mask, zlen), "mask of party %u", sg->party);
        rc = lhbts_sign2(p, &pk, &shares[s], kat.msg, kat.msg_len, sg->nonce, sg->commitment, &tr, buf);
        CHECK(rc == LHBTS_OK && same(buf, sg->response, zlen), "Sign2 of party %u", sg->party);
    }
    rc = lhbts_combine(p, &pk, kat.msg, kat.msg_len, &tr, kat.responses, c, z, h);
    CHECK(rc == LHBTS_OK, "combine returned %d", rc);
    CHECK(!memcmp(c, kat.sig_c, n), "signature challenge");
    CHECK(same(z, kat.sig_z, zlen), "signature response z");
    if (p->optimized) CHECK(same(h, kat.sig_h, wlen), "signature hint h");
    CHECK(lhbts_verify(p, &pk, kat.msg, kat.msg_len, kat.sig_c, kat.sig_z, kat.sig_h) == 1,
          "honest signature rejected");
    check_bounds(&kat, &pk);
    for (size_t i = 0; i < kat.ntamper; i++) {
        const kat_tamper *t = &kat.tamper[i];
        int verdict = lhbts_verify(p, &pk, t->msg, t->len, t->c, t->z, t->h);
        CHECK(verdict == t->expected, "tampered %s: verify %d, reference %d", t->label, verdict, t->expected);
    }

    /* The same session with every other valid choice of arithmetic: fused
     * 128-bit sums or one reduction per product, lazy or Montgomery
     * transforms. Each fast path is allowed only where its bounds hold. */
    for (int fused = 0; fused <= p->fused; fused++)
        for (int lazy = 0; lazy <= p->ring.lazy; lazy++) {
            if (fused == p->fused && lazy == p->ring.lazy) continue;
            lhbts_params *ref = must(malloc(sizeof *ref));
            *ref = *p;
            ref->fused = fused;
            ref->ring.lazy = lazy;
            rc = lhbts_commit(ref, &pk, kat.msg, kat.msg_len, kat.signers[0].nonce, buf);
            CHECK(rc == LHBTS_OK && same(buf, kat.signers[0].commitment, wlen),
                  "Sign1 with fused=%d lazy=%d", fused, lazy);
            rc = lhbts_combine(ref, &pk, kat.msg, kat.msg_len, &tr, kat.responses, c, z, h);
            CHECK(rc == LHBTS_OK && !memcmp(c, kat.sig_c, n) && same(z, kat.sig_z, zlen) &&
                      (!p->optimized || same(h, kat.sig_h, wlen)),
                  "Combine with fused=%d lazy=%d", fused, lazy);
            CHECK(lhbts_verify(ref, &pk, kat.msg, kat.msg_len, kat.sig_c, kat.sig_z, kat.sig_h) == 1,
                  "Verify with fused=%d lazy=%d", fused, lazy);
            free(ref);
        }
    /* Which paths the parameters allow (checked against the stated bounds). */
    CHECK(p->fused == (((u128)(p->cols + 2) * p->q) >> 64 == 0) && p->ring.lazy == (p->q >> 62 == 0),
          "fast-path selection");

    /* Rejections (C only; the reference raises ProtocolError/ValueError). */
    const kat_signer *first = &kat.signers[0];
    uint64_t *other = must(malloc(kat.k * wlen * sizeof *other));
    memcpy(other, kat.commitments, kat.k * wlen * sizeof *other);
    uint64_t *own = must(malloc(wlen * sizeof *own));
    memcpy(own, first->commitment, wlen * sizeof *own);
    own[0] = (own[0] + 1) % p->q_commit;
    CHECK(lhbts_sign2(p, &pk, &shares[0], kat.msg, kat.msg_len, first->nonce, own, &tr, buf) == LHBTS_EREJECT,
          "Sign2 accepted a transcript without its own commitment");
    unsigned outsider = 1;
    while (outsider <= p->parties) {
        size_t s = 0;
        while (s < kat.k && kat.ids[s] != outsider) s++;
        if (s == kat.k) break;
        outsider++;
    }
    if (outsider <= p->parties) {
        lhbts_share stranger;
        CHECK(lhbts_share_init(p, &stranger, outsider, first->share) == LHBTS_OK, "share_init outsider");
        CHECK(lhbts_sign2(p, &pk, &stranger, kat.msg, kat.msg_len, first->nonce, first->commitment, &tr, buf)
                  == LHBTS_EREJECT, "Sign2 by a party outside the signer set");
        lhbts_share_free(&stranger);
    }
    unsigned *reversed = must(malloc(kat.k * sizeof *reversed));
    for (size_t s = 0; s < kat.k; s++) reversed[s] = kat.ids[kat.k - 1 - s];
    const lhbts_transcript unordered = {kat.k, reversed, kat.commitments};
    CHECK(lhbts_aggregate(p, buf, &unordered) == LHBTS_EINVAL, "unordered signer set accepted");
    const lhbts_transcript small = {p->threshold - 1, kat.ids, kat.commitments};
    CHECK(lhbts_aggregate(p, buf, &small) == LHBTS_EINVAL, "signer set below the threshold accepted");
    other[wlen - 1] = p->q_commit;
    const lhbts_transcript noncanonical = {kat.k, kat.ids, other};
    CHECK(lhbts_combine(p, &pk, kat.msg, kat.msg_len, &noncanonical, kat.responses, c, z, h) == LHBTS_EINVAL,
          "non-canonical first-round message accepted");
    lhbts_share seedless;
    CHECK(lhbts_share_init(p, &seedless, first->party, first->share) == LHBTS_OK, "share_init seedless");
    CHECK(lhbts_mask(p, &pk, &seedless, kat.msg, kat.msg_len, &tr, buf) == LHBTS_EINVAL,
          "mask computed without the pairwise seeds");
    lhbts_share_free(&seedless);

    free(reversed);
    free(own);
    free(other);
    for (size_t s = 0; s < kat.k; s++) lhbts_share_free(&shares[s]);
    free(shares);
    lhbts_pk_free(&pk);
out:
    free(buf);
    free(z);
    free(h);
out_nopk:
    printf("%-32s %4d checks  %s\n", kat.name, checks - before_checks,
           failures == before_failures ? "ok" : "FAILED");
    kat_free(&kat);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s vectors.kat ...\n", argv[0]);
        return 2;
    }
    for (int i = 1; i < argc; i++) check_file(argv[i]);
    printf("%d checks, %d failures (Keccak backend: %s)\n", checks, failures, shake256_backend());
    return failures ? 1 : 0;
}
