/* Time the C core on the paper's parameter sets, single-threaded:
 *
 *     ./build/bench build/vectors/<name>.kat ...
 *
 * Each vector file supplies a key, shares, nonces, and a session, so the timed
 * calls are checked against the reference outputs before timing. Sign1 is
 * timed in full, with the exact Gaussian sampler drawing from a SHAKE256
 * generator seeded by the operating system, and also without sampling.
 *
 * Parameter files (.params, written by gen_vectors.py for every row without
 * reduction losses and every row with them (Tables 6 and 7), with T = N) run complete
 * full-threshold sessions: the dealer generates keys
 * for all N parties, every party runs Sign1 and Sign2, Combine forms the
 * signature, and the benchmark fails unless Verify accepts every one. A
 * session with N = 1024 takes tens of seconds on one core; --max-signers=K
 * skips rows with N > K, --sessions=K sets the number of timed sessions per
 * row (default 5, 5, 5, 2, 1 for N = 4 ... 1024), and --raw adds one
 * machine-readable RESULT line per row (times in nanoseconds). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "fips202.h"
#include "kat.h"
#include "lhbts.h"

#define MAX_SAMPLES 401

static double now_ns(void) {
    struct timespec ts;
#ifdef CLOCK_MONOTONIC_RAW /* nanosecond resolution on macOS, where CLOCK_MONOTONIC has microseconds */
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
#else
    clock_gettime(CLOCK_MONOTONIC, &ts);
#endif
    return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
}

static int compare(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

/* Run stmt `reps` times per sample, at least 5 samples and for at least 0.3 s
 * (at most MAX_SAMPLES samples); print the median time of one stmt. */
#define BENCH_REPS(label, reps, stmt)                                              \
    do {                                                                           \
        double samples_[MAX_SAMPLES], start_ = now_ns();                           \
        int runs_ = 0;                                                             \
        while (runs_ < MAX_SAMPLES && (runs_ < 5 || now_ns() - start_ < 0.3e9)) {  \
            double t0_ = now_ns();                                                 \
            for (int rep_ = 0; rep_ < (reps); rep_++) { stmt; }                    \
            samples_[runs_++] = (now_ns() - t0_) / (reps);                         \
        }                                                                          \
        qsort(samples_, (size_t)runs_, sizeof *samples_, compare);                 \
        report(label, samples_[runs_ / 2], runs_);                                 \
    } while (0)
#define BENCH(label, stmt) BENCH_REPS(label, 1, stmt)

static void report(const char *label, double ns, int runs) {
    if (ns >= 1e6) printf("  %-46s %10.2f ms  (%d runs)\n", label, ns / 1e6, runs);
    else printf("  %-46s %10.1f us  (%d runs)\n", label, ns / 1e3, runs);
}

static void *must(void *ptr) {
    if (!ptr) { fprintf(stderr, "out of memory\n"); exit(2); }
    return ptr;
}

static void require(int ok, const char *what) {
    if (!ok) { fprintf(stderr, "bench: %s does not match the reference vectors\n", what); exit(1); }
}

static double median(double *v, size_t count) {
    qsort(v, count, sizeof *v, compare);
    return v[count / 2];
}

static double mean(const double *v, size_t count) {
    double sum = 0;
    for (size_t i = 0; i < count; i++) sum += v[i];
    return sum / (double)count;
}

static const char *fmt(char buf[24], double ns) {
    if (ns >= 1e9) snprintf(buf, 24, "%.2f s", ns / 1e9);
    else if (ns >= 1e6) snprintf(buf, 24, "%.2f ms", ns / 1e6);
    else snprintf(buf, 24, "%.1f us", ns / 1e3);
    return buf;
}

/* Complete full-threshold sessions for one parameter file (T = N): the dealer
 * generates keys for all N parties, every party runs Sign1 (with sampling)
 * and Sign2, Combine forms the signature, and Verify must accept it.
 *
 * The table reports means, as Threshold Raccoon and Ringtail do: per party,
 * a session's total over all N parties divided by N, averaged over sessions
 * (the mean over every party of every session); Combine, Verify, and the
 * session total are per-session means. "sign/pty" is Sign1 + Sign2 per
 * party. Keygen is the dealer's total; keygen/N divides it by N, which is
 * what Threshold Raccoon's harness prints as its KeyGen time. */
static void full_threshold(const char *path, lhbts_rng *rng, size_t max_signers, size_t sessions_override,
                           int raw) {
    kat_t kat;
    kat_load_params(&kat, path);
    lhbts_params *p = &kat.p;
    if (p->parties > max_signers) {
        kat_free(&kat);
        return;
    }
    if (lhbts_params_init(p)) { fprintf(stderr, "%s: invalid parameters\n", path); exit(1); }
    if (p->threshold != p->parties) { fprintf(stderr, "%s: not full threshold (T != N)\n", path); exit(1); }
    const size_t k = p->parties, n = p->degree;
    const size_t wlen = (size_t)p->rows * n, zlen = (size_t)p->resp_polys * n;
    const size_t nlen = (size_t)(p->rows + p->cols + 1) * n;
    const size_t sessions = sessions_override ? sessions_override : k <= 64 ? 5 : k <= 256 ? 2 : 1;
    char b0[24], b1[24], b2[24], b3[24], b4[24], b5[24], b6[24], b7[24];
    lhbts_dealer dealer;
    lhbts_pk pk;
    double t0 = now_ns();
    if (lhbts_keygen(p, rng, &dealer)) { fprintf(stderr, "bench: keygen failed\n"); exit(1); }
    const double keygen = now_ns() - t0;
    if (lhbts_pk_init(p, &pk, dealer.seed, dealer.t)) { fprintf(stderr, "bench: pk_init failed\n"); exit(1); }
    unsigned *ids = must(calloc(k, sizeof *ids));
    lhbts_share *shares = must(calloc(k, sizeof *shares));
    uint64_t *nonces = must(calloc(k * nlen, sizeof *nonces));
    uint64_t *commitments = must(calloc(k * wlen, sizeof *commitments));
    uint64_t *responses = must(calloc(k * zlen, sizeof *responses));
    uint64_t *z = must(calloc(zlen, sizeof *z)), *h = must(calloc(wlen, sizeof *h));
    double *sign1 = must(calloc(sessions * k, sizeof *sign1)), *sign2 = must(calloc(sessions * k, sizeof *sign2));
    double *combine = must(calloc(sessions, sizeof *combine)), *verify = must(calloc(sessions, sizeof *verify));
    double *total = must(calloc(sessions, sizeof *total));
    int8_t c[LHBTS_MAX_DEGREE];
    for (size_t s = 0; s < k; s++) {
        ids[s] = (unsigned)s + 1; /* all N parties */
        if (lhbts_dealer_share(p, &dealer, ids[s], &shares[s])) { fprintf(stderr, "bench: share\n"); exit(1); }
    }
    const lhbts_transcript tr = {k, ids, commitments};
    size_t verified = 0;
    /* Short sessions (N <= 64) start with one untimed, still verified, warm-up. */
    for (size_t step = k <= 64 ? 0 : 1; step <= sessions; step++) {
        const size_t run = step ? step - 1 : 0; /* warm-up results are overwritten */
        char message[64];
        const int len = snprintf(message, sizeof message, "full-threshold session, N = T = %zu, #%zu", k, step);
        const uint8_t *msg = (const uint8_t *)message;
        const double start = now_ns();
        for (size_t s = 0; s < k; s++) {
            t0 = now_ns();
            int rc = lhbts_sign1(p, &pk, rng, msg, (size_t)len, nonces + s * nlen, commitments + s * wlen);
            sign1[run * k + s] = now_ns() - t0;
            if (rc) { fprintf(stderr, "bench: Sign1 of party %u failed (%d)\n", ids[s], rc); exit(1); }
        }
        for (size_t s = 0; s < k; s++) {
            t0 = now_ns();
            int rc = lhbts_sign2(p, &pk, &shares[s], msg, (size_t)len, nonces + s * nlen,
                                 commitments + s * wlen, &tr, responses + s * zlen);
            sign2[run * k + s] = now_ns() - t0;
            if (rc) { fprintf(stderr, "bench: Sign2 of party %u failed (%d)\n", ids[s], rc); exit(1); }
        }
        t0 = now_ns();
        int rc = lhbts_combine(p, &pk, msg, (size_t)len, &tr, responses, c, z, h);
        combine[run] = now_ns() - t0;
        if (rc) { fprintf(stderr, "bench: Combine failed (%d)\n", rc); exit(1); }
        t0 = now_ns();
        const int ok = lhbts_verify(p, &pk, msg, (size_t)len, c, z, h);
        verify[run] = now_ns() - t0;
        total[run] = now_ns() - start;
        if (ok != 1) {
            fprintf(stderr, "bench: %s: the signature of session %zu was rejected\n", kat.name, step);
            exit(1);
        }
        verified += step != 0;
    }
    const size_t parties = sessions * k;
    const double sign1_mean = mean(sign1, parties), sign2_mean = mean(sign2, parties);
    const double combine_mean = mean(combine, sessions), verify_mean = mean(verify, sessions);
    const double total_mean = mean(total, sessions);
    printf("  %-36s %5zu %9s %9s %4zu %10s %10s %10s %9s %9s %9s %3zu/%zu\n", kat.name, k, fmt(b0, keygen),
           fmt(b1, keygen / (double)k), sessions, fmt(b2, sign1_mean), fmt(b3, sign2_mean),
           fmt(b4, sign1_mean + sign2_mean), fmt(b5, combine_mean), fmt(b6, verify_mean),
           fmt(b7, total_mean), verified, sessions);
    if (raw)
        printf("RESULT name=%s n=%zu sessions=%zu verified=%zu keygen_ns=%.0f keygen_per_party_ns=%.0f "
               "sign1_mean_ns=%.0f sign2_mean_ns=%.0f signing_mean_ns=%.0f combine_mean_ns=%.0f "
               "verify_mean_ns=%.0f session_mean_ns=%.0f sign1_median_ns=%.0f sign2_median_ns=%.0f "
               "combine_median_ns=%.0f verify_median_ns=%.0f session_median_ns=%.0f\n",
               kat.name, k, sessions, verified, keygen, keygen / (double)k, sign1_mean, sign2_mean,
               sign1_mean + sign2_mean, combine_mean, verify_mean, total_mean, median(sign1, parties),
               median(sign2, parties), median(combine, sessions), median(verify, sessions),
               median(total, sessions));
    fflush(stdout);
    for (size_t s = 0; s < k; s++) lhbts_share_free(&shares[s]);
    free(ids);
    free(shares);
    free(nonces);
    free(commitments);
    free(responses);
    free(z);
    free(h);
    free(sign1);
    free(sign2);
    free(combine);
    free(verify);
    free(total);
    lhbts_pk_free(&pk);
    lhbts_dealer_free(&dealer);
    kat_free(&kat);
}

static void bench_file(const char *path) {
    kat_t kat;
    kat_load(&kat, path);
    lhbts_params *p = &kat.p;
    require(lhbts_params_init(p) == LHBTS_OK, "parameters");
    const size_t n = p->degree, wlen = (size_t)p->rows * n, zlen = (size_t)p->resp_polys * n;
    unsigned bits = 0;
    while (bits < 64 && (p->q >> bits)) bits++;
    printf("%s: %s, N = %u, n x m = %u x %u, d = %u, q < 2^%u (medians)\n", kat.name,
           p->optimized ? "L-HBTSopt" : "L-HBTS", p->parties, p->rows, p->cols, p->degree, bits);

    lhbts_pk pk;
    uint64_t *w = must(calloc(wlen, sizeof *w)), *z = must(calloc(zlen, sizeof *z));
    uint64_t *h = must(calloc(wlen, sizeof *h)), *poly = must(calloc(n, sizeof *poly));
    int8_t c[LHBTS_MAX_DEGREE];
    memcpy(poly, kat.products[2].a, n * sizeof *poly);

    BENCH_REPS("NTT + inverse NTT (one polynomial)", 100,
               (ring_ntt(&p->ring, poly), ring_invntt(&p->ring, poly)));
    BENCH("public key setup: expand A, NTTs (once/key)",
          (lhbts_pk_init(p, &pk, kat.pk_seed, kat.pk_t), lhbts_pk_free(&pk)));
    require(lhbts_pk_init(p, &pk, kat.pk_seed, kat.pk_t) == LHBTS_OK, "public key");

    lhbts_share *shares = must(calloc(kat.k, sizeof *shares));
    for (size_t s = 0; s < kat.k; s++) {
        const kat_signer *sg = &kat.signers[s];
        require(lhbts_share_init(p, &shares[s], sg->party, sg->share) == LHBTS_OK, "share");
        for (size_t j = 0; j < sg->nseeds; j++)
            lhbts_share_set_seeds(p, &shares[s], sg->peers[j], sg->seed_out[j], sg->seed_in[j]);
    }
    const kat_signer *me = &kat.signers[0];
    const lhbts_transcript tr = {kat.k, kat.ids, kat.commitments};

    lhbts_commit(p, &pk, kat.msg, kat.msg_len, me->nonce, w);
    require(!memcmp(w, me->commitment, wlen * sizeof *w), "Sign1");
    lhbts_sign2(p, &pk, &shares[0], kat.msg, kat.msg_len, me->nonce, me->commitment, &tr, z);
    require(!memcmp(z, me->response, zlen * sizeof *z), "Sign2");
    lhbts_combine(p, &pk, kat.msg, kat.msg_len, &tr, kat.responses, c, z, h);
    require(!memcmp(c, kat.sig_c, n) && !memcmp(z, kat.sig_z, zlen * sizeof *z), "Combine");
    require(lhbts_verify(p, &pk, kat.msg, kat.msg_len, kat.sig_c, kat.sig_z, kat.sig_h) == 1, "Verify");

    lhbts_rng *rng = must(malloc(sizeof *rng));
    uint64_t *nonce = must(calloc((size_t)(p->rows + p->cols + 1) * n, sizeof *nonce));
    if (lhbts_rng_init_system(rng)) { fprintf(stderr, "bench: no system entropy\n"); exit(1); }
    BENCH_REPS("Gaussian sample at v_r (one coefficient)", 1000,
               (void)lhbts_gauss_sample_mod(&p->gauss_nonce, rng, p->q));
    if (p->optimized)
        BENCH_REPS("Gaussian sample at v_r' (one coefficient)", 1000,
                   (void)lhbts_gauss_sample_mod(&p->gauss_nonce2, rng, p->q));
    BENCH("Sign1 per party, with sampling",
          lhbts_sign1(p, &pk, rng, kat.msg, kat.msg_len, nonce, w));
    BENCH("  of which: without sampling",
          lhbts_commit(p, &pk, kat.msg, kat.msg_len, me->nonce, w));
    char label[96];
    snprintf(label, sizeof label, "Sign2 per party, |SS| = %zu", kat.k);
    BENCH(label, lhbts_sign2(p, &pk, &shares[0], kat.msg, kat.msg_len, me->nonce, me->commitment, &tr, z));
    snprintf(label, sizeof label, "Combine, |SS| = %zu", kat.k);
    BENCH(label, lhbts_combine(p, &pk, kat.msg, kat.msg_len, &tr, kat.responses, c, z, h));
    BENCH("Verify", lhbts_verify(p, &pk, kat.msg, kat.msg_len, kat.sig_c, kat.sig_z, kat.sig_h));

    printf("\n");

    free(nonce);
    free(rng);
    for (size_t s = 0; s < kat.k; s++) lhbts_share_free(&shares[s]);
    free(shares);
    lhbts_pk_free(&pk);
    free(w);
    free(z);
    free(h);
    free(poly);
    kat_free(&kat);
}

static int has_suffix(const char *s, const char *suffix) {
    const size_t a = strlen(s), b = strlen(suffix);
    return a >= b && !strcmp(s + a - b, suffix);
}

int main(int argc, char **argv) {
    size_t max_signers = (size_t)-1, sessions = 0;
    int files = 0, params = 0, raw = 0;
    for (int i = 1; i < argc; i++) {
        if (!strncmp(argv[i], "--max-signers=", 14)) max_signers = (size_t)strtoull(argv[i] + 14, NULL, 10);
        else if (!strncmp(argv[i], "--sessions=", 11)) sessions = (size_t)strtoull(argv[i] + 11, NULL, 10);
        else if (!strcmp(argv[i], "--raw")) raw = 1;
        else if (has_suffix(argv[i], ".params")) params++;
        else files++;
    }
    if (!files && !params) {
        fprintf(stderr, "usage: %s [--max-signers=K] [--sessions=K] [--raw] vectors.kat ... rows.params ...\n",
                argv[0]);
        return 2;
    }
    printf("Single thread. Keccak backend: %s. Sampling: exact (CKS), variable time.\n\n",
           shake256_backend());
    for (int i = 1; i < argc; i++)
        if (strncmp(argv[i], "--", 2) && !has_suffix(argv[i], ".params")) bench_file(argv[i]);
    if (!params) return 0;
    printf("Complete full-threshold sessions (T = N): every party runs Sign1 and Sign2; every\n"
           "signature is verified. Keys from the dealer, generated once per row. Means: per party\n"
           "over all parties of all sessions, otherwise per session; sign/pty = Sign1 + Sign2.\n");
    printf("  %-36s %5s %9s %9s %4s %10s %10s %10s %9s %9s %9s %s\n", "Parameter row", "N=T", "keygen",
           "keygen/N", "runs", "Sign1/pty", "Sign2/pty", "sign/pty", "Combine", "Verify", "session",
           "verified");
    lhbts_rng *rng = must(malloc(sizeof *rng));
    if (lhbts_rng_init_system(rng)) { fprintf(stderr, "bench: no system entropy\n"); return 1; }
    /* Warm up for about 0.3 s: the first work after process start runs slower. */
    {
        lhbts_gauss g;
        lhbts_gauss_init(&g, (u128)1 << 81);
        volatile uint64_t sink = 0;
        for (const double start = now_ns(); now_ns() - start < 0.3e9;)
            for (int j = 0; j < 1000; j++) sink += lhbts_gauss_sample_mod(&g, rng, 3);
    }
    for (int i = 1; i < argc; i++)
        if (has_suffix(argv[i], ".params")) full_threshold(argv[i], rng, max_signers, sessions, raw);
    free(rng);
    return 0;
}
