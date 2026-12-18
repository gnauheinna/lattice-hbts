#include "kat.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    kat_t *kat;
    char *buf, *pos;
    const char *path;
} reader;

static void fail(const reader *r, const char *what, const char *token) {
    fprintf(stderr, "%s: malformed vectors: %s (at %s)\n", r->path, what, token ? token : "EOF");
    exit(2);
}

static void *track(kat_t *kat, void *ptr) {
    if (!ptr) { fprintf(stderr, "out of memory\n"); exit(2); }
    if (kat->nallocations == kat->cap) {
        kat->cap = kat->cap ? 2 * kat->cap : 64;
        kat->allocations = realloc(kat->allocations, kat->cap * sizeof *kat->allocations);
        if (!kat->allocations) { fprintf(stderr, "out of memory\n"); exit(2); }
    }
    return kat->allocations[kat->nallocations++] = ptr;
}

static void *alloc(reader *r, size_t count, size_t size) {
    return track(r->kat, calloc(count ? count : 1, size));
}

static char *token(reader *r) {
    while (*r->pos == ' ' || *r->pos == '\n' || *r->pos == '\t' || *r->pos == '\r') r->pos++;
    if (!*r->pos) return NULL;
    char *start = r->pos;
    while (*r->pos && *r->pos != ' ' && *r->pos != '\n' && *r->pos != '\t' && *r->pos != '\r') r->pos++;
    if (*r->pos) *r->pos++ = '\0';
    return start;
}

static void expect(reader *r, const char *word) {
    char *t = token(r);
    if (!t || strcmp(t, word)) fail(r, word, t);
}

static uint64_t number(reader *r) {
    char *t = token(r), *end;
    if (!t) fail(r, "number", t);
    errno = 0;
    unsigned long long v = strtoull(t, &end, 10);
    if (*end || errno || t[0] == '-') fail(r, "unsigned number", t);
    return v;
}

static long long signed_number(reader *r) {
    char *t = token(r), *end;
    if (!t) fail(r, "number", t);
    errno = 0;
    long long v = strtoll(t, &end, 10);
    if (*end || errno) fail(r, "signed number", t);
    return v;
}

/* Squared norms can exceed 64 bits. */
static u128 wide_number(reader *r) {
    char *t = token(r);
    if (!t || !*t) fail(r, "number", t);
    u128 v = 0;
    for (char *d = t; *d; d++) {
        if (*d < '0' || *d > '9' || v > (~(u128)0 - 9) / 10) fail(r, "unsigned number", t);
        v = 10 * v + (unsigned)(*d - '0');
    }
    return v;
}

/* A signed decimal of any size up to 2^128 - 1 in magnitude. */
static void signed_wide(reader *r, int *negative, u128 *magnitude) {
    char *t = token(r);
    if (!t || !*t) fail(r, "number", t);
    *negative = *t == '-';
    char *d = t + *negative;
    if (!*d) fail(r, "signed number", t);
    u128 v = 0;
    for (; *d; d++) {
        if (*d < '0' || *d > '9' || v > (~(u128)0 - 9) / 10) fail(r, "signed number", t);
        v = 10 * v + (unsigned)(*d - '0');
    }
    *magnitude = v;
}

static uint64_t scalar(reader *r, const char *name) {
    expect(r, name);
    return number(r);
}

static uint8_t *bytes(reader *r, const char *name, size_t *len) {
    expect(r, name);
    char *t = token(r);
    if (!t) fail(r, name, t);
    size_t n = strcmp(t, "-") ? strlen(t) : 0;
    if (n % 2) fail(r, "hex string", t);
    uint8_t *out = alloc(r, n / 2, 1);
    for (size_t i = 0; i < n / 2; i++) {
        unsigned v;
        if (sscanf(t + 2 * i, "%2x", &v) != 1) fail(r, "hex string", t);
        out[i] = (uint8_t)v;
    }
    if (len) *len = n / 2;
    return out;
}

/* `name count values`; count must equal want unless want is (size_t)-1. */
static uint64_t *vec(reader *r, const char *name, size_t want, size_t *got) {
    expect(r, name);
    size_t count = number(r);
    if (want != (size_t)-1 && count != want) fail(r, "vector length", name);
    uint64_t *out = alloc(r, count, sizeof *out);
    for (size_t i = 0; i < count; i++) out[i] = number(r);
    if (got) *got = count;
    return out;
}

static int8_t *challenge(reader *r, const char *name, size_t degree) {
    expect(r, name);
    if (number(r) != degree) fail(r, "challenge length", name);
    int8_t *out = alloc(r, degree, 1);
    for (size_t i = 0; i < degree; i++) {
        long long v = signed_number(r);
        if (v < -1 || v > 1) fail(r, "challenge coefficient", name);
        out[i] = (int8_t)v;
    }
    return out;
}

static void read_file(reader *r, kat_t *kat, const char *path) {
    memset(kat, 0, sizeof *kat);
    r->kat = kat;
    r->path = path;
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); exit(2); }
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    fseek(f, 0, SEEK_SET);
    r->buf = r->pos = alloc(r, (size_t)size + 1, 1);
    if (fread(r->buf, 1, (size_t)size, f) != (size_t)size) { perror(path); exit(2); }
    fclose(f);
}

/* The parameter block shared by vector and parameter files. */
static void read_header(reader *r, kat_t *kat) {
    expect(r, "name");
    char *name = token(r);
    if (!name) fail(r, "name", name);
    snprintf(kat->name, sizeof kat->name, "%s", name);
    lhbts_params *p = &kat->p;
    /* Kept from when the code had two variants: only 1 (bit dropping) remains. */
    if (scalar(r, "optimized") != 1) fail(r, "optimized (only 1 is supported)", NULL);
    p->degree = (unsigned)scalar(r, "degree");
    p->q = scalar(r, "modulus");
    p->rows = (unsigned)scalar(r, "rows");
    p->cols = (unsigned)scalar(r, "cols");
    p->parties = (unsigned)scalar(r, "parties");
    p->threshold = (unsigned)scalar(r, "threshold");
    p->weight = (unsigned)scalar(r, "weight");
    p->nu1 = (unsigned)scalar(r, "nu1");
    p->nu2 = (unsigned)scalar(r, "nu2");
    p->nu_pk = (unsigned)scalar(r, "nu_pk");
    p->seed_bytes = (unsigned)scalar(r, "seed_bytes");
    if (p->degree > LHBTS_MAX_DEGREE || p->seed_bytes > 128) fail(r, "dimensions", NULL);
    expect(r, "bounds");
    p->bound_response = number(r);
    p->bound_nonce2 = number(r);
    p->bound_hint = number(r);
    expect(r, "variances");
    p->var_secret = wide_number(r);
    p->var_nonce = wide_number(r);
    p->var_nonce2 = wide_number(r);
    size_t idlen;
    uint8_t *id = bytes(r, "parameter_id", &idlen);
    if (idlen != 16) fail(r, "parameter_id length", NULL);
    memcpy(p->parameter_id, id, 16);
    expect(r, "derived");
    kat->q_commit = number(r);
    kat->q_agg = number(r);
    kat->q_pk = number(r);
    kat->resp_polys = (unsigned)number(r);
}

void kat_load_params(kat_t *kat, const char *path) {
    reader rd, *r = &rd;
    read_file(r, kat, path);
    if (scalar(r, "lhbts-params") != 1) fail(r, "format version", NULL);
    read_header(r, kat);
    expect(r, "end");
    if (token(r)) fail(r, "trailing data", NULL);
}

void kat_load(kat_t *kat, const char *path) {
    reader rd, *r = &rd;
    read_file(r, kat, path);
    if (scalar(r, "lhbts-vectors") != 1) fail(r, "format version", NULL);
    read_header(r, kat);
    lhbts_params *p = &kat->p;

    const size_t n = p->degree, rows = p->rows, cols = p->cols, resp = kat->resp_polys;
    kat->nproducts = scalar(r, "products");
    kat->products = alloc(r, kat->nproducts, sizeof *kat->products);
    for (size_t i = 0; i < kat->nproducts; i++) {
        kat->products[i].a = vec(r, "a", n, NULL);
        kat->products[i].b = vec(r, "b", n, NULL);
        kat->products[i].ab = vec(r, "ab", n, NULL);
    }
    kat->nrounds = scalar(r, "rounds");
    kat->rounds = alloc(r, kat->nrounds, sizeof *kat->rounds);
    for (size_t i = 0; i < kat->nrounds; i++) {
        expect(r, "round");
        kat->rounds[i].x = number(r);
        kat->rounds[i].nu = (unsigned)number(r);
        kat->rounds[i].expected = number(r);
    }
    size_t seed_len;
    kat->keygen_seed = bytes(r, "keygen_seed", &kat->keygen_seed_len);
    kat->pk_seed = bytes(r, "pk_seed", &seed_len);
    if (seed_len != p->seed_bytes) fail(r, "pk_seed length", NULL);
    kat->pk_t = vec(r, "pk_t", rows * n, NULL);
    kat->matrix = vec(r, "matrix", rows * cols * n, NULL);
    kat->pk_encoded = bytes(r, "pk_encoded", &kat->pk_encoded_len);

    kat->nhm = scalar(r, "hash_messages");
    kat->hm = alloc(r, kat->nhm, sizeof *kat->hm);
    for (size_t i = 0; i < kat->nhm; i++) {
        kat->hm[i].msg = bytes(r, "message", &kat->hm[i].len);
        kat->hm[i].b = vec(r, "b", rows * n, NULL);
    }
    kat->nhc = scalar(r, "hash_challenges");
    kat->hc = alloc(r, kat->nhc, sizeof *kat->hc);
    for (size_t i = 0; i < kat->nhc; i++) {
        kat->hc[i].commitment = vec(r, "commitment", rows * n, NULL);
        kat->hc[i].msg = bytes(r, "message", &kat->hc[i].len);
        kat->hc[i].c = challenge(r, "c", n);
    }

    kat->nsamplers = scalar(r, "samplers");
    kat->samplers = alloc(r, kat->nsamplers, sizeof *kat->samplers);
    for (size_t i = 0; i < kat->nsamplers; i++) {
        kat_sampler *s = &kat->samplers[i];
        expect(r, "sampler");
        s->variance = wide_number(r);
        s->seed = bytes(r, "seed", &s->seed_len);
        expect(r, "samples");
        s->count = number(r);
        s->negative = alloc(r, s->count, sizeof *s->negative);
        s->magnitude = alloc(r, s->count, sizeof *s->magnitude);
        for (size_t j = 0; j < s->count; j++) signed_wide(r, &s->negative[j], &s->magnitude[j]);
    }

    kat->msg = bytes(r, "session_message", &kat->msg_len);
    uint64_t *ids = vec(r, "signers", (size_t)-1, &kat->k);
    kat->ids = alloc(r, kat->k, sizeof *kat->ids);
    kat->signers = alloc(r, kat->k, sizeof *kat->signers);
    kat->commitments = alloc(r, kat->k * rows * n, sizeof(uint64_t));
    kat->responses = alloc(r, kat->k * resp * n, sizeof(uint64_t));
    for (size_t s = 0; s < kat->k; s++) {
        kat_signer *sg = &kat->signers[s];
        kat->ids[s] = (unsigned)ids[s];
        sg->party = (unsigned)scalar(r, "signer");
        if (sg->party != kat->ids[s]) fail(r, "signer order", NULL);
        sg->share = vec(r, "share", (rows + cols) * n, NULL);
        sg->nseeds = scalar(r, "seeds");
        sg->peers = alloc(r, sg->nseeds, sizeof *sg->peers);
        sg->seed_out = alloc(r, sg->nseeds, sizeof *sg->seed_out);
        sg->seed_in = alloc(r, sg->nseeds, sizeof *sg->seed_in);
        for (size_t j = 0; j < sg->nseeds; j++) {
            size_t a, b;
            sg->peers[j] = (unsigned)scalar(r, "peer");
            sg->seed_out[j] = bytes(r, "out", &a);
            sg->seed_in[j] = bytes(r, "in", &b);
            if (a != p->seed_bytes || b != p->seed_bytes) fail(r, "seed length", NULL);
        }
        sg->rng_seed = bytes(r, "rng_seed", &sg->rng_seed_len);
        sg->nonce = vec(r, "nonce", (rows + cols + 1) * n, NULL);
        sg->commitment = vec(r, "commitment", rows * n, NULL);
        sg->mask = vec(r, "mask", resp * n, NULL);
        sg->response = vec(r, "response", resp * n, NULL);
        memcpy(kat->commitments + s * rows * n, sg->commitment, rows * n * sizeof(uint64_t));
        memcpy(kat->responses + s * resp * n, sg->response, resp * n * sizeof(uint64_t));
    }
    kat->aggregate = vec(r, "aggregate", rows * n, NULL);
    kat->challenge = challenge(r, "challenge", n);
    kat->sig_c = challenge(r, "sig_c", n);
    kat->sig_z = vec(r, "sig_z", resp * n, NULL);
    kat->sig_h = vec(r, "sig_h", rows * n, NULL);
    if (scalar(r, "verify") != 1) fail(r, "honest verdict", NULL);
    expect(r, "norms");
    kat->norm_response = wide_number(r);
    kat->norm_nonce2 = wide_number(r);
    kat->norm_hint = number(r);

    kat->ntamper = scalar(r, "tampered");
    kat->tamper = alloc(r, kat->ntamper, sizeof *kat->tamper);
    for (size_t i = 0; i < kat->ntamper; i++) {
        kat_tamper *t = &kat->tamper[i];
        expect(r, "case");
        char *label = token(r);
        if (!label) fail(r, "case label", label);
        snprintf(t->label, sizeof t->label, "%s", label);
        t->expected = (int)number(r);
        t->msg = bytes(r, "message", &t->len);
        t->c = challenge(r, "c", n);
        t->z = vec(r, "z", resp * n, NULL);
        t->h = vec(r, "h", rows * n, NULL);
    }
    expect(r, "end");
    if (token(r)) fail(r, "trailing data", NULL);
}

void kat_free(kat_t *kat) {
    for (size_t i = 0; i < kat->nallocations; i++) free(kat->allocations[i]);
    free(kat->allocations);
    memset(kat, 0, sizeof *kat);
}
