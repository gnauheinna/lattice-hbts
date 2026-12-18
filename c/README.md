# C core

The fast implementation of L-HBTS (Fig. 3), and the source of the paper's
running times (Section 7). It is compatible byte for byte with the Python
reference in [`../lhbts`](../lhbts/README.md): same random-oracle
instantiations (`H_A`, `H_b`, `H_c`, `H_msk` over SHAKE256), framing, packing,
rounding, and the exact Gaussian sampler, which consumes randomness exactly as
the reference does. Every value, including every sampled coefficient, is
checked against vectors written by the reference.

## Requirements

- A C11 compiler with `unsigned __int128` (GCC or Clang), and `make`.
- `python3`, to write the vectors with the Python reference.
- Optional: an ARM CPU with the SHA3 instructions (Apple M-series, recent Arm
  servers), for the faster Keccak build `KECCAK=armv8-sha3`.

The default build has no other dependencies. Run the commands below in this
directory.

## Checking the C core against the reference

```sh
make test                    # write vectors with ../lhbts, then check the C core: a few minutes
make test KECCAK=armv8-sha3  # the same with the SHA3-instruction Keccak
make test-sanitize           # the same checks under UBSan (+ ASan on Linux, guard malloc on macOS)
make test-all                # test and test-sanitize with both Keccak backends
```

`make test` ends with `1421 checks, 0 failures (Keccak backend: portable)`;
most of its time is the Python reference writing the vectors.
[What the checks cover](#what-the-checks-cover) lists what is compared.

## Timings

```sh
make bench                    # Table 6 parameters: about 2 minutes
make bench-losses             # Table 7 parameters, with reduction losses: about 8 minutes
make bench KECCAK=armv8-sha3  # either target, with the SHA3-instruction Keccak
```

- `make bench` first times each operation at N = 1024 with the Table 6
  parameters for Q_H = 2^60 and Q_H ≤ t_A. It then runs complete signing
  sessions at full threshold (T = N) for N = 4, 16, 64, 256 and 1024, with
  the Table 6 parameters for Q_H = 2^60, and prints mean times per party for
  Sign1, Sign2 and their sum, then Combine, Verify, the total serial time and
  the dealer's key generation. It stops with an error if any signature does
  not verify.
- `make bench-losses` does the same with the Table 7 parameters, in both
  query-count settings.
- The binary takes options: `build/portable/bench [--sessions=K] [--raw]
  [--max-signers=K] vectors.kat ... rows.params ...`. `--sessions=K` sets the
  number of timed sessions per N (default 5, 5, 5, 2 and 1), `--raw` adds a
  machine-readable line per N with medians, and `--max-signers=K` skips N > K.
- The times above are on an Apple M4. The paper's Tables 4 and 5 and Fig. 5
  come from [`../bench-compare`](../bench-compare/README.md), which runs the
  same sessions many more times, next to Threshold Raccoon and Ringtail on one
  machine.

## Files

| File | Contents |
| --- | --- |
| `fips202.c` | SHAKE256 with block-wise absorb and squeeze; a two-state API for independent streams; the permutation backend |
| `ring.c` | `Z_q[X]/(X^n+1)` for prime `q < 2^63`, `q = 1 mod 2n`: Montgomery arithmetic (`R = 2^64`), negacyclic NTTs (lazy Harvey butterflies with Shoup twiddles for `q < 2^62`, Montgomery otherwise) |
| `rng.c` | The reference's seeded generator (SHAKE256 in counter mode); seeded from the OS for signing |
| `gauss.c` | Exact discrete Gaussian sampler (Canonne–Kamath–Steinke) for integer variances `v < 2^126` |
| `lhbts.c` | Parameters, random oracles, rounding, packing, dealer key generation, Sign1, mask, Sign2, Combine, Verify |
| `gen_vectors.py` | Writes known-answer vectors with the Python reference |
| `check.c`, `kat.c` | Recomputes every value in the vectors and compares; reads the vector files |
| `bench.c` | Single-threaded timings of each operation and of complete full-threshold sessions |
| `third_party/xkcp` | The two vendored SHA3-instruction cores, with provenance and license |

## Limitations

- **Distributed key generation.** As in the paper and the reference, keys come
  from a trusted dealer (`lhbts_keygen`).
- **Signature wire encoding** (challenge ranking and Rice coding, in
  `lhbts/scheme.py`) and **parameter/bound derivation**: these come from the
  Python reference or the vector files.
- **Signer state.** The single-use rule for each Sign1 execution, and checks
  that a share belongs to a public key, are left to the caller.
- **Side channels.** The code is not written or reviewed to be constant time.

## Technical details

### Keccak backends

`KECCAK=portable` (default) uses the plain-C permutation in `fips202.c`.
`KECCAK=armv8-sha3` uses two assembly cores vendored unmodified from XKCP
(`third_party/xkcp`, from mlkem-native; MIT license option): a single-state and
a two-state Keccak-p[1600] using the ARMv8 SHA3 instructions, for CPUs with
FEAT_SHA3 (Apple M-series, recent Arm servers). Only the permutation changes;
outputs are identical, and both backends pass the same checks. Each backend
builds into `build/<backend>`, and both binaries print which one they use:
report portable and accelerated timings separately.

### Performance structure

Every fast path has a reference path with identical results, and the checker
runs both on every vector set.

- **Hashing.** SHAKE256 absorbs and squeezes whole byte runs (lanes are in
  memory order on little-endian hosts). Transcripts are packed into bounded
  buffers before absorption, and uniform coefficients are decoded from whole
  output blocks, keeping the reference's byte order and rejection rule.
- **Masks.** Each peer's two `H_msk` streams (outgoing and incoming seed) are
  squeezed together, two states per permutation call, for the blocks that
  `count` draws need without rejections; a stream that rejects past them
  continues alone from the exact byte where it stopped.
- **Products.** `A` and the key vector `2^nu_pk t_hat` are transformed once per
  public key. A matrix-vector row accumulates its pointwise products in 128 bits
  and reduces once (exact when `(cols + 2) q < 2^64`), then takes one inverse
  transform: Sign1 and Verify need about 30 transforms, where the Python
  reference needs about 330 and 360.
- **Sampler.** One-word Bernoulli trials (every Laplace step) use native
  128-bit arithmetic, and the acceptance test runs in 256 bits when its
  denominator `2 v t^2` has at most 192 bits, as for the paper's variances; a
  general 384-bit path covers the rest. All paths draw identical bytes.

The sampler targets mass `exp(-x^2/(2v))` for the integer variances of the
parameter sets (`sigma_sk = k sqrt(2 pi)` is `v = k^2`, and `sigma_r'` is
`v = alpha Q2 gamma_c`, exactly; `v_r` rounds `B_c^2 alpha Q2` up), so it is exact,
with no approximation of pi. Its only departure from the ideal distribution is
an abort after `2^40` consecutive successes in the Laplace proposal's geometric
part, an event of probability `e^(-2^40)`. It is variable time.

### What the checks cover

For each parameter set in `gen_vectors.py` (toy, exploratory, rows without
reduction losses (Table 6) including both N = 1024 settings, two
Table 7 rows with reduction losses (the largest modulus, `q < 2^59`, and
variance, `v_r` near `2^90`, at N = 1024; and a full signer set at N = 4 with
`gamma_c = 63`), and toy sets with moduli just
below `2^62` and `2^63`, the limits of the fast paths and of the C core;
`|SS| = T`, `|SS| > T`, full signer sets, and party indices up to 1024), `check` compares
exactly: ring products (with schoolbook convolution, through both kinds of
transform), rounding at interval edges and the wraparound, the encoded public
key, the expanded matrix, dealer key generation from the reference's seed
(the public key, and every session signer's share and pairwise seeds; all
`N(N - 1)` seeds are drawn, 1,047,552 at N = 1024), `H_b`, `H_c`, 400 Gaussian
samples per variance (the
scheme's, and 1, 2, `2^94 + 777`, and `2^125 + 12345`) from seeded generators,
and a full signing session: each party's nonce sampled from its own seeded
generator and its first-round message, the aggregate, the challenge, each
party's mask and response, and the signature `(c, z, h)`. Sign1, Combine, and
Verify are repeated with every other valid choice of arithmetic (fused or
per-product reduction, lazy or Montgomery transforms). Ver must accept the
honest signature, accept and reject it exactly when each bound is moved to the
signature's own norm, and agree with the reference verdict on tampered
signatures. Sign2 must reject a transcript without its own commitment or from a
party outside the set, and invalid signer sets and non-canonical messages are
rejected.

Some arithmetic only matters on improbable paths, which sampling cannot reach
(a huge acceptance numerator is rejected whatever its top word). Two unit tests
cover it directly: the sampler's fast routines against the general 384-bit
ones, on edge and pseudo-random operands and on copies of the same generator
state (`lhbts_gauss_selftest`), and `mont_reduce` against `u128 % q` up to its
largest input.

### What the benchmark measures

`make bench` checks that the timed calls reproduce the reference outputs before
timing them. Sign1 is timed in full, drawing from an OS-seeded generator; most
of its cost is Gaussian sampling (about 5,400 coefficients per party).

The sessions are full-threshold, T = N, as Threshold Raccoon and Ringtail
report theirs. `gen_vectors.py` writes a parameter file for every row of
Tables 6 and 7 with T = N (`build/params/paper-<setting>-opt-N<n>.params` and
`paper-losses-<setting>-opt-N<n>.params`: parameters, bounds, variances, and
parameter identifier, without keys). For each, the dealer generates keys for
all N parties (Shamir sharing of degree N - 1; this one-time step is timed
separately), every party runs Sign1 and Sign2 on the real first-round messages
of all the others, Combine forms the signature, and the benchmark exits with an
error unless Verify accepts every one. Rows with N <= 64 first run one untimed,
verified warm-up session. It reports means, as Threshold Raccoon and Ringtail
do:
- per party, for Sign1, Sign2 and their sum: a session's total over its N
  parties divided by N, averaged over sessions;
- per session: Combine, Verify, and total serial time;
- the dealer's key generation, both in total and divided by N.

A session with N = 1024 takes tens of seconds on one core. All parties run
serially in one process, without networking, so a session's total is the work
of all N parties, not the latency of a distributed run.

For large `|SS|`, Sign2 is dominated by expanding the `2(|SS| - 1)` pairwise
masks with SHAKE256 (about 40 MB at `|SS| = 1024`) and hashing
the transcript of all first-round messages, so the Keccak backend, and the
choice of XOF for `H_msk`, matter for comparisons.
