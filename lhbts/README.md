# Python reference implementation (`lhbts`)

The version of the scheme to read next to the paper, and the reference for
the fast C core in [`../c`](../c/README.md), which produces the paper's running
times; the [top-level README](../README.md) has a reader guide. This package is
written to be read and checked, not to be fast:

- Its code follows the paper's Fig. 3 step by step
  ([Mapping to the paper](#mapping-to-the-paper)); start with `scheme.py`.
- It fixes the paper's κ = 128 parameter sets (Tables 6 and 7, in `paper.py`)
  and derives their verification bounds and wire sizes, which reproduce every
  size printed for them in Tables 1, 3, 6 and 7 and in Section 6.3
  (`tests/test_paper.py`).
- It writes the known-answer vectors and parameter files with which the C core
  is checked and benchmarked (`c/gen_vectors.py`); the C core reproduces its
  outputs byte for byte.

It implements two constructions:

- **L-HBTSopt** (`optimized=True`, the `opt` rows): the paper's L-HBTS, with
  three rounding steps (first-round commitments by `nu1`, the aggregate by
  `nu2`, the public key by `nu_pk`), the omitted response block, a separate
  variance for the last nonce block, and a reconstruction hint.
- **L-HBTS** (`optimized=False`, the `base` rows): an earlier variant without
  bit dropping, which the paper no longer uses.

Figure, table and section numbers in the code and below are those of the
current draft. Parameter names such as `paper-table3-prior-work-opt-N1024` keep
an earlier draft's table numbers, because a name is part of the parameter
identifier that domain-separates every hash.

It is a dependency-free **research implementation**, written for Python 3.9 or
later. Python operations and the Gaussian sampler are variable-time. The `paper`
profile reproduces the κ = 128 parameter sets of Tables 6 and 7; their security
estimates are the paper's and are not rechecked here. The `toy` and
`exploratory` profiles have **no claimed security level**. This is suitable for
checking the construction and running local experiments, not deploying signing
keys.

## Run

From the repository root:

```sh
python3 -m unittest discover -s tests -v
python3 -m lhbts demo
python3 -m lhbts demo --profile exploratory --signers 1,3,8
python3 -m lhbts benchmark --profile exploratory --iterations 5
python3 -m lhbts demo --profile paper --parties 1024          # Table 6 row, Theorem 4.2 bounds
python3 -m lhbts demo --profile paper --parties 1024 --losses --variant optimized  # Table 7 row
python3 -m lhbts.benchmark_paper --output-dir benchmark-results  # sizes against Tables 6 and 7, as JSON
```

Running times come from the C core, not from this package: in pure Python, a
single 1024-party session takes hours.

The demo performs dealer key generation, both signing rounds, aggregation,
verification, and signature/public-key serialization round trips for both
variants. Reports contain actual encoded sizes and phase timings. To test one
variant, use `--variant base` or `--variant optimized`. To exercise the independent
arithmetic backend, use `--backend schoolbook` instead of the automatic NTT.

For repeatable experiments, explicitly supply a **test** seed:

```sh
python3 -m lhbts benchmark --profile exploratory --iterations 5 --seed 00112233445566778899aabbccddeeff --output results.json
```

Normal operation uses OS randomness. Reusing a deterministic seed reproduces
secrets and nonces; deterministic sources are only for tests and benchmarks.

## API

```python
from lhbts import Scheme, toy_parameters

scheme = Scheme(toy_parameters(parties=5, threshold=3), optimized=True)
pk, shares = scheme.keygen()
selected = (1, 3, 5)
signers = {i: scheme.signer(pk, shares[i - 1]) for i in selected}
message = b"example message"
eid = b"local execution 0"

commitments = {i: signer.sign1(eid, message) for i, signer in signers.items()}
responses = {i: signer.sign2(eid, commitments) for i, signer in signers.items()}
signature = scheme.combine(pk, message, commitments, responses)
assert scheme.verify(pk, message, signature)

encoded = scheme.encode_signature(signature)
assert scheme.verify(pk, message, encoded)
assert scheme.decode_signature(encoded) == signature
```

`sign1` does not take a signer set: the set is chosen by the keys of the
commitment mapping supplied to `sign2`. Any set of at least the threshold is
allowed. Party indices are `1..N`; `shares[i - 1]` belongs to party `i`.
Commitments, responses, and keys can be encoded/decoded independently with
`encode_commitment`, `encode_response`, and `encode_public_key` (and their
matching `decode_...` functions).

Signing failures raise `ProtocolError` (a `ValueError`), representing the paper's
abort symbol. Invalid encodings raise `ValueError`; `verify` returns `False` for
malformed or invalid signatures. As in the paper, `combine` can produce an invalid
signature from malicious responses; successful combination alone is not acceptance.

Each `Signer` maintains its own `executions[eid]` table. The same eid can be used
by distinct parties. After the outer signer-set/state checks, a round-two attempt
consumes its execution **even if its own commitment does not match**. A second
response is refused. The nonce remains in the record, matching the adaptive game
without erasures. This enforcement is in memory only: copying, restoring, or
rolling back a signer can violate the one-use requirement. Persistent signer
storage, networking, corruption-game simulation, and distributed key generation
are outside this reference implementation; key generation uses the paper's dealer.

## Parameters

| Profile       | Ring                         | Matrix           | Default parties/threshold     | Purpose                                 |
| ------------- | ---------------------------- | ---------------- | ----------------------------- | --------------------------------------- |
| `toy`         | degree 16, q = 65537         | 2 × 2            | 5 / 3                         | Fast functional tests                   |
| `exploratory` | degree 256, q = 8380417      | 3 × 3            | 8 / 3                         | Larger arithmetic/benchmark experiments |
| `paper`       | degree 256, q < 2^50 .. 2^59 | Table 6/7 (n, m) | N in {4,...,1024} / min(N, 3) | The paper's κ = 128 parameter sets      |

The toy and exploratory profiles are not concrete security recommendations. The
exploratory modulus is convenient for the NTT; it does **not** make this an
ML-DSA implementation.

`lhbts/paper.py` holds the κ = 128 rows of Table 6 (both query-count settings,
without reduction losses), and rows for L-HBTS, the earlier variant without bit
dropping: `(n, m)`, `ceil(log q)`, `gamma_c`, `sigma_sk`, `alpha` and, for
L-HBTSopt, `(nu1, nu2, nu_pk)`. Everything else is derived with the formulas
of Table 2 and Section 6.2 rather than copied: `q` is the largest prime below
`2**ceil(log q)` with `q = 1 mod 2d`, `B_c` follows equation (14) with
`t = ln(Q_Hb Q_Hc / eta)` and `eta = 2**-128`, and each Gaussian is given by an
integer variance `v` (width `sqrt(2*pi*v)`): `sigma_sk = k*sqrt(2*pi)` gives
`v_sk = k**2` and `sigma_r' = sqrt(2*pi*alpha*Q2*gamma_c)` gives
`v_r' = alpha*Q2*gamma_c` exactly, while `v_r = ceil(B_c**2 * alpha * Q2)`
(L-HBTSopt) or `ceil(max(B_c**2, gamma_c) * alpha * Q2)` (L-HBTS), so the Table 2
lower bounds hold and pi cancels. The verification bounds are those of
Theorem 4.2 with `kappa_cor = kappa + 2 = 130` (Section 6.2; 129 for L-HBTS);
the paper selected and sized its rows with these bounds. Select a
row with `--profile paper --parties N [--setting running-time]`. The threshold does not
affect any size; dealer key generation costs O(N·T) ring operations, so keep T
small in Python.

`lhbts/paper.py` also holds Table 7, the parameters **with reduction losses**,
which exist for L-HBTSopt only, in both settings: add `--losses --variant
optimized`. They are derived in the same way, except that the abort bound of
the security proof is `eta = 2**-(kappa + 2)` (the targets with reduction
losses) instead of `2**-kappa`, so `t = ln(Q_max**2 * 2**130)`; `alpha` (16 for
prior-work, 2 for running-time) is part of each row. This reproduces every
`log sigma` and size printed in Table 7 (in KB = 1000 bytes), and the N = 1024
sizes quoted in Section 6.3. Their moduli are below `2**59` and their variances
below `2**90`, within the C core's fast arithmetic and sampler paths.

The κ = 192 and κ = 256 rows of Tables 6 and 7 (degree 256 and 512) are not in
this package; they come from the parameter toolkit in
[`../parameters`](../parameters/README.md).

You can export a profile, edit it, and run a custom parameter set:

```sh
python3 -m lhbts parameters --profile exploratory --output params.json
python3 -m lhbts demo --parameters params.json
```

Gaussians are given by **variances**: positive integers written as decimal
**strings**, for example `"667545"`. A variance `v` gives mass proportional to
`exp(-x*x/(2*v))`, i.e. the manuscript's `exp(-pi*x*x/s**2)` with width
`s = sqrt(2*pi*v)`. Integer variances keep the exact sampler within fixed-width
arithmetic, which the C core relies on. `nonce2_variance`, `nu1`, `nu2`, and
`nu_pk` apply only to the optimized construction; the base construction uses
`nonce_variance` for every nonce block and publishes the unrounded `t`. Moduli must be odd primes below `2**64`,
but arithmetic uses unbounded Python integers.

`Parameters.bounds()` derives the verification bounds of Table 2 and Theorem 4.2:
Gaussian tails `tau_2` and `tau_inf` of Lemma 2.7 with `t_cor = kappa_cor ln 2`
(`correctness_bits`, default 128), the key term `gamma_c sigma_sk sqrt(Ds)`, the
rounding errors `E_j = 2**nu_j - 1` including the public-key error
`gamma_c*(2**nu_pk - 1)`, and a coefficientwise hint bound. Arithmetic is exact
and rational (pi, square roots, and logarithms bounded above), and each
bound is rounded up to an integer. An honest signature exceeds them with
probability at most `2**-Ds + 2**-kappa_cor` (base) or `2**-Ds + 3*2**-kappa_cor`
(optimized). `coarse_bounds=True` selects instead coarser cutoffs, which an
earlier parameter search used (Lemma 2.7 (3), and the hint through the
Euclidean bound); 9 of the 10 L-HBTSopt rows of Table 6 do not admit them,
since their larger hint bound breaks the next condition. Optimized instantiation
checks `q_nu2 >= 2*hint_bound + 3` (Theorem 4.2).
This checks correctness conditions only: selecting secure parameters still
requires the proof's query budgets, Gaussian-width conditions, challenge
entropy, and lattice-hardness estimates.

## Mapping to the paper

| Paper operation                             | Implementation                                                                        |
| ------------------------------------------- | ------------------------------------------------------------------------------------- |
| Arithmetic in Zq[X]/(X^n+1)                 | `ring.py`: negacyclic NTT when `2n` divides `q-1`, independent schoolbook fallback    |
| Gaussian key and nonce sampling             | `sampling.py`: exact sampler for integer variances, reproduced by `c/gauss.c`         |
| KeyGen and Shamir sharing                   | `Scheme.keygen`, evaluation points `1..N`, random degree-`T-1` sharing polynomials    |
| A from a seed (remark on compressing A)     | `Scheme.expand_matrix`: `A = H_pp(seed)`; the public key carries the 32-byte seed     |
| Public-key rounding (Fig. 3, KeyGen line 5) | `t_hat = round(t, nu_pk) mod q_nu_pk`; Combine/Ver use `2**nu_pk * t_hat`             |
| Message hash / challenge hash               | `hash_message`, `hash_challenge`: distinct SHAKE256 domains and unbiased sampling     |
| Ordered pair masks                          | `Scheme.mask`: add outgoing, subtract incoming, independent seeds for both directions |
| Two signing rounds / Combine / Ver          | `Signer.sign1`, `Signer.sign2`, `Scheme.combine`, `Scheme.verify`                     |
| Canonical rounding and centered norms       | `round_poly` and `centered`; integer arithmetic even at modular wraparound            |

The optimized aggregate is reduced modulo q **before** the second rounding.
Rounded values are canonical nonnegative representatives; all norm checks use
centered representatives. The centered interval is `(-p/2,p/2]`, including the
positive midpoint for even rounded moduli. The signature's internal ring blocks
are canonical residues and its challenge is a signed weight-w polynomial.

The optimized mask request omits the public key, as in Fig. 3; the base
request, of the earlier variant, includes it. Both requests contain the message,
sorted signer indices, and their exact first-round messages. Execution identifiers
are not hash inputs. Bad-seed/commitment-collision aborts belong to proof hybrids;
they are **not** added to the real protocol.

## Sampling and hash instantiation

The Gaussian sampler independently implements Algorithms 1–3 of
[Canonne–Kamath–Steinke, NeurIPS 2020](https://proceedings.neurips.cc/paper/2020/file/b53b3a3d6ab90ce0268229151c9bde11-Supplemental.pdf).
It uses Bernoulli probabilities given as exact ratios of integers, an integer
discrete-Laplace proposal, and rejection sampling, with unbounded support. It
works at large widths without losing integer precision or rounding continuous
normal samples. For the integer variances the schemes use, sampling is exact:
there is no approximation of pi or of the distribution. The ratios are used
without reduction, so the C core (`c/gauss.c`) consumes randomness identically
and reproduces the samples from the same seed.

Random oracles are instantiated with SHAKE256 under distinct `H_b`, `H_c`,
`H_mask`, and `H_A` (the paper's `H_pp`) domains. Length framing prevents concatenation ambiguity. A 16-byte
SHA-256 parameter/variant identifier separates configurations. Field elements are
sampled by rejection; challenge positions use partial Fisher–Yates and independent
signs. These are concrete implementation choices where the paper specifies
abstract random oracles, not interoperable formats from another scheme.

## Encoding and measurements

Each wire object has a 21-byte header: `LHB1`, one type byte, and the 16-byte
parameter identifier. Parameters are configured out of band. Coefficients use
fixed-width little-endian bit packing with zero unused bits. Decoders reject
wrong lengths, noncanonical coefficients, nonzero padding, and trailing data.

Encodings follow the size accounting of Section 6.2. Public keys are the
32-byte matrix seed followed by `t` (or `t_hat` modulo `q_nu_pk`). First-round
messages use q or q_nu1; masked responses use q. A signature is the challenge,
ranked in the combinatorial number system with one sign bit per nonzero
position (`ceil(log2 |ChalSet|)` bits), followed by the response blocks. Each
Euclidean-bounded block (base `z`; optimized `z1` and `z2`) uses the cheaper, in
the worst case allowed by its verification bound, of a Rice code and a
fixed-width code; Rice blocks are zero-padded to that worst case, so signatures
have a fixed length. The hint is fixed width over `[-beta_h, beta_h]`. Decoders
reject out-of-range values, nonzero padding, and trailing data, and
`encode_signature` refuses signatures that exceed the bounds. Changing a
parameter (including its profile name) changes the identifier and encoding
domain. `Scheme.encoded_lengths()` gives every object's length; the paper's
sizes are these lengths minus the 21-byte header. They reproduce every size
printed for the κ = 128 rows of Tables 6 and 7, our row of Table 1 (also in
Table 3), and the N = 1024 sizes of Section 6.3 (`tests/test_paper.py`). The
bounds only change the signature length; public keys and protocol messages do
not depend on them.

Benchmarks execute parties **serially on one machine**. They report per-party
round times, combination, verification, dealer key generation, and total serial
session time. Encoding checks run outside timed phases. There is no implicit
warmup; reports include Python/platform details and randomness mode. Outgoing
bytes count one message per party per round, including wire headers, and exclude
transcript distribution, broadcast fan-out, and network transport; reports also
give header-free payload sizes in KiB. They should not be compared directly to
optimized C or WAN latency without accounting for these differences.

`python3 -m lhbts.benchmark_paper` runs an honest session for every row
without reduction losses and every L-HBTSopt row with them (under the
Theorem 4.2 bounds, with all N parties signing for N <= 64), compares the sizes
with those printed in Tables 6 and 7, and records how close each honest
signature came to each bound, in `lhbts-benchmarks.json`. Running times come
from the C core (`cd c && make bench`, and [`../bench-compare`](../bench-compare/README.md)),
which runs complete full-threshold sessions (T = N) at every size; in pure
Python, a single 1024-party session takes hours.

## References and validation

The implementation is independently written; no upstream implementation code is
vendored. The following are design and experimental references:

- [Threshold Raccoon, EUROCRYPT 2024](https://eprint.iacr.org/2024/184),
  [C/Python implementation](https://github.com/masksign/ec24-thrc): pairwise masking,
  ring arithmetic, and phase/size benchmarks.
- [Ringtail, IEEE S&P 2025](https://eprint.iacr.org/2024/1113),
  [Go implementation](https://github.com/daryakaviani/ringtail): separate local and
  network experiments and Shamir-based two-round signing.
- [Hermine, ASIACRYPT 2026](https://eprint.iacr.org/2026/419): rounding conventions
  and experimental comparison; the manuscript itself cites its rounding lemma.
- [Efficient Threshold ML-DSA, USENIX Security 2026](https://www.usenix.org/conference/usenixsecurity26/presentation/celi),
  [code](https://github.com/Threshold-ML-DSA/Threshold-ML-DSA): reproducible local
  benchmarks and explicit signing-state lifecycle.

Tests compare the NTT against independent schoolbook convolution, exhaust small
rounding domains, check Gaussian distribution sanity and large-width precision,
and independently check Shamir reconstruction, exact mask cancellation, both
aggregate response equations, optimized hint recovery, malformed encodings,
tampering, and one-use state. Functional tests do not establish cryptographic
security or a concrete attack cost.
