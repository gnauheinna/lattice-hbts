"""Write known-answer vectors from the Python reference for the C core.

    python3 c/gen_vectors.py --output-dir c/build/vectors

Each file covers one parameter set and variant: ring products (computed with
schoolbook convolution, independently of either NTT), rounding edge cases,
the public key and its expanded matrix, H_b and H_c outputs, Gaussian samples
from seeded generators (the scheme's variances and edge cases), and a complete
signing session with every intermediate value (each signer's generator seed
and sampled nonce, first-round messages, aggregate, challenge, per-signer masks
and responses, signature). It ends with tampered signatures and the reference
verifier's verdict on each, so the C verifier must accept and reject exactly
the same inputs.

It also writes parameter files (`--params-dir`) for every row without
reduction losses (Table 6, and the L-HBTS rows the code keeps) and every row
with them (Table 7, `paper-losses-*`) at full threshold, T = N: the parameters, bounds, variances, and parameter identifier,
without keys, which the C benchmark generates with its own dealer.

Format: whitespace-separated tokens. Scalars are `name value`; byte strings
are `name hex` (`-` if empty); vectors are `name count v1 ... vcount`.
"""

import argparse
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from dataclasses import replace  # noqa: E402

from lhbts.paper import PARTIES, SETTINGS, largest_ntt_prime, paper_parameters  # noqa: E402
from lhbts.parameters import exploratory_parameters, toy_parameters  # noqa: E402
from lhbts.ring import round_coeff  # noqa: E402
from lhbts.sampling import DeterministicRandomSource, GaussianSampler  # noqa: E402
from lhbts.scheme import Scheme, Signature  # noqa: E402

# name -> (parameters, optimized, signer set). Signer sets cover |SS| = T,
# |SS| > T, full sets, and large party indices.
CASES = {
    "toy-base": (lambda: toy_parameters(), False, (1, 2, 4, 5)),
    "toy-opt": (lambda: toy_parameters(), True, (1, 3, 5)),
    # The edges of the C core's arithmetic: q just below 2**62, the largest
    # modulus for its lazy transforms and fused sums (frequent Shoup
    # corrections), and q just below 2**63, where both fall back.
    "toy-q62-opt": (lambda: replace(toy_parameters(), name="toy-q62",
                                    modulus=largest_ntt_prime(62, 16)), True, (2, 3, 4)),
    "toy-q63-base": (lambda: replace(toy_parameters(), name="toy-q63",
                                     modulus=largest_ntt_prime(63, 16)), False, (1, 2, 5)),
    "toy-q63-opt": (lambda: replace(toy_parameters(), name="toy-q63",
                                    modulus=largest_ntt_prime(63, 16)), True, (1, 4, 5)),
    "exploratory-base": (lambda: exploratory_parameters(), False, (1, 3, 8)),
    "exploratory-opt": (lambda: exploratory_parameters(), True, (2, 5, 7, 8)),
    "paper-prior-work-base-N4": (lambda: paper_parameters(False, 4, threshold=4), False, (1, 2, 3, 4)),
    "paper-prior-work-opt-N4": (lambda: paper_parameters(True, 4, threshold=4), True, (1, 2, 3, 4)),
    "paper-prior-work-opt-N1024": (lambda: paper_parameters(True, 1024), True, (1, 512, 1024)),
    "paper-running-time-base-N1024": (
        lambda: paper_parameters(False, 1024, setting="running-time"), False, (2, 700, 1023)),
    # Table 7 (reduction losses): the largest modulus (q < 2**59, fused sums
    # with (cols + 2) q just below 2**63) and the largest variance (v_r near
    # 2**90), and a full signer set at the widest challenge (gamma_c = 63).
    "paper-losses-prior-work-opt-N1024": (
        lambda: paper_parameters(True, 1024, setting="prior-work", losses=True), True, (1, 512, 1024)),
    "paper-losses-running-time-opt-N4": (
        lambda: paper_parameters(True, 4, threshold=4, setting="running-time", losses=True), True,
        (1, 2, 3, 4)),
}


# Samples per variance in the sampler vectors. The extra variances cover the
# smallest values, the top of the C sampler's 256-bit fast path (2**94 + 777:
# acceptance numerators reach their top word), and the top of its range
# (v < 2**126, on the general path).
SAMPLES = 400
EXTRA_VARIANCES = (1, 2, (1 << 94) + 777, (1 << 125) + 12345)


def flat(vector):
    return [x for poly in vector for x in poly]


class Writer:
    def __init__(self):
        self.lines = []

    def scalar(self, name, *values):
        self.lines.append(" ".join([name] + [str(v) for v in values]))

    def data(self, name, data):
        self.lines.append("%s %s" % (name, data.hex() or "-"))

    def vec(self, name, values):
        values = list(values)
        self.lines.append("%s %d %s" % (name, len(values), " ".join(map(str, values))))

    def text(self):
        return "\n".join(self.lines) + "\n"


def tampered(scheme, pk, message, sig):
    """Modified signatures with the reference verdict. The verdict is whatever
    lhbts.Scheme.verify returns; the C verifier must agree."""
    p, q = scheme.p, scheme.p.modulus
    out = [("other-message", message + b"!", sig)]

    def with_z(index, poly, value):
        z = [list(x) for x in sig.z]
        z[poly][index] = value % q
        return Signature(sig.c, tuple(map(tuple, z)), sig.h)

    out.append(("z-plus-one", message, with_z(0, 0, sig.z[0][0] + 1)))
    out.append(("z-half-q", message, with_z(1, 0, (q - 1) // 2)))
    out.append(("z-over-bound", message, with_z(0, 0, p.modulus - scheme.bounds.response - 1)))
    support = [i for i, x in enumerate(sig.c) if x]
    c = list(sig.c)
    c[support[0]] = -c[support[0]]
    out.append(("c-sign-flipped", message, Signature(tuple(c), sig.z, sig.h)))
    c = list(sig.c)
    free = next(i for i, x in enumerate(c) if not x)
    c[free], c[support[-1]] = c[support[-1]], 0
    out.append(("c-moved", message, Signature(tuple(c), sig.z, sig.h)))
    c = list(sig.c)
    c[free] = 1
    out.append(("c-heavier", message, Signature(tuple(c), sig.z, sig.h)))
    if scheme.optimized:
        def with_h(value):
            h = [list(x) for x in sig.h]
            h[0][0] = value % scheme.q2
            return Signature(sig.c, sig.z, tuple(map(tuple, h)))
        out.append(("h-plus-one", message, with_h(sig.h[0][0] + 1)))
        out.append(("h-over-bound", message, with_h(scheme.bounds.hint + 1)))
        out.append(("h-at-bound", message, with_h(scheme.bounds.hint)))
        out.append(("z2-over-bound", message, with_z(0, -1, scheme.bounds.nonce2 + 1)))
    return [(label, msg, s, scheme.verify(pk, msg, s)) for label, msg, s in out]


def write_header(w, name, scheme, optimized):
    """The parameter block shared by vector and parameter files."""
    p, q = scheme.p, scheme.p.modulus
    w.scalar("name", name)
    w.scalar("optimized", int(optimized))
    for key in ("degree", "modulus", "rows", "cols", "parties", "threshold"):
        w.scalar(key, getattr(p, key))
    w.scalar("weight", p.challenge_weight)
    for key in ("nu1", "nu2", "nu_pk", "seed_bytes"):
        w.scalar(key, getattr(p, key))
    b = scheme.bounds
    w.scalar("bounds", b.response, b.nonce2, b.hint)
    w.scalar("variances", p.secret_variance, p.nonce_variance, p.nonce2_variance)
    w.data("parameter_id", scheme.parameter_id)
    w.scalar("derived", scheme.q1 if optimized else q, scheme.q2 if optimized else q,
             scheme.qpk, scheme.response_polynomials)


def write_params(name, params, optimized):
    w = Writer()
    w.scalar("lhbts-params", 1)
    write_header(w, name, Scheme(params, optimized=optimized), optimized)
    w.scalar("end")
    return w.text()


def write_case(name, make, optimized, selected):
    params = make()
    scheme = Scheme(params, optimized=optimized)
    p, q, n = params, params.modulus, params.degree
    keygen_seed = b"lhbts-c-vectors/" + name.encode()
    rng = DeterministicRandomSource(keygen_seed)  # first used by keygen
    prng = random.Random(name)
    w = Writer()
    w.scalar("lhbts-vectors", 1)
    write_header(w, name, scheme, optimized)

    # Ring products, from schoolbook convolution.
    pairs = [([q - 1] * n, [q - 1] * n), ([0] * (n - 1) + [1], [0] * (n - 1) + [1])]
    pairs += [([prng.randrange(q) for _ in range(n)], [prng.randrange(q) for _ in range(n)])
              for _ in range(3)]
    w.scalar("products", len(pairs))
    for a, bb in pairs:
        w.vec("a", a)
        w.vec("b", bb)
        w.vec("ab", scheme.ring.mul_schoolbook(a, bb))

    # Rounding at the edges of each rounding interval and at the wraparound.
    rounds = []
    for nu in sorted({0, 1, p.nu1, p.nu2, p.nu_pk}):
        half = (1 << nu) // 2
        for x in {0, 1, half - 1, half, half + 1, q - 1, q - half, q - half - 1, q // 2,
                  prng.randrange(q)}:
            if 0 <= x < q:
                rounds.append((x, nu, round_coeff(x, q, nu)))
    w.scalar("rounds", len(rounds))
    for x, nu, value in rounds:
        w.scalar("round", x, nu, value)

    # Key generation (dealer) and the public key.
    pk, shares = scheme.keygen(rng)
    w.data("keygen_seed", keygen_seed)
    w.data("pk_seed", pk.seed)
    w.vec("pk_t", flat(pk.t))
    w.vec("matrix", [x for row in pk.A for poly in row for x in poly])
    w.data("pk_encoded", scheme.encode_public_key(pk))

    message = b"C core known-answer test: " + name.encode()
    hm = [message, b""]
    w.scalar("hash_messages", len(hm))
    for msg in hm:
        w.data("message", msg)
        w.vec("b", flat(scheme.hash_message(msg)))
    q_agg = scheme.q2 if optimized else q
    commitment = tuple(tuple(prng.randrange(q_agg) for _ in range(n)) for _ in range(p.rows))
    w.scalar("hash_challenges", 1)
    w.vec("commitment", flat(commitment))
    w.data("message", b"x")
    w.vec("c", scheme.hash_challenge(commitment, b"x"))

    # The exact sampler, from fresh seeded generators.
    variances = sorted({int(v) for v in (p.secret_variance, p.nonce_variance, p.nonce2_variance)}
                       | set(EXTRA_VARIANCES))
    w.scalar("samplers", len(variances))
    for v in variances:
        seed = b"lhbts-c-gauss/%s/%d" % (name.encode(), v)
        sampler, source = GaussianSampler(v), DeterministicRandomSource(seed)
        w.scalar("sampler", v)
        w.data("seed", seed)
        w.vec("samples", [sampler.sample(source) for _ in range(SAMPLES)])

    # One signing session. Each signer has its own seeded generator, so Sign1's
    # nonce can be regenerated; the reference Signer keeps each nonce.
    seeds = {i: b"lhbts-c-signer/%s/%d" % (name.encode(), i) for i in selected}
    signers = {i: scheme.signer(pk, shares[i - 1], DeterministicRandomSource(seeds[i]))
               for i in selected}
    commitments = {i: signers[i].sign1(b"kat", message) for i in selected}
    masks = {i: scheme.mask(pk, shares[i - 1], message, commitments) for i in selected}
    responses = {i: signers[i].sign2(b"kat", commitments) for i in selected}
    sig = scheme.combine(pk, message, commitments, responses)
    if not scheme.verify(pk, message, sig):
        raise RuntimeError("%s: honest signature rejected" % name)
    w.data("session_message", message)
    w.vec("signers", selected)
    for i in selected:
        share = shares[i - 1]
        outgoing, incoming = dict(share.outgoing), dict(share.incoming)
        w.scalar("signer", i)
        w.vec("share", flat(share.s))
        peers = [j for j in selected if j != i]
        w.scalar("seeds", len(peers))
        for j in peers:
            w.scalar("peer", j)
            w.data("out", outgoing[j])
            w.data("in", incoming[j])
        w.data("rng_seed", seeds[i])
        w.vec("nonce", [x % q for x in flat(signers[i].executions[b"kat"].nonce)])
        w.vec("commitment", flat(commitments[i]))
        w.vec("mask", flat(masks[i]))
        w.vec("response", flat(responses[i]))
    aggregate = scheme.aggregate_commitment(commitments)
    w.vec("aggregate", flat(aggregate))
    w.vec("challenge", scheme.hash_challenge(aggregate, message))
    w.vec("sig_c", sig.c)
    w.vec("sig_z", flat(sig.z))
    w.vec("sig_h", flat(sig.h) if optimized else [])
    w.scalar("verify", 1)
    # What Ver compares with the bounds: squared norms (z0 recovered if
    # optimized) and the hint's infinity norm; 0 where a variant has none.
    norms = scheme.signature_norms(pk, message, sig)
    w.scalar("norms", norms["response"], norms["nonce2"] or 0, norms["hint"] or 0)

    cases = tampered(scheme, pk, message, sig)
    w.scalar("tampered", len(cases))
    for label, msg, s, verdict in cases:
        w.scalar("case", label, int(verdict))
        w.data("message", msg)
        w.vec("c", s.c)
        w.vec("z", flat(s.z))
        w.vec("h", flat(s.h) if optimized else [])
    w.scalar("end")
    return w.text(), sum(not v for *_, v in cases), len(cases)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--output-dir", type=Path, default=Path(__file__).parent / "build" / "vectors")
    parser.add_argument("--cases", default=",".join(CASES),
                        help="comma-separated subset of: " + ", ".join(CASES))
    parser.add_argument("--params-dir", type=Path,
                        help="where to write the full-threshold parameter files "
                             "(default: params next to the output directory)")
    args = parser.parse_args(argv)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    params_dir = args.params_dir or args.output_dir.parent / "params"
    params_dir.mkdir(parents=True, exist_ok=True)
    rows = 0
    for setting in SETTINGS:
        # Without reduction losses (paper-<setting>-<variant>-N<n>), then with
        # them (Table 7, paper-losses-<setting>-opt-N<n>).
        for losses, optimized in ((False, False), (False, True), (True, True)):
            for parties in PARTIES:
                name = "paper-%s%s-%s-N%d" % ("losses-" if losses else "", setting,
                                              "opt" if optimized else "base", parties)
                params = paper_parameters(optimized, parties, threshold=parties, setting=setting,
                                          losses=losses)
                (params_dir / (name + ".params")).write_text(write_params(name, params, optimized))
                rows += 1
    print("%-32s %d full-threshold rows (Tables 6 and 7, and L-HBTS)" % (params_dir.name + "/", rows))
    for name in args.cases.split(","):
        if name not in CASES:
            parser.error("unknown case %r" % name)
        make, optimized, selected = CASES[name]
        text, rejected, total = write_case(name, make, optimized, selected)
        path = args.output_dir / (name + ".kat")
        path.write_text(text)
        print("%-32s %7.1f KiB, %d of %d tampered signatures rejected"
              % (path.name, len(text) / 1024, rejected, total))


if __name__ == "__main__":
    main()
