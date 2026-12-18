"""The paper's kappa = 128 parameter sets: Table 6 (without reduction losses)
and Table 7 (with reduction losses), in both query-count settings.

Each row fixes (n, m), ceil(log q), gamma_c, sigma_sk, alpha and, for L-HBTSopt
(the paper's L-HBTS, Fig. 3), (nu1, nu2, nu_pk). Everything else is derived
here with the formulas of Table 2 and Section 6.2, rather than copied:

* q is the largest prime below 2**ceil(log q) with q = 1 mod 2d;
* t = ln(Q_Hb * Q_Hc / eta) with eta = 2**-kappa, and B_c from equation (14);
* each Gaussian is given by an integer variance v, i.e. width sqrt(2 pi v)
  (parameters.py). sigma_sk = k sqrt(2 pi) gives v_sk = k**2 exactly. For
  L-HBTSopt, sigma_r' = sqrt(2 pi alpha Q2 gamma_c) gives v_r' = alpha Q2 gamma_c
  exactly, and sigma_r = B_c sqrt(2 pi alpha Q2) gives v_r = ceil(B_c**2 alpha Q2).
  Rounding v up keeps the lower bounds of Table 2, and pi cancels throughout.

The rows were selected with the verification bounds of Theorem 4.2, and
paper_parameters uses them.

The rows with reduction losses (paper_parameters(..., losses=True)) exist for
L-HBTSopt only. They are derived in the same way except for eta: the targets
with reduction losses (Section 6.2) require eta <= 2**-(kappa + 2), so
t = ln(Q_max**2 * 2**(kappa + 2)), with Q_max = 2**60 (prior-work) or 2**kappa
(running-time). The search picked alpha = 16 in the first setting and 2 in the
second; both are in the rows.

These derivations, with the codec of scheme.py, reproduce every log sigma and
size printed in the kappa = 128 blocks of Tables 6 and 7 (in KB = 1000 bytes),
our row of Table 1, and the N = 1024 sizes quoted to two decimals in
Section 6.3 (tests/test_paper.py). Security estimates (the MLWE/MSIS columns)
come from the lattice estimator and are not recomputed here.

The construction without bit dropping (L-HBTS here, optimized=False) is an
earlier variant that the paper no longer contains. Its rows (NO_LOSSES with
optimized=False) are those of the draft it was sized in, and the code keeps them
for comparison and benchmarks; it has no rows with reduction losses.

Parameter names keep that draft's table numbers ("paper-table3-...",
"paper-table4-..." for the rows without and with reduction losses): a name is
part of the parameter identifier, which domain-separates every hash, so
renaming would change every derived value.
"""

from decimal import Decimal, ROUND_CEILING, localcontext

from .parameters import Parameters
from .ring import is_prime

KAPPA = 128
DEGREE = 256
LOG_Q2 = 60
SETTINGS = {"prior-work": 60, "running-time": KAPPA}  # log2 of Q_Hb = Q_Hc
PARTIES = (4, 16, 64, 256, 1024)
# -log2(eta), the probability bound of the signing-shift abort, which fixes t
# and B_c: 2**-kappa without reduction losses (Table 6), 2**-(kappa + 2) with
# them (Table 7).
ETA_BITS = {False: KAPPA, True: KAPPA + 2}

# Rows without reduction losses (Table 6 for optimized=True):
# (setting, optimized) -> N -> (n, m, ceil(log q), gamma_c, sigma_sk / sqrt(2 pi),
#                                alpha, nu1, nu2, nu_pk)
NO_LOSSES = {
    ("prior-work", False): {
        4: (8, 10, 52, 23, 1, 2, 0, 0, 0), 16: (8, 10, 54, 23, 1, 2, 0, 0, 0),
        64: (9, 10, 51, 23, 1, 2, 0, 0, 0), 256: (9, 10, 53, 23, 1, 2, 0, 0, 0),
        1024: (10, 10, 53, 23, 1, 2, 0, 0, 0)},
    ("prior-work", True): {
        4: (9, 9, 50, 23, 2, 2, 38, 43, 33), 16: (10, 9, 52, 23, 4, 2, 39, 45, 37),
        64: (9, 10, 53, 23, 1, 2, 33, 45, 33), 256: (10, 10, 53, 23, 1, 2, 35, 46, 40),
        1024: (10, 10, 54, 23, 1, 2, 34, 47, 41)},
    ("running-time", False): {
        4: (8, 10, 53, 23, 1, 2, 0, 0, 0), 16: (9, 10, 50, 23, 1, 2, 0, 0, 0),
        64: (9, 10, 52, 23, 1, 2, 0, 0, 0), 256: (9, 10, 56, 23, 2, 2, 0, 0, 0),
        1024: (9, 11, 56, 23, 1, 2, 0, 0, 0)},
    ("running-time", True): {
        4: (10, 9, 50, 23, 2, 2, 39, 43, 32), 16: (10, 9, 52, 23, 4, 2, 39, 45, 34),
        64: (10, 10, 52, 23, 1, 2, 36, 45, 38), 256: (10, 10, 53, 23, 1, 2, 35, 46, 39),
        1024: (10, 10, 55, 23, 2, 2, 35, 48, 40)},
}

# Table 6 as printed (kappa = 128): setting -> N -> (log sigma_r, log sigma_r',
# |pk|, |sigma|, round-1 and round-2 communication per party), sizes in KB
# (1000 bytes).
PRINTED_NO_LOSSES = {
    "prior-work": {
        4: (42.8, 34.1, 4.9, 16.2, 3.5, 16.0), 16: (43.8, 34.1, 4.8, 17.0, 4.2, 16.6),
        64: (41.8, 34.1, 5.8, 18.0, 5.8, 18.7), 256: (41.8, 34.1, 4.2, 18.6, 5.8, 18.7),
        1024: (41.8, 34.1, 4.2, 19.0, 6.4, 19.0)},
    "running-time": {
        4: (43.0, 34.1, 5.8, 16.4, 3.5, 16.0), 16: (44.0, 34.1, 5.8, 17.1, 4.2, 16.6),
        64: (42.0, 34.1, 4.5, 18.2, 5.1, 18.3), 256: (42.0, 34.1, 4.5, 18.6, 5.8, 18.7),
        1024: (43.0, 34.1, 4.8, 19.2, 6.4, 19.4)},
}

# Rows with reduction losses (Table 7): setting -> N -> row, in the layout of
# NO_LOSSES. Only the construction with bit dropping (L-HBTSopt) has rows.
WITH_LOSSES = {
    "prior-work": {
        4: (22, 13, 55, 41, 4, 16, 43, 46, 37), 16: (22, 14, 54, 41, 1, 16, 40, 45, 36),
        64: (23, 14, 57, 41, 2, 16, 40, 49, 39), 256: (23, 14, 57, 41, 2, 16, 39, 48, 36),
        1024: (24, 14, 59, 41, 4, 16, 39, 50, 42)},
    "running-time": {
        4: (27, 16, 54, 63, 4, 2, 41, 44, 35), 16: (28, 17, 55, 63, 2, 2, 40, 47, 34),
        64: (29, 17, 57, 63, 4, 2, 39, 49, 38), 256: (29, 18, 56, 63, 1, 2, 36, 48, 36),
        1024: (28, 18, 56, 63, 1, 2, 34, 46, 35)},
}

# Table 7 as printed (kappa = 128), in the layout of PRINTED_NO_LOSSES.
PRINTED_WITH_LOSSES = {
    "prior-work": {
        4: (46.1, 36.0, 12.7, 25.9, 8.4, 24.6), 16: (44.1, 36.0, 12.7, 27.1, 9.9, 25.9),
        64: (45.1, 36.0, 13.3, 28.0, 12.5, 27.4), 256: (45.1, 36.0, 15.5, 28.7, 13.2, 27.4),
        1024: (46.2, 36.0, 13.1, 29.8, 15.4, 28.3)},
    "running-time": {
        4: (45.4, 34.8, 16.4, 31.8, 11.2, 29.4), 16: (44.4, 34.8, 18.8, 32.6, 13.4, 31.7),
        64: (45.4, 34.8, 17.7, 33.8, 16.7, 32.8), 256: (43.4, 34.8, 18.6, 34.9, 18.6, 34.0),
        1024: (43.4, 34.8, 18.8, 36.3, 19.7, 34.0)},
}

# Section 6.3 at N = 1024, with reduction losses: signature and communication
# per party, in KB to two decimals.
TEXT_N1024 = {"prior-work": (29.85, 43.68), "running-time": (36.32, 53.76)}

# Our row of Table 1 (the prior-work row of Table 6 at N = 1024, also in
# Table 3): |pk|, |sigma| and communication per party over both rounds, in KB.
COMPARISON_N1024 = (4.2, 19.0, 25.4)


def largest_ntt_prime(bits, degree=DEGREE):
    """Largest prime q < 2**bits with q = 1 mod 2*degree (Section 6.2)."""
    step = 2 * degree
    q = (2**bits - 1) // step * step + 1
    while q >= 2**bits or not is_prime(q):
        q -= step
    return q


def _row(setting, optimized, parties, losses=False):
    if losses and not optimized:
        raise ValueError("only L-HBTSopt has rows with reduction losses")
    try:
        return WITH_LOSSES[setting][parties] if losses else NO_LOSSES[setting, optimized][parties]
    except KeyError:
        raise ValueError("no row %s reduction losses for setting=%r, N=%r (N in %s)"
                         % ("with" if losses else "without", setting, parties, PARTIES)) from None


def _variances(setting, optimized, row, losses=False):
    n, m, _, gamma, key_scale, alpha, _, _, _ = row
    v_sk = key_scale ** 2                 # sigma_sk = k sqrt(2 pi)
    flood = alpha * 2**LOG_Q2             # sqrt(2 pi alpha Q2) has variance alpha Q2
    with localcontext() as ctx:
        ctx.prec = 100
        dim = DEGREE * (n + m)
        # t = ln(Q_Hb * Q_Hc / eta), eta = 2**-kappa (2**-(kappa + 2) with losses).
        t = (2 * SETTINGS[setting] + ETA_BITS[losses]) * Decimal(2).ln()
        # B_c**2 of (14) with sigma_sk**2 = 2 pi v_sk: pi cancels.
        bc2 = 2 * v_sk * gamma * (dim + 2 * (dim * gamma * t).sqrt() + 2 * gamma * t)
        need = (bc2 if optimized else max(bc2, Decimal(gamma))) * flood
        # need is below 2**91 and computed to 100 digits; refuse to round if it
        # is too close to an integer for the ceiling to be certain.
        if abs(need - need.to_integral_value()) < Decimal(10) ** -50:
            raise ArithmeticError("variance too close to an integer to round up safely")
        v_r = int(need.to_integral_value(rounding=ROUND_CEILING))
    return str(v_sk), str(v_r), str(flood * gamma if optimized else v_r)


def correctness_bits(optimized):
    """kappa_cor = kappa + 2 (Section 6.2): correctness error at most 2**-128
    per honest signature, since 2**-Ds + 3 * 2**-130 is at most 2**-128 for
    Ds >= 130. The variant without bit dropping, whose error is
    2**-Ds + 2**-kappa_cor, uses 129."""
    return 130 if optimized else 129


def paper_parameters(optimized, parties, threshold=None, setting="prior-work", losses=False):
    """Parameters of one row without reduction losses (Table 6), or with
    losses=True of one row with reduction losses (Table 7; L-HBTSopt only).
    The threshold does not affect any size.

    The verification bounds are those of Table 2 and Theorem 4.2, with which
    the paper selected and sized the rows.

    The default threshold is min(parties, 3); key generation (dealer Shamir
    sharing) costs O(N * T) ring operations, so large T is slow in Python.
    """
    if setting not in SETTINGS:
        raise ValueError("setting must be one of %s" % sorted(SETTINGS))
    row = _row(setting, optimized, parties, losses)
    # The names keep an earlier draft's table numbers; see the module docstring.
    name = "paper-table%d-%s-%s-N%d" % (4 if losses else 3, setting,
                                        "opt" if optimized else "base", parties)
    n, m, log_q, gamma, _, _, nu1, nu2, nu_pk = row
    v_sk, v_r, v_r2 = _variances(setting, optimized, row, losses)
    return Parameters(name, DEGREE, largest_ntt_prime(log_q), n, m, parties,
                      min(parties, 3) if threshold is None else threshold, gamma,
                      v_sk, v_r, v_r2, nu1, nu2, seed_bytes=2 * KAPPA // 8,
                      nu_pk=nu_pk, correctness_bits=correctness_bits(optimized))
