"""Public parameters and integer correctness bounds.

The toy and exploratory profiles are for functional tests/experiments, NOT
estimated security levels. The paper's parameter sets (Tables 6 and 7) are in
paper.py.

Each Gaussian is given by an integer variance parameter v: coefficients have
mass proportional to exp(-x*x/(2*v)), which is the paper's exp(-pi*x*x/s**2)
with width s = sqrt(2*pi*v). Integer variances keep the exact sampler's
arithmetic within a fixed width, so the C core can reproduce it (sampling.py).
"""

from dataclasses import asdict, dataclass
from decimal import Decimal, localcontext
from fractions import Fraction
from math import ceil, isqrt

from .ring import is_prime, rounded_modulus

# A rational upper bound on pi, less than 10**-80 above it: the bounds below
# use it wherever a width sqrt(2 pi v) enters, so they never undershoot.
PI_UPPER = (
    Fraction("3.14159265358979323846264338327950288419716939937510582097494459230781640628620899")
    + Fraction(1, 10**80)
)
_SQRT_SCALE = 1 << 64


def ceil_sqrt(value: Fraction) -> int:
    """Exact ceiling of a nonnegative rational square root."""
    value = Fraction(value)
    if value < 0:
        raise ValueError("negative square root")
    root = isqrt(value.numerator // value.denominator)
    return root + (root * root * value.denominator < value.numerator)


def sqrt_up(value: Fraction) -> Fraction:
    """A rational upper bound on sqrt(value), at most 2**-64 above it."""
    return Fraction(ceil_sqrt(Fraction(value) * _SQRT_SCALE**2), _SQRT_SCALE)


def ln_up(value: int) -> Fraction:
    """A rational upper bound on ln(value) for an integer value >= 1."""
    with localcontext() as ctx:
        ctx.prec = 60
        # Decimal.ln is correctly rounded, so 10**-50 more is an upper bound.
        return Fraction(Decimal(value).ln()) + Fraction(1, 10**50)


def tau2(variance, count, dim, t) -> Fraction:
    """Upper bound on tau_2(s, k, D; t) of Lemma 2.7 (equation (1)),
    s * sqrt(k / (2 pi)) * sqrt(D + 2 sqrt(D t) + 2 t), for the width
    s = sqrt(2 pi v): sqrt(v k (D + 2 sqrt(D t) + 2 t)), free of pi."""
    inner = dim + 2 * sqrt_up(dim * t) + 2 * t
    return sqrt_up(Fraction(variance) * count * inner)


def tau_inf(variance, count, dim, t) -> Fraction:
    """Upper bound on tau_inf(s, k, D; t) of Lemma 2.7 (equation (2)),
    s * sqrt(k / pi * (ln(2 D) + t)), for s = sqrt(2 pi v):
    sqrt(2 v k (ln(2 D) + t))."""
    return sqrt_up(2 * Fraction(variance) * count * (ln_up(2 * dim) + t))


@dataclass(frozen=True)
class Bounds:
    # Euclidean limits for the response and optimized final nonce block;
    # hint is a coefficientwise absolute limit. Unused base limits are zero.
    response: int
    nonce2: int
    hint: int


@dataclass(frozen=True)
class Parameters:
    # Ring R_q = Z_q[X]/(X^n + 1): degree=n, modulus=q.
    # A is rows x cols over R_q; parties=N and threshold=T govern sharing.
    name: str
    degree: int
    modulus: int
    rows: int
    cols: int
    parties: int
    threshold: int
    # Number of +/-1 coefficients in the otherwise-zero challenge polynomial.
    challenge_weight: int
    # Integer variance parameters v (width sqrt(2 pi v)) of the secret key s,
    # the nonce blocks (r0, r1), and the optimized final nonce block r2; the
    # base construction samples r2 with nonce_variance. Decimal strings, so
    # values above 2**53 survive JSON in any language.
    secret_variance: str
    nonce_variance: str
    nonce2_variance: str
    # Optimized bit dropping: each commitment (nu1), then the aggregate (nu2).
    nu1: int
    nu2: int
    seed_bytes: int = 32
    # Optimized public-key rounding (the paper's nu_pk): the key publishes
    # t_hat = round(t, nu_pk) mod q_{nu_pk}. The base construction ignores it.
    nu_pk: int = 0
    # Theorem 4.2's kappa_cor: each fresh-randomness tail event fails with
    # probability at most 2**-kappa_cor (t_cor = kappa_cor * ln 2).
    correctness_bits: int = 128
    # True selects coarser cutoffs, which an earlier parameter search used
    # (Lemma 2.7 (3), and the hint through the Euclidean response bound); the
    # paper's parameters use Theorem 4.2. correctness_bits is then unused.
    coarse_bounds: bool = False

    def __post_init__(self):
        ints = (self.degree, self.modulus, self.rows, self.cols, self.parties,
                self.threshold, self.challenge_weight, self.nu1, self.nu2,
                self.seed_bytes, self.nu_pk, self.correctness_bits)
        if any(type(x) is not int for x in ints):
            raise ValueError("integer parameters must be integers")
        if type(self.coarse_bounds) is not bool:
            raise ValueError("coarse_bounds must be a boolean")
        if not 1 <= self.correctness_bits <= 1024:
            raise ValueError("correctness_bits must be between 1 and 1024")
        if not isinstance(self.name, str) or not self.name:
            raise ValueError("parameters need a name")
        if self.degree < 2 or self.degree & (self.degree - 1):
            raise ValueError("degree must be a power of two >= 2")
        if not 3 <= self.modulus < 2**64 or not is_prime(self.modulus):
            raise ValueError("modulus must be an odd prime below 2**64")
        if self.rows < 1 or self.cols < 1:
            raise ValueError("matrix dimensions must be positive")
        # Evaluation points 1..N must be distinct and nonzero modulo q so the
        # denominators in Lagrange interpolation are invertible.
        if not 1 <= self.threshold <= self.parties < self.modulus:
            raise ValueError("require 1 <= threshold <= parties < modulus")
        if not 1 <= self.challenge_weight <= self.degree:
            raise ValueError("challenge weight must be between 1 and degree")
        if not 16 <= self.seed_bytes <= 128:
            raise ValueError("seed_bytes must be between 16 and 128")
        for variance in (self.secret_variance, self.nonce_variance, self.nonce2_variance):
            if not (isinstance(variance, str) and variance.isascii() and variance.isdecimal()
                    and variance == str(int(variance)) and int(variance) > 0):
                raise ValueError("variances must be positive integers in decimal strings")
        for nu in (self.nu1, self.nu2, self.nu_pk):
            if not 0 <= nu < self.modulus.bit_length():
                raise ValueError("invalid bit-dropping count")
            if rounded_modulus(self.modulus, nu) < 2:
                raise ValueError("rounded modulus must be >= 2")

    def bounds(self, optimized: bool) -> Bounds:
        """Verification bounds of Table 2 / Theorem 4.2, rounded up to integers.

        Exact rational arithmetic throughout, with pi and every square root
        and logarithm bounded above. Honest signatures exceed them with
        probability at most 2**-Ds + 2**-kappa_cor (base) or
        2**-Ds + 3 * 2**-kappa_cor (optimized). They certify correctness, not
        LWE/MSIS hardness or the security proof's query-budget conditions.
        """
        if self.coarse_bounds:
            return self._coarse_bounds(optimized)
        # Use N rather than the actual signer count, so the bounds cover every
        # authorized signer set (tau_2 and tau_inf increase with the count).
        ds = self.degree * (self.rows + self.cols)
        dn, n = self.degree * self.rows, self.parties
        vr, vk = int(self.nonce_variance), int(self.secret_variance)
        t = self.correctness_bits * ln_up(2)
        # K = gamma_c * sigma_sk * sqrt(Ds) bounds ||c s|| (and ||c s0||_inf)
        # on the key event ||s|| <= sigma_sk * sqrt(Ds) of Lemma 2.7 (3),
        # with sigma_sk**2 = 2 pi v_sk.
        key = sqrt_up(self.challenge_weight**2 * 2 * PI_UPPER * vk * ds)
        if not optimized:
            return Bounds(ceil(tau2(vr, n, ds + self.degree, t) + key), 0, 0)
        e1, e2, epk = (1 << self.nu1) - 1, (1 << self.nu2) - 1, (1 << self.nu_pk) - 1
        key_error = self.challenge_weight * epk  # ||c * e_pk||_inf
        response = (tau2(vr, n, ds, t) + key
                    + sqrt_up(Fraction(dn)) * (n * e1 + e2 + key_error))       # (4)
        nonce2 = tau2(int(self.nonce2_variance), n, self.degree, t)            # (5)
        hint = ceil((tau_inf(vr, n, dn, t) + key + n * e1 + key_error)
                    / (1 << self.nu2)) + 1                                     # (6)
        return Bounds(ceil(response), ceil(nonce2), hint)

    def _coarse_bounds(self, optimized: bool) -> Bounds:
        """Coarser cutoffs, used by an earlier parameter search before
        Theorem 4.2: Lemma 2.7 (3), so ||sum of k samples|| <= s * sqrt(k D)
        except with probability 2**-D, and the hint bounded through the
        Euclidean response bound. Widths s = sqrt(2 pi v) use pi bounded above."""
        # Count scalar coefficients in (s0, s1). Use N rather than the actual
        # signer count so these bounds cover every authorized participating set.
        ds = self.degree * (self.rows + self.cols)
        vr, vk = int(self.nonce_variance), int(self.secret_variance)
        secret_term = ceil_sqrt(self.challenge_weight**2 * 2 * PI_UPPER * vk * ds)
        if not optimized:
            # Base responses include the extra degree-coefficient r2 block
            # under the same nonce variance as r0 and r1.
            b = ceil_sqrt(2 * PI_UPPER * vr * self.parties * (ds + self.degree)) + secret_term
            return Bounds(b, 0, 0)
        b = ceil_sqrt(2 * PI_UPPER * vr * self.parties * ds) + secret_term
        # Account for the first-round, second-round, and public-key rounding
        # errors in reconstructed z0. The key error enters as c*e_pk, whose
        # coefficients are at most challenge_weight*(2**nu_pk - 1).
        e1, e2, epk = (1 << self.nu1) - 1, (1 << self.nu2) - 1, (1 << self.nu_pk) - 1
        key_error = self.challenge_weight * epk
        rounding_term = ceil_sqrt(Fraction(self.degree * self.rows)
                                  * (self.parties * e1 + e2 + key_error)**2)
        b2 = ceil_sqrt(2 * PI_UPPER * int(self.nonce2_variance) * self.parties * self.degree)
        unit = 1 << self.nu2
        # Convert to units of the rounded modulus with integer ceiling division.
        h = (b + self.parties * e1 + key_error + unit - 1) // unit + 1
        return Bounds(b + rounding_term, b2, h)

    def to_dict(self):
        return asdict(self)

    @classmethod
    def from_dict(cls, data):
        if not isinstance(data, dict):
            raise ValueError("parameter JSON must be an object")
        return cls(**data)


def toy_parameters(parties=5, threshold=3) -> Parameters:
    # Variances 3, 163, 11: widths sqrt(2 pi v) of about 4.3, 32.0, and 8.3.
    return Parameters("toy-functional-only", 16, 65537, 2, 2, parties,
                      threshold, 4, "3", "163", "11", 2, 6)


def exploratory_parameters(parties=8, threshold=3) -> Parameters:
    # q supports a 512th root of unity for degree-256 negacyclic NTTs.
    # This is an arithmetic/benchmark profile, not ML-DSA or a 128-bit profile.
    # Variances 3, 667545, 10431: widths of about 4.3, 2048.0, and 256.0.
    return Parameters("degree256-exploratory-unestimated", 256, 8380417,
                      3, 3, parties, threshold, 32, "3", "667545", "10431", 6, 12)
