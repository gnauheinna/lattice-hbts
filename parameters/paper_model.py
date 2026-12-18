"""Parameter model for L-HBTS (lhbts_opt in the code) as written in the paper.

The formulas follow the paper's Table 2, the correctness theorem (Theorem 4.2),
the unforgeability theorem (Theorem 4.3) and the self-target MSIS lemma
(Lemma 2.14). Widths use the paper's convention
rho_s(x) = exp(-pi ||x||^2 / s^2); the estimator receives the standard
deviation s / sqrt(2 pi).

A row fixes the scheme, the loss model, the query profile and N. Two loss
models are supported:

  no_loss    MLWE and MSIS each have kappa bits, where self-target MSIS is read
             as MSIS at radius beta_msis, log2|C| >= kappa, eta = 2^-kappa, and
             every term of the unforgeability bound is at most 1 when each
             advantage is Adv_X = 2^-kappa_X.
  with_loss  every adversary running in time t <= 2^kappa has advantage at most
             t 2^-kappa. This uses Adv_X(t) <= t 2^-kappa_X, the theorem, and the
             forking lemma for self-target MSIS (MSIS at radius 2 beta_msis,
             reduction time 2t). Query counts are min(t, Q_max).

The pairwise-seed terms of the theorems are checked only in with_loss, as part
of a total-bound check, for seeds of 2 kappa bits (Row.seed_bits).

The public key is t rounded by nu_pk bits (candidate key 'nu_pk', default 0);
paper_search.compress_pk chooses nu_pk after a candidate is confirmed.
"""
import math
import random
from dataclasses import dataclass
from decimal import Decimal as Dec, ROUND_CEILING, localcontext

SCHEMES = ('lhbts_opt',)
LOSS_MODELS = ('no_loss', 'with_loss')
# ADPS16 classical cost: rop = 2^(0.292 beta), as in the pinned estimator.
ADPS16_EXPONENT = 0.292
# delta in the requirements: the table's widths give delta >= e^-1.
LOG2_DELTA_MIN = -1 / math.log(2)
# The write-up's selection rule: signature bytes plus 0.1 times one signer's
# communication (both rounds).
CONTRIBUTION_WEIGHT = 0.1
# Deterministic Miller-Rabin with these bases is exact below 3.3e24.
MR_BASES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41)
MR_DETERMINISTIC_LIMIT = 3317044064679887385961981
# pi to 118 digits, more than any Decimal context here uses.
PI = Dec('3.1415926535897932384626433832795028841971693993751058209749445923078164062862089986280348253421170679821480865132823')


def ceil(x):
    """Smallest integer at least x; exact for Decimal input."""
    return int(Dec(x).to_integral_value(rounding=ROUND_CEILING))


def chal_set_size(d, gamma_c):
    """|ChalSet| for ChalSet = {c in R : ||c||_inf = 1, ||c||_1 = gamma_c}."""
    return 2 ** gamma_c * math.comb(d, gamma_c)


def rice_or_fixed(count, l1_bound, fixed_width):
    """Size of the cheaper code for `count` signed integers of l1 norm at most l1_bound.

    Rice coding with parameter p, after the signed-to-unsigned map, costs at most
    count * (p + 1) + floor(2 * l1_bound / 2^p) bits. A fixed-width code costs
    count * fixed_width bits. These are size bounds, not a wire-format encoder.
    """
    rice_bits, order = min((count * (p + 1) + (2 * l1_bound) // 2 ** p, p) for p in range(160))
    fixed_bits = count * fixed_width
    return dict(
        order=order,
        l1_bound=l1_bound,
        rice_bits=rice_bits,
        fixed_bits=fixed_bits,
        mode='rice' if rice_bits < fixed_bits else 'fixed',
        bytes=(min(rice_bits, fixed_bits) + 7) // 8,
    )


def log2_comb(n, k):
    return (math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)) / math.log(2)


def log2_chal_set_size(d, gamma_c):
    return gamma_c + log2_comb(d, gamma_c)


def is_prime(n):
    """Miller-Rabin; deterministic below MR_DETERMINISTIC_LIMIT, 40 extra random bases above."""
    if n < 2:
        return False
    for p in MR_BASES:
        if n % p == 0:
            return n == p
    s, r = 0, n - 1
    while r % 2 == 0:
        s, r = s + 1, r // 2
    bases = list(MR_BASES)
    if n >= MR_DETERMINISTIC_LIMIT:
        rng = random.Random(n)
        bases += [rng.randrange(2, n - 1) for _ in range(40)]
    for a in bases:
        x = pow(a, r, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def ntt_prime_below(bits, d):
    """Largest prime q < 2^bits with q = 1 mod 2d."""
    step = 2 * d
    q = ((2 ** bits - 2) // step) * step + 1
    while not is_prime(q):
        q -= step
    return q


def q_nu(q, nu):
    """q_nu = floor(q / 2^nu + 1/2)."""
    return q if nu == 0 else (q + 2 ** (nu - 1)) >> nu


# ---------------------------------------------------------------------------
# Rows and required hardness
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Row:
    scheme: str
    loss: str
    profile: str
    log_Q_H: int     # Q_Hb = Q_Hc = Q_Hmask = 2^log_Q_H at most
    N: int
    kappa: int
    d: int
    log_Q_1: int
    log_Q_2: int
    correctness_bits: int = 128
    kappa_cor: int = None
    seed_bits: int = None  # length of each pairwise seed seed_{i,j}; 2 kappa

    def __post_init__(self):
        if self.scheme not in SCHEMES:
            raise ValueError(f'Unknown scheme {self.scheme!r}; the paper has only {SCHEMES[0]!r}')
        if self.kappa_cor is None:
            object.__setattr__(self, 'kappa_cor', self.correctness_bits + 2)
        if self.seed_bits is None:
            object.__setattr__(self, 'seed_bits', 2 * self.kappa)
        if self.correctness_bits < 1 or self.kappa_cor < 1:
            raise ValueError('Correctness target and tail exponent must be positive')

    @property
    def name(self):
        return f'{self.scheme}/{self.loss}/{self.profile}/N={self.N}'

    @property
    def log_eta_inv(self):
        # no_loss: eta = 2^-kappa. with_loss: eta <= t 2^-kappa / 4 for every t >= 1.
        return self.kappa if self.loss == 'no_loss' else self.kappa + 2


def _log2_one_plus(x):
    """log2(1 + 2^x)."""
    return x + math.log2(1 + 2 ** -x) if x > 0 else math.log2(1 + 2 ** x)


def required_bits(row, alpha):
    """Hardness, challenge-entropy and collision targets for a row at Renyi order alpha.

    Keys: mlwe (MLWE bits), msis (MSIS bits at the row's radius), log_chal
    (log2|C|), collision (largest allowed log2 of C(Q_1,2) xi^(dn)) and
    msis_radius_factor (1 for beta_msis, 2 for the forked 2 beta_msis).
    """
    kappa, lq_max = row.kappa, row.log_Q_H
    if row.loss == 'no_loss':
        # T1 = Q 2^-kL <= 1; T3 <= 1 iff 2^-kL (1+Q) + Q 2^-kS <= delta, split in halves.
        mlwe = max(kappa, lq_max, 1 + _log2_one_plus(lq_max) - LOG2_DELTA_MIN)
        msis = max(kappa, 1 + lq_max - LOG2_DELTA_MIN)
        return dict(mlwe=mlwe, msis=msis, log_chal=kappa, collision=0.0, msis_radius_factor=1)
    # with_loss: four top-level terms, each at most t 2^-kappa / 4. The Renyi term
    # X(t) <= delta (t 2^-kappa / 4)^beta, beta = alpha/(alpha-1), is split in thirds:
    #   X(t) = t 2^-kL (1 + Q(t)) + Q(t) sqrt(Q(t) 2t 2^-kS) + Q(t)^2/|C|.
    # Each requirement is convex in log t on [0, log Q_max] and on [log Q_max, kappa],
    # so its maximum over t in [1, 2^kappa] is attained at log t in {0, log Q_max, kappa}.
    beta = alpha / (alpha - 1)
    mlwe = msis = log_chal = -math.inf
    for lt in sorted({0, min(lq_max, kappa), kappa}):
        lq = min(lt, lq_max)
        budget = LOG2_DELTA_MIN - math.log2(3) + beta * (lt - kappa - 2)
        mlwe = max(mlwe, kappa + 2 + lq, lt + _log2_one_plus(lq) - budget)
        msis = max(msis, 2 * (1.5 * lq + 0.5 * (1 + lt) - budget))
        log_chal = max(log_chal, 2 * lq - budget)
    return dict(mlwe=mlwe, msis=msis, log_chal=log_chal, collision=-(kappa + 2), msis_radius_factor=2)


def min_gamma_c(d, log_chal):
    """Smallest challenge weight with log2|C| >= log_chal."""
    for gamma_c in range(1, d + 1):
        if log2_chal_set_size(d, gamma_c) >= log_chal:
            return gamma_c
    raise ValueError(f'No challenge weight reaches log2|C| >= {log_chal:.2f} at d = {gamma_c}')


# ---------------------------------------------------------------------------
# Closed-form attack approximations, used only to screen candidates
# ---------------------------------------------------------------------------

def _log_delta(beta):
    """Natural log of the root-Hermite factor at block size beta >= 40."""
    return math.log((math.pi * beta) ** (1 / beta) * beta / (2 * math.pi * math.e)) / (2 * (beta - 1))


def usvp_succeeds(n_s, samples, q, sd, beta):
    """The estimator's 2016 uSVP condition for LWE with equal secret and error deviation sd."""
    ld, lq, ls = _log_delta(beta), math.log(q), math.log(sd)
    lhs = ls + 0.5 * math.log(beta)
    dim = math.sqrt(max((n_s + 1) * lq - ls, 1) / ld)
    dim = min(max(dim, n_s + 2), samples + n_s + 1)
    rhs = (2 * beta - dim - 1) * ld + (ls + (dim - n_s - 1) * lq) / dim
    return lhs <= rhs


def mlwe_meets(d, n, m, q, sd, target_bits):
    """uSVP approximation: True when no block size below target/0.292 succeeds."""
    beta = math.ceil(target_bits / ADPS16_EXPONENT) - 1
    if beta < 40:
        return True
    return not usvp_succeeds(d * m, d * n, q, sd, beta)


def msis_radius_limit(d, n, m, q, target_bits):
    """Largest l2 radius at which Euclidean MSIS (rows dn, columns d(n+m+2)) keeps target bits.

    Mirrors the estimator's lattice attack: with dimension d' = min(2 rows log q / log r,
    columns), the attack needs log delta = (log r - (rows/d') log q)/(d' - 1).
    """
    rows, cols = d * n, d * (n + m + 2)
    beta = target_bits / ADPS16_EXPONENT
    if beta < 40:
        return q - 1
    ld = _log_delta(beta) / math.log(2)
    lq = math.log2(q)
    # Unclamped dimension: log delta = lb^2 / (2 (2 rows lq - lb)).
    lb = -ld + math.sqrt(ld * ld + 4 * rows * lq * ld)
    if 2 * rows * lq / lb > cols:
        lb = ld * (cols - 1) + rows * lq / cols
    return min(2 ** lb, q - 1)


# ---------------------------------------------------------------------------
# Bounds (exact record) and fast screening arithmetic
# ---------------------------------------------------------------------------

def _sizes(row, d, n, m, q, gamma_c, nu_1, beta_z, beta_z_prime, beta_h, exact, nu_pk=0):
    """Byte sizes. The codecs bound the l1 norm of a block by sqrt(count) times its l2 bound.

    exact=True uses Decimal and rice_or_fixed; exact=False is the float screening variant.
    """
    q_bits = (q - 1).bit_length()
    chal_bits = (chal_set_size(d, gamma_c) - 1).bit_length()
    pk = 32 + (d * n * (q_nu(q, nu_pk) - 1).bit_length() + 7) // 8
    if exact:
        rice = rice_or_fixed

        def l1(count, bound):
            return ceil(_dsqrt(count) * Dec(bound))
    else:
        rice = fast_rice

        def l1(count, bound):
            return math.ceil(math.sqrt(count) * bound)

    def width(bound):
        return (2 * math.ceil(bound)).bit_length()

    codecs = dict(
        z_1=rice(d * m, l1(d * m, beta_z), width(beta_z)),
        z_2=rice(d, l1(d, beta_z_prime), width(beta_z_prime)),
        h=rice(d * n, d * n * beta_h, (2 * beta_h).bit_length()),
    )
    round1 = (d * n * (q_nu(q, nu_1) - 1).bit_length() + 7) // 8
    round2 = (d * (m + 1) * q_bits + 7) // 8
    signature = (chal_bits + 7) // 8 + sum(codec['bytes'] for codec in codecs.values())
    return dict(chal_bits=chal_bits, pk_bytes=pk, signature_bytes=signature, round1_bytes=round1,
                round2_bytes=round2, communication_bytes=round1 + round2, codecs=codecs,
                selection_cost=signature + CONTRIBUTION_WEIGHT * (round1 + round2))


def fast_rice(count, l1_bound, fixed_width):
    """rice_or_fixed restricted to the orders around its optimum (screening only)."""
    p0 = max(0, int(math.log2(max(2 * l1_bound * math.log(2) / count, 1))))
    rice_bits = min(count * (p + 1) + (2 * l1_bound) // 2 ** p for p in range(max(0, p0 - 1), p0 + 3))
    return dict(bytes=(min(rice_bits, count * fixed_width) + 7) // 8)


@dataclass(frozen=True)
class Widths:
    """Quantities that depend on (n, m, gamma_c, sigma_sk, alpha) but not on q or the rounding."""
    t: float
    B_c: float
    sigma_r: float
    sigma_r_prime: float
    log_delta: float      # log2 of delta
    main: float           # Euclidean Gaussian-sum radius plus the common key bound
    hint: float           # coefficientwise Gaussian-sum radius plus the common key bound
    beta_z_prime: float


def widths(row, n, m, gamma_c, sigma_sk, alpha):
    """Table 2 with floats (screening). sigma_sk is the paper's width s."""
    d, N, Q_2 = row.d, row.N, 2.0 ** row.log_Q_2
    t = (2 * row.log_Q_H + row.log_eta_inv) * math.log(2)
    D = d * (n + m)
    B_c = math.sqrt(sigma_sk ** 2 * gamma_c / math.pi * (D + 2 * math.sqrt(D * gamma_c * t) + 2 * gamma_c * t))
    scale = math.sqrt(2 * math.pi * alpha * Q_2)
    sigma_r, sigma_r_prime = B_c * scale, math.sqrt(gamma_c) * scale
    log_delta = -alpha * math.pi * Q_2 * (B_c ** 2 / sigma_r ** 2 + gamma_c / sigma_r_prime ** 2) / math.log(2)
    tc = row.kappa_cor * math.log(2)
    key = gamma_c * sigma_sk * math.sqrt(D)

    def radius(s, dim):
        return s * math.sqrt(N / (2 * math.pi) * (dim + 2 * math.sqrt(dim * tc) + 2 * tc))

    return Widths(
        t=t, B_c=B_c, sigma_r=sigma_r, sigma_r_prime=sigma_r_prime, log_delta=log_delta,
        main=radius(sigma_r, D) + key,
        hint=sigma_r * math.sqrt(N * (math.log(2 * d * n) + tc) / math.pi) + key,
        beta_z_prime=radius(sigma_r_prime, d),
    )


def correctness_ok(row, dimension):
    """Exact integer comparison of 2^-Ds + events*2^-kappa_cor with the target."""
    events = 3
    exponent = max(dimension, row.kappa_cor, row.correctness_bits)
    return ((1 << (exponent - dimension)) + events * (1 << (exponent - row.kappa_cor))
            <= (1 << (exponent - row.correctness_bits)))


def log2_collision(row, n, q, nu_1, sigma_r):
    """log2 of C(Q_1, 2) xi^(dn) with xi^(nu) <= 3 2^(nu-1) (1/sigma_r + 1/q) (Lemma 2.10)."""
    xi = 1 / sigma_r + 1 / q
    if nu_1 >= 1:
        xi *= 3 * 2 ** (nu_1 - 1)
    log_pairs = 2 * row.log_Q_1 - 1  # C(Q_1, 2) < Q_1^2 / 2
    return log_pairs + row.d * n * min(0.0, math.log2(xi))


def screen_candidate(row, n, m, q, gamma_c, sigma_sk, alpha, nu_1, nu_2, w, radius_limit):
    """Float screening of one candidate; None if an arithmetic check fails."""
    d, N = row.d, row.N
    if not correctness_ok(row, d * (n + m)):
        return None
    if nu_1 and 2 ** nu_1 >= q or nu_2 and 2 ** nu_2 >= q:
        return None
    beta_z = w.main + math.sqrt(d * n) * (N * (2 ** nu_1 - 1) + 2 ** nu_2 - 1)
    beta_z_prime = w.beta_z_prime
    beta_h = math.ceil((w.hint + N * (2 ** nu_1 - 1)) / 2 ** nu_2 * (1 + 1e-12)) + 1
    if q_nu(q, nu_1) < 2 or q_nu(q, nu_2) < 2 * beta_h + 3:
        return None
    beta_msis = math.sqrt(beta_z ** 2 + beta_z_prime ** 2 + gamma_c)
    radius = beta_msis * (1 if row.loss == 'no_loss' else 2)
    if radius >= min(radius_limit, q):
        return None
    sizes = _sizes(row, d, n, m, q, gamma_c, nu_1, beta_z, beta_z_prime, beta_h, exact=False)
    return dict(n=n, m=m, q=q, gamma_c=gamma_c, sigma_sk=sigma_sk, alpha=alpha, nu_1=nu_1, nu_2=nu_2,
                radius=radius, selection_cost=sizes['selection_cost'], signature_bytes=sizes['signature_bytes'])


# ---------------------------------------------------------------------------
# Exact record for a chosen candidate
# ---------------------------------------------------------------------------

def _dsqrt(x):
    return Dec(x).sqrt()


def derive(row, cand):
    """Decimal Table 2 quantities, checks and sizes for one candidate (60-digit precision)."""
    d, N, n, m, q = row.d, row.N, cand['n'], cand['m'], cand['q']
    gamma_c, alpha, nu_1, nu_2 = cand['gamma_c'], cand['alpha'], cand['nu_1'], cand['nu_2']
    nu_pk = cand.get('nu_pk', 0)
    with localcontext() as context:
        context.prec = 60
        pi = +PI
        sigma_sk = Dec(cand['sigma_sk'])
        Q_2 = Dec(2) ** row.log_Q_2
        t = (2 * row.log_Q_H + row.log_eta_inv) * Dec(2).ln()
        D = d * (n + m)
        B_c_sq = sigma_sk ** 2 * gamma_c / pi * (D + 2 * _dsqrt(D * gamma_c * t) + 2 * gamma_c * t)
        B_c = _dsqrt(B_c_sq)
        scale = _dsqrt(2 * pi * alpha * Q_2)
        sigma_r, sigma_r_prime = B_c * scale, _dsqrt(gamma_c) * scale
        ln_delta = -alpha * pi * Q_2 * (B_c_sq / sigma_r ** 2 + gamma_c / sigma_r_prime ** 2)
        t_cor = row.kappa_cor * Dec(2).ln()
        key = gamma_c * sigma_sk * _dsqrt(D)

        def radius(s, dim):
            return s * _dsqrt(N / (2 * pi) * (dim + 2 * _dsqrt(dim * t_cor) + 2 * t_cor))

        main = radius(sigma_r, D) + key
        hint = sigma_r * _dsqrt(N * (Dec(2 * d * n).ln() + t_cor) / pi) + key
        # c (2^nu_pk t_hat - t) has l_inf norm at most pk_error. It enters beta_z and beta_h once
        # (correctness) and beta_msis once more (extraction against the full t).
        pk_error = gamma_c * (2 ** nu_pk - 1)
        beta_z = main + _dsqrt(d * n) * (N * (2 ** nu_1 - 1) + 2 ** nu_2 - 1 + pk_error)
        beta_z_prime = radius(sigma_r_prime, d)
        beta_h = ceil((hint + N * (2 ** nu_1 - 1) + pk_error) / Dec(2) ** nu_2) + 1
        beta_msis = _dsqrt((beta_z + _dsqrt(d * n) * pk_error) ** 2 + beta_z_prime ** 2 + gamma_c)
        q_nu1, q_nu2, q_nu_pk = q_nu(q, nu_1), q_nu(q, nu_2), q_nu(q, nu_pk)
        factor = 1 if row.loss == 'no_loss' else 2
        sizes = _sizes(row, d, n, m, q, gamma_c, nu_1, beta_z, beta_z_prime, beta_h, exact=True, nu_pk=nu_pk)
        record = dict(
            row=row.name, scheme=row.scheme, loss=row.loss, profile=row.profile, N=N, kappa=row.kappa,
            log_Q_H=row.log_Q_H, log_Q_1=row.log_Q_1, log_Q_2=row.log_Q_2, log_eta=-row.log_eta_inv,
            d=d, n=n, m=m, q=q, log2_q=math.log2(q), gamma_c=gamma_c,
            log2_chal_set_size=log2_chal_set_size(d, gamma_c), alpha=alpha,
            sigma_sk=sigma_sk, secret_sd=sigma_sk / _dsqrt(2 * pi),
            nu_1=nu_1, nu_2=nu_2, nu_pk=nu_pk, q_nu1=q_nu1, q_nu2=q_nu2, q_nu_pk=q_nu_pk,
            t=t, B_c=B_c, sigma_r=sigma_r, sigma_r_prime=sigma_r_prime, log2_delta=ln_delta / Dec(2).ln(),
            correctness_bits=row.correctness_bits, kappa_cor=row.kappa_cor, t_cor=t_cor, D_s=D, D_r=D + d,
            correctness_random_events=3,
            response_pre_rounding=main, hint_pre_rounding=hint, key_bound=key,
            beta_z=beta_z, beta_z_prime=beta_z_prime, beta_h=beta_h, beta_msis=beta_msis,
            msis_radius=factor * beta_msis, log2_collision=log2_collision(row, n, q, nu_1, float(sigma_r)),
            sizes=sizes,
        )
    checks = dict(
        q_prime=is_prime(q), q_ntt=q % (2 * d) == 1, q_above_N=N < q,
        q_nu1_at_least_2=q_nu1 >= 2, q_nu_pk_at_least_2=q_nu_pk >= 2,
        q_nu2_hint=q_nu2 >= 2 * beta_h + 3,
        nu_below_log_q=2 ** nu_1 < q and 2 ** nu_2 < q,
        msis_radius_below_q=record['msis_radius'] < q,
        delta_at_least_e_inv=ln_delta >= -1,
        correctness_target=correctness_ok(row, D),
    )
    record['checks'] = checks
    return record


def bound_terms(row, record, mlwe_bits, msis_bits):
    """Each top-level term of the unforgeability bound, as log2 values.

    no_loss: T1..T4 with Adv_X = 2^-kappa_X (each must be <= 0).
    with_loss: max over t of log2(term(t) / (t 2^-kappa)) (each must be <= log2(1/4)).
    """
    kappa, lq_max = row.kappa, row.log_Q_H
    log_chal = record['log2_chal_set_size']
    log_delta = float(record['log2_delta'])
    alpha = record['alpha']
    beta = alpha / (alpha - 1)
    if row.loss == 'no_loss':
        inner = math.log2(2 ** (-mlwe_bits) * (1 + 2.0 ** lq_max) + 2.0 ** (lq_max - msis_bits))
        return dict(T1=lq_max - mlwe_bits, T2=-row.log_eta_inv,
                    T3=(inner - log_delta) * (alpha - 1) / alpha, T4=record['log2_collision'])
    worst = dict(T1=-math.inf, T2=-math.inf, T3=-math.inf, T4=-math.inf)
    for lt in sorted({0, min(lq_max, kappa), kappa}):
        lq = min(lt, lq_max)
        target = lt - kappa
        x = [lt - mlwe_bits + _log2_one_plus(lq),
             lq + 0.5 * (lq + 1 + lt - msis_bits),
             2 * lq - log_chal]
        log_x = max(x) + math.log2(sum(2 ** (v - max(x)) for v in x))
        worst['T1'] = max(worst['T1'], lq + lt - mlwe_bits - target)
        worst['T2'] = max(worst['T2'], -row.log_eta_inv - target)
        worst['T3'] = max(worst['T3'], (log_x - log_delta) / beta - target)
        worst['T4'] = max(worst['T4'], record['log2_collision'] - target)
    return worst


def log2_total(row, record, mlwe_bits, msis_bits):
    """with_loss: max over t of log2(Adv(t) / (t 2^-kappa)), with every term of the theorem.

    The four modelled terms plus the seed terms
    [C(N(N-1), 2) + N(N-1) Q_Hmask(t)] 2^-seed_bits. Each summand is log-convex in
    log t on both pieces, so the endpoints suffice as in bound_terms.
    """
    kappa, lq_max = row.kappa, row.log_Q_H
    log_chal = record['log2_chal_set_size']
    log_delta = float(record['log2_delta'])
    beta = record['alpha'] / (record['alpha'] - 1)
    seeds = row.N * (row.N - 1)
    log_pairs = math.log2(seeds * (seeds - 1) / 2)
    worst = -math.inf
    for lt in sorted({0, min(lq_max, kappa), kappa}):
        lq = min(lt, lq_max)
        x = [lt - mlwe_bits + _log2_one_plus(lq), lq + 0.5 * (lq + 1 + lt - msis_bits), 2 * lq - log_chal]
        log_x = max(x) + math.log2(sum(2 ** (v - max(x)) for v in x))
        terms = [lq + lt - mlwe_bits, -row.log_eta_inv, (log_x - log_delta) / beta, record['log2_collision'],
                 log_pairs - row.seed_bits, math.log2(seeds) + lq - row.seed_bits]
        top = max(terms)
        worst = max(worst, top + math.log2(sum(2 ** (v - top) for v in terms)) - (lt - kappa))
    return worst
