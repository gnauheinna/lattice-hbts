"""Bound formulas for the HBTS parameter study.

Every function here is pure arithmetic: no file access and no estimator calls.
Symbols follow the write-up (lattice-hbts/main.tex); docs/bounds.md maps each
symbol to its Python name and names the archived script each formula comes
from. Quantities that exist only in the October full-loss fork model use the
symbols of its report, estimation/research/full-loss-2026-10-14/build_report.py.

Widths are standard deviations s_0 and s_1. The write-up's Gaussian widths are
sigma_r = sqrt(2 pi) s_0 and sigma_r' = sqrt(2 pi) s_1.
"""
import math
from dataclasses import dataclass
from decimal import Decimal as Dec, ROUND_CEILING, localcontext

PI = Dec('3.1415926535897932384626433832795028841971693993751058209749445923078164062862089986280348253421170679821480865132823')
with localcontext() as _context:
    _context.prec = 120
    LN2 = Dec(2).ln()

# Security parameter kappa: pairwise seeds and the seed of A have kappa bits,
# and the mask and expansion errors are counted against 2^-kappa.
KAPPA = 256
# Each derived width is WIDTH_SLACK times its lower bound, rounded up.
WIDTH_SLACK = Dec('1.001')
# Correctness: the total failure 2^-128 is split over two l2 events and two
# l-infinity events (beta_z_pre, beta_z', C0, C1), each at most 2^-130.
CORRECTNESS_EVENTS = 4
CORRECTNESS_TAIL_BITS = 130
# The MSIS radius must stay below MSIS_RADIUS_MARGIN * q (archived audit check).
MSIS_RADIUS_MARGIN = Dec('0.9')
# The fork model's rate bound has five terms. Each is allocated
# 2^-(security_bits + 3), so their sum stays below 2^-security_bits (5 < 2^3).
# At 128 bits this is the archived 131-bit allocation.
FORK_TERMS = 5
FORK_TERM_EXTRA_BITS = math.ceil(math.log2(FORK_TERMS))
# Reduction runtimes t_L <= 2^32 T and t_S <= 2^33 T (old report, eq. (2)).
RUNTIME_ALLOWANCE_MLWE_BITS = 32
RUNTIME_ALLOWANCE_MSIS_BITS = 33
# Each inclusive query count is at most 3T, so g_0 = log2(3).
QUERY_FACTOR = 3
# Width policies (old report, section 3). With w = n + m the allocation
#   s_0^2 >= F^2 B_c^2 (w+1)/w  and  s_1^2 >= F^2 gamma_c (w+1)
# gives v = B_c^2/s_0^2 + gamma_c/s_1^2 <= 1/F^2, where F^2 = 2 Q_2 + 2.
#   r2:      order 2, d_2 = 1/2; then rho = Q_2 v/(2 ln 2) < 1/(4 ln 2).
#   factor2: order 257, d_257 = (ln 2)/4; F^2 also carries 257/ln 2, so
#            rho < 1/1028, a factor-two comparison for events of probability
#            at least 2^-128.
WIDTH_POLICIES = ('r2', 'factor2')


def ceil(x):
    """Smallest integer at least x; exact for Decimal input."""
    return int(Dec(x).to_integral_value(rounding=ROUND_CEILING))


def ceil_sqrt(x):
    """Smallest integer r with r * r >= x, for an integer x >= 0."""
    root = math.isqrt(x)
    return root + (root * root < x)


def log2(x):
    return Dec(x).ln() / LN2


def chal_set_size(d, gamma_c):
    """|ChalSet| for ChalSet = {c in R : ||c||_inf = 1, ||c||_1 = gamma_c}."""
    return 2 ** gamma_c * math.comb(d, gamma_c)


@dataclass(frozen=True)
class ResponseBounds:
    """Tail bounds on the summed response, before any rounding error."""
    beta_z_pre: int    # ||(z_0, z_1)||_2
    beta_z_prime: int  # ||z_2||_2
    C0: int            # ||(z_0, z_1)||_inf
    C1: int            # ||z_2||_inf


def response_bounds(D, d, N, s_0, s_1, shift_l2, shift_linf, tail):
    """Norm and coefficient bounds on the sum of N signers' responses.

    Each block is a sum of N Gaussian nonces plus the shift c*s. The l2 bound
    is the Laurent-Massart chi-square tail; the l-infinity bound is a union
    bound over the 2*dim signed coordinates. Each bound fails with probability
    at most exp(-tail).
    """
    def l2_factor(dim):
        size = Dec(dim)
        return (size + 2 * (size * tail).sqrt() + 2 * tail).sqrt()

    N = Dec(N)
    beta_z_pre = ceil(N.sqrt() * s_0 * l2_factor(D) + shift_l2)
    beta_z_prime = ceil(N.sqrt() * s_1 * l2_factor(d))
    C0 = ceil(shift_linf + s_0 * (2 * N * (Dec(2 * D).ln() + tail)).sqrt())
    C1 = ceil(s_1 * (2 * N * (Dec(2 * d).ln() + tail)).sqrt())
    return ResponseBounds(beta_z_pre, beta_z_prime, C0, C1)


@dataclass(frozen=True)
class NoiseBounds:
    log_chal_set_size: Dec  # log2 |ChalSet|
    t: Dec                  # ln(Q_Hb |ChalSet| / eta)
    B_c_sq: Dec             # B_c^2, the maximum-shift bound squared
    eps_smooth: Dec         # epsilon in the smoothing term of D_alpha
    eta_eps_0: Dec          # smoothing floor for s_0
    eta_eps_1: Dec          # smoothing floor for s_1
    F: Dec                  # width factor of the policy
    s_0: int
    s_1: int
    v: Dec                  # B_c^2/s_0^2 + gamma_c/s_1^2
    D_alpha_sm: Dec         # smoothing term of D_alpha, in nats (s_sm = D_alpha_sm / ln 2)
    rho: Dec                # Q_2 v / (2 ln 2)
    rho_max: Dec
    D_alpha: Dec            # alpha Q_2 v / 2 + D_alpha_sm
    response: ResponseBounds


def noise_bounds(cfg):
    """Shift bound, nonce widths, Renyi loss and response bounds of one set.

    Source: archived research/full-loss-2026-10-14/audit_parameters.py, derive().
    """
    d, n, m, q, gamma_c = (cfg[key] for key in ('d', 'n', 'm', 'q', 'gamma_c'))
    log_Q_Hb, log_Q_2, N = cfg['log_Q_Hb'], cfg['log_Q_2'], cfg['N']
    log_eta_inv = cfg['log_eta_inv']
    Q_2 = 2 ** log_Q_2
    w = n + m
    D = d * w
    log_chal = log2(chal_set_size(d, gamma_c))
    # The union is over every fixed challenge.
    t = (Dec(log_Q_Hb) + log_chal + log_eta_inv) * LN2
    # concrete-parameters.tex, with the operator-norm bound kappa_c = gamma_c:
    # B_c^2 = 2(D gamma_c + 2 gamma_c sqrt(D gamma_c t) + 2 gamma_c^2 t).
    B_c_sq = 2 * (Dec(D * gamma_c) + 2 * gamma_c * (Dec(D * gamma_c) * t).sqrt() + Dec(2 * gamma_c * gamma_c) * t)
    # Whitened-kernel smoothing floors with epsilon_0 = eps/3, where
    # eps = 2^-(log_eta_inv + log Q_2 + log N) (archived research/calculate.py).
    log_N = int(math.log2(N))
    eps_smooth = Dec(2) ** (-log_eta_inv - log_Q_2 - log_N)
    ln_inv_eps0 = (log_eta_inv + log_Q_2 + log_N) * LN2 + Dec(3).ln()
    eta_eps_0 = (8 * Dec(2).sqrt() / PI * (Dec(q).ln() * Dec(n) / w).exp()
                 * (Dec(d) * (Dec(4 * w * d).ln() + ln_inv_eps0)).sqrt())
    eta_eps_1 = Dec(2).sqrt() / PI * (Dec(4 * d).ln() + ln_inv_eps0).sqrt()
    F = Dec(2 * Q_2 + 2).sqrt()
    if cfg['policy'] == 'factor2':
        F *= (Dec(257) / LN2).sqrt()
    if cfg.get('nonce_policy') == 'fixed':
        s_0, s_1 = cfg['s_0'], cfg['s_1']
    else:
        s_0 = ceil(WIDTH_SLACK * max(F * B_c_sq.sqrt() * (Dec(w + 1) / w).sqrt(), eta_eps_0))
        s_1 = ceil(WIDTH_SLACK * max(F * Dec(gamma_c * (w + 1)).sqrt(), eta_eps_1))
    # This comparison includes all Q_2 responses and all later revelations.
    v = B_c_sq / Dec(s_0) ** 2 + Dec(gamma_c) / Dec(s_1) ** 2
    D_alpha_sm = 12 * Dec(N) * Q_2 * ((1 + eps_smooth) / (1 - eps_smooth)).ln()
    rho = Dec(Q_2) * v / (2 * LN2)
    rho_max = 1 / (4 * LN2) if cfg['policy'] == 'r2' else Dec(1) / 1028
    D_alpha = Dec(cfg['alpha']) * Dec(Q_2) * v / 2 + D_alpha_sm
    # Shift c*s for a CBD2 secret: ||c s||_2 <= kappa_c ||s||_2 <= 2 gamma_c sqrt(D)
    # and ||c s||_inf <= ||c||_1 ||s||_inf = 2 gamma_c.
    response = response_bounds(D, d, N, s_0, s_1, Dec(2 * gamma_c) * Dec(D).sqrt(), Dec(2 * gamma_c),
                               Dec(CORRECTNESS_TAIL_BITS) * LN2)
    return NoiseBounds(log_chal, t, B_c_sq, eps_smooth, eta_eps_0, eta_eps_1, F, s_0, s_1, v,
                       D_alpha_sm, rho, rho_max, D_alpha, response)


@dataclass(frozen=True)
class FullLossTargets:
    log_mask_error: Dec
    log_repeat_error: Dec
    log_expand_error: Dec
    log_eps_pre: Dec
    x_star: Dec                     # log2 of the peak runtime, b - g_0
    P_star: Dec                     # penalty P_* of the old report
    required_log_chal_set_size: Dec
    required_mlwe_bits: Dec         # kappa_L of the old report
    required_msis_bits: Dec         # kappa_S of the old report


def full_loss_targets(cfg, noise, security_bits):
    """Pre-comparison errors and required exponents of the old fork model.

    Source: archived audit_parameters.py. With T_b = security_bits + 3 the
    per-term target (131 at 128 bits), the old report's eq. (3) reads
        log2 |ChalSet| >= T_b + b + g_0 + P_*,
        kappa_L >= T_b + b + P_* + 33,
        kappa_S >= 2 (T_b + b + P_*) + g_0 + 33.
    """
    d, n, q, N, nu_1 = (cfg[key] for key in ('d', 'n', 'q', 'N', 'nu_1'))
    b = cfg['log_Q_Hb']
    Q_Hb = 2 ** b
    eps = noise.eps_smooth
    term_bits = security_bits + FORK_TERM_EXTRA_BITS
    # The pre-comparison error collects the witness-tail event (eta), the bad
    # matrix event, the mask-seed events, repeated commitments, and seed expansion.
    seed_pairs = N * (N - 1)
    mask = Dec(2) * (Dec(seed_pairs * (seed_pairs - 1) // 2) + Dec(seed_pairs) * Q_Hb) / Dec(2) ** KAPPA
    repeat_log = log2((1 + eps) / (1 - eps)) + Dec(2 * b - 1) + Dec(d * n) * (Dec(nu_1) - log2(q))
    expand = Dec(Q_Hb) / Dec(2) ** KAPPA
    eps_pre = Dec(2) ** (-cfg['log_eta_inv']) + Dec(2) ** (1 - d) + mask + expand + Dec(2) ** repeat_log
    j = cfg['alpha'] - 1
    g_0 = log2(QUERY_FACTOR)
    x_star = Dec(b) - g_0
    P_star = (Dec(term_bits) - x_star) / j + noise.rho_max * (j + 1) + noise.D_alpha_sm / LN2
    required_log_chal = Dec(term_bits + b) + g_0 + P_star
    # The extra bit bounds log2(1 + Q_Hb) for the two MLWE terms L_pk + Q_Hb L_target.
    required_mlwe = Dec(term_bits + b + RUNTIME_ALLOWANCE_MLWE_BITS + 1) + P_star
    required_msis = 2 * (Dec(term_bits + b) + P_star) + g_0 + RUNTIME_ALLOWANCE_MSIS_BITS
    return FullLossTargets(log2(mask), repeat_log, log2(expand), log2(eps_pre), x_star, P_star,
                           required_log_chal, required_mlwe, required_msis)


def fork_term_logs(params, mlwe_bits, msis_bits):
    """log2 of the five rate terms of the p_full bound at their maxima over T.

    The terms (concrete-parameters.tex) are eps_pre, Q_Hb L_msg,
    L_pk + Q_Hb L_target, Q_Hb Q_Hc / |ChalSet| and Q_Hb sqrt(Q_Hc S).
    Each of the three powered terms has its rate maximum at T = 2^b/3.
    Pre-errors peak at T = 1; programming peaks once Q_Hb reaches its cap.
    Source: archived research/full-loss-2026-10-14/verify_parameters.py.
    The attack costs are conditional inputs of the cost model, not hardness proofs.
    """
    b = Dec(params['log_Q_Hb'])
    x = b - log2(QUERY_FACTOR)
    alpha = Dec(params['alpha'])
    exponent = (alpha - 1) / alpha
    divergence = alpha * Dec(params['rho_max']) + Dec(params['D_alpha_sm']) / LN2
    L, S = Dec(str(mlwe_bits)), Dec(str(msis_bits))
    return dict(
        eps_pre=Dec(params['log_eps_pre']),
        msg_mlwe=b + RUNTIME_ALLOWANCE_MLWE_BITS - L,
        pk_target_mlwe=exponent * (divergence + 1 + b + RUNTIME_ALLOWANCE_MLWE_BITS + x - L) - x,
        chal_guess=exponent * (divergence + 2 * b - Dec(params['log_chal_set_size'])) - x,
        msis_fork=exponent * (divergence + b + (b + RUNTIME_ALLOWANCE_MSIS_BITS + x - S) / 2) - x,
    )


def rounded_collision_log2(params, log_queries):
    """log2 bound on a collision between two rounded first-round commitments.

    Source: archived research/nonce-collision-revision-2026-11-04/check_rounded.py.
    A rounded value has at most 2^nu_1 + max(0, q - q_nu1 2^nu_1) preimages,
    so each coordinate takes any one rounded value with probability at most
    preimages * (1/sigma_r + 1/q), where sigma_r = sqrt(2 pi) s_0.
    """
    q, d, n, nu_1 = (int(params[key]) for key in ('q', 'd', 'n', 'nu_1'))
    two_nu = 2 ** nu_1
    q_nu1 = (q + two_nu // 2) // two_nu
    preimages = two_nu + max(0, q - q_nu1 * two_nu)
    sigma_r = (2 * PI).sqrt() * Dec(params['s_0'])
    atom = min(Dec(1), Dec(preimages) * (1 / sigma_r + 1 / Dec(q)))
    queries = 2 ** log_queries
    return log2(queries * (queries - 1) // 2) + d * n * log2(atom)


def combined_comparison(record, family):
    """Fixed-layout comparison of the old and new shift bounds.

    Source: archived research/combined-gains-2026-11-04/calculate.py. All
    challenges use the full signed fixed-weight set, and the key width is the
    manuscript Gaussian width sigma_sk = 8. The result compares proof bounds and
    approximate main-block sizes; it is not a security or dimension search.
    """
    d, n, m, gamma_c = (int(record[key]) for key in ('d', 'n', 'm', 'gamma_c'))
    w = n + m
    q = int(record['q'])
    log_Q_Hc = record.get('log_Q_Hc')
    size = 2 ** gamma_c * math.comb(d, gamma_c)
    log_chal = log2(Dec(size)) if log_Q_Hc is None else Dec(log_Q_Hc)
    t = (Dec(record['log_Q_Hb']) + log_chal + 160) * LN2
    sigma_sk = Dec(8)
    B_c_sq_old = 4 * Dec(gamma_c) ** 2 * sigma_sk ** 2 * d * w
    B_c_sq_new = sigma_sk ** 2 * gamma_c / PI * (d * w + 2 * (Dec(d * w * gamma_c) * t).sqrt() + 2 * gamma_c * t)
    ratio = (B_c_sq_old / B_c_sq_new).sqrt()
    # Reuse only the selected local flooding budget, not its old security claim.
    # The historical scripts use standard-deviation widths; V uses the manuscript
    # width, which is sqrt(2 pi) times that width.
    variance_budget = 2 * LN2 * Dec(record['rho_max']) / Dec(2) ** int(record['log_Q_2'])
    V = variance_budget / (2 * PI)
    allocation = Dec(w + 1) / (w * V)
    flood_old = (B_c_sq_old * allocation).sqrt()
    flood_new = (B_c_sq_new * allocation).sqrt()
    last_width = (Dec(gamma_c * (w + 1)) / V).sqrt()
    eps_smooth = Dec(2) ** (-256)
    smoothing_floor = (8 * Dec(2).sqrt() * (Dec(q).ln() * n / w).exp()
                       * (d * (2 * Dec(d * w) * (1 + 3 / eps_smooth)).ln() / PI).sqrt())
    before = max(flood_old, smoothing_floor)
    norm_only = max(flood_new, smoothing_floor)
    d_alpha = Dec(int(record['alpha'])) * PI * Dec(2) ** int(record['log_Q_2']) * V
    # An independent binary64 evaluation catches formula and transcription errors.
    x = gamma_c * float(t) / (d * w)
    float_ratio = math.sqrt(4 * math.pi * gamma_c / (1 + 2 * math.sqrt(x) + 2 * x))
    if abs(float(ratio) / float_ratio - 1) >= 1e-13:
        raise ArithmeticError('Comparison ratio check failed')
    for B_c_sq, flood in ((B_c_sq_old, flood_old), (B_c_sq_new, flood_new)):
        if abs(float(B_c_sq / flood ** 2 + Dec(gamma_c) / last_width ** 2) / float(V) - 1) >= 1e-13:
            raise ArithmeticError('Comparison energy check failed')
    return dict(
        family=family,
        name=record['name'],
        d=d,
        n=n,
        m=m,
        gamma_c=gamma_c,
        full_fixed_weight_set=True,
        q=q,
        log_Q_Hb=record['log_Q_Hb'],
        log_Q_Hc=log_Q_Hc,
        log_Q_2=record['log_Q_2'],
        union='all fixed challenges' if log_Q_Hc is None else 'independent challenge tape',
        sigma_sk=sigma_sk,
        eta=Dec(2) ** (-160),
        eps_smooth=eps_smooth,
        t=t,
        alpha=int(record['alpha']),
        d_alpha=d_alpha,
        B_c_old=B_c_sq_old.sqrt(),
        B_c_new=B_c_sq_new.sqrt(),
        norm_width_ratio=ratio,
        norm_bits_saved=log2(ratio),
        old_flood_log2=log2(flood_old),
        smoothing_floor_log2=log2(smoothing_floor),
        norm_only_log2=log2(norm_only),
        old_required_log2=log2(before),
        new_required_log2=log2(flood_new),
        last_width_log2=log2(last_width),
        combined_width_ratio=before / flood_new,
        combined_bits_saved=log2(before / flood_new),
        approximate_full_main_bytes_saved=Dec(d * w) / 8 * log2(before / flood_new),
        approximate_transmitted_main_bytes_saved=Dec(d * m) / 8 * log2(before / flood_new),
    )


def root_bound(D, gamma_c, kappa_c, t):
    """B_c^2 = 2 D gamma_c y, where y > 1 solves y - 1 - ln y = 2t/r, r = D gamma_c / kappa_c^2.

    Source: archived research/product-tail-2026-11-03/parameters/calculate_comparison.py.
    Bisection runs 360 steps; the root then gets an outward margin of 1e-85.
    """
    r = Dec(D * gamma_c) / kappa_c ** 2
    target = 2 * t / r
    lo, hi = Dec(1), Dec(2)
    while hi - 1 - hi.ln() < target:
        hi *= 2
    for _ in range(360):
        mid = (lo + hi) / 2
        if mid - 1 - mid.ln() < target:
            lo = mid
        else:
            hi = mid
    hi += Dec('1e-85')
    if hi - 1 - hi.ln() < target:
        raise ArithmeticError('Root upper bound failed')
    return 2 * Dec(D * gamma_c) * hi, hi


def product_widths(base, law, tail_method, secret_sd_proxy):
    """Widths and response bounds of one saved product-tail variant.

    Source: archived calculate_comparison.py, widths(). `base` is an archived
    parameter record, renamed to write-up keys. Its D_alpha omits the smoothing
    term, as in the archived study.
    """
    d, n, m, gamma_c = (int(base[key]) for key in ('d', 'n', 'm', 'gamma_c'))
    D = d * (n + m)
    # Archived reproduction only: the saved study used the operator-norm cap
    # kappa_c = 23 for no-loss A-C. Maintained parameter sets use kappa_c = gamma_c.
    kappa_c = Dec(base.get('kappa_c_archived', gamma_c))
    t = Dec(base['t'])
    if tail_method == 'root':
        B_c_sq, root_y = root_bound(D, gamma_c, kappa_c, t)
    else:
        B_c_sq = 2 * (Dec(D * gamma_c) + 2 * kappa_c * (Dec(D * gamma_c) * t).sqrt() + 2 * kappa_c ** 2 * t)
        root_y = None
    B_c_sq *= secret_sd_proxy ** 2
    target_v = Dec(base['target_v'])
    w = Dec(n + m)
    s_0 = ceil((B_c_sq * (w + 1) / (w * target_v)).sqrt())
    s_1 = ceil((Dec(gamma_c) * (w + 1) / target_v).sqrt())
    N = Dec(base['N'])
    # Four nonce events keep essentially the old budget. For a Gaussian secret,
    # each of two secret events gets 2^-256. Exactly:
    # 4 * 2^-130 * (1 - 2^-127) + 2 * 2^-256 = 2^-128.
    secret_epsilon = Dec(0) if law == 'CBD2' else Dec(2) ** (-256)
    nonce_epsilon = Dec(2) ** (-130) if law == 'CBD2' else Dec(2) ** (-130) * (1 - Dec(2) ** (-127))
    nonce_tail = -nonce_epsilon.ln()
    secret_tail = None if law == 'CBD2' else Dec(256) * LN2
    if law == 'CBD2':
        secret_l2 = 2 * Dec(D).sqrt()
        secret_linf = Dec(2)
    else:
        secret_l2 = secret_sd_proxy * (Dec(D) + 2 * (Dec(D) * secret_tail).sqrt() + 2 * secret_tail).sqrt()
        secret_linf = secret_sd_proxy * (2 * (Dec(2 * D).ln() + secret_tail)).sqrt()
    response = response_bounds(D, d, N, s_0, s_1, kappa_c * secret_l2, gamma_c * secret_linf, nonce_tail)
    v = B_c_sq / Dec(s_0) ** 2 + Dec(gamma_c) / Dec(s_1) ** 2
    return dict(
        s_0=s_0,
        s_1=s_1,
        B_c=B_c_sq.sqrt(),
        B_c_sq=B_c_sq,
        t=t,
        root_y=root_y,
        secret_law=law,
        secret_sd_proxy=secret_sd_proxy,
        sigma_sk=secret_sd_proxy * (2 * PI).sqrt(),
        tail_method=tail_method,
        target_v=target_v,
        v=v,
        alpha=base['alpha'],
        D_alpha=Dec(base['alpha']) * Dec(2) ** base['log_Q_2'] * v / 2,
        beta_z_pre=response.beta_z_pre,
        beta_z_prime=response.beta_z_prime,
        C0=response.C0,
        C1=response.C1,
        b_0=(2 * response.C0).bit_length(),
        b_1=(2 * response.C1).bit_length(),
        correctness_event_count=4 if law == 'CBD2' else 6,
        correctness_event_budgets=dict(
            nonce_count=4,
            nonce_tail_exponent=nonce_tail,
            nonce_probability=nonce_epsilon,
            secret_count=0 if law == 'CBD2' else 2,
            secret_tail_exponent=secret_tail,
            secret_probability=secret_epsilon,
        ),
    )
