"""Configuration validation, rounding and codec sizes, and the parameter record.

Configuration keys and record keys use the write-up's notation; see the symbol
table in docs/bounds.md.
"""
from dataclasses import dataclass
from decimal import Decimal as Dec, localcontext

from bounds import (KAPPA, QUERY_FACTOR, WIDTH_POLICIES, ResponseBounds, ceil_sqrt, chal_set_size,
                    full_loss_targets, log2, noise_bounds, product_widths, rounded_collision_log2)

PROOF_MODELS = ('ordinary_msis_fork_v1', 'no_loss_v1')
# Attack names as the pinned lattice-estimator spells them; 'sis' is the MSIS attack.
ATTACKS = ('usvp', 'bdd', 'bdd_hybrid', 'bdd_mitm_hybrid', 'dual', 'dual_hybrid', 'arora-gb', 'bkw', 'sis')
REQUIRED_FIELDS = (
    'name', 'd', 'n', 'm', 'q', 'gamma_c', 'nu_1', 'nu_2', 'log_Q_Hb', 'log_Q_2', 'log_Q_1', 'N',
    'policy', 'alpha', 'log_eta_inv', 'proof_model', 'secret_distribution', 'error_distribution',
    'width_convention', 'challenge_rule', 'study_version', 'requirements', 'attack_policy',
)
OPTIONAL_FIELDS = ('nonce_policy', 's_0', 's_1', 'search_ranges')
REQUIRED_TARGETS = ('security_bits', 'correctness_bits', 'collision_bits', 'chal_entropy_bits')
SIZE_LIMITS = ('lossless_signature', 'contribution_bytes', 'pk_seeded_bytes', 'pk_explicit_bytes')


def _is_positive_int(value):
    return type(value) is int and value > 0


def _is_power_of_two(value):
    return (value & (value - 1)) == 0


def validate_config(cfg):
    """Reject configurations outside the supported model, with a specific reason."""
    missing = [field for field in REQUIRED_FIELDS if field not in cfg]
    if missing:
        raise ValueError(f'Missing fields: {", ".join(missing)}')
    unknown = sorted(set(cfg) - set(REQUIRED_FIELDS) - set(OPTIONAL_FIELDS))
    if unknown:
        raise ValueError(f'Unknown fields: {", ".join(unknown)} (see the symbol table in docs/bounds.md)')
    for field in ('d', 'n', 'm', 'q', 'gamma_c', 'N', 'alpha'):
        if not _is_positive_int(cfg[field]):
            raise ValueError(f'{field} must be a positive integer')
    if not _is_power_of_two(cfg['d']):
        raise ValueError('d must be a power of two')
    if not 1 <= cfg['gamma_c'] <= cfg['d']:
        raise ValueError('gamma_c must lie between 1 and d')
    if cfg['q'] % 2 == 0 or cfg['q'] >= 2 ** 64:
        raise ValueError('q must be odd and below 2^64')
    if cfg['alpha'] < 2:
        raise ValueError('The Renyi order alpha must be at least two')
    if not _is_power_of_two(cfg['N']):
        raise ValueError('This model requires N to be a power of two')
    if cfg['policy'] not in WIDTH_POLICIES:
        raise ValueError(f'policy must be one of {WIDTH_POLICIES}')
    for field in ('nu_1', 'nu_2', 'log_Q_Hb', 'log_Q_2', 'log_Q_1', 'log_eta_inv'):
        if type(cfg[field]) is not int or cfg[field] < 0:
            raise ValueError(f'{field} must be a nonnegative integer')
    if max(cfg['nu_1'], cfg['nu_2']) >= cfg['q'].bit_length() - 1:
        raise ValueError('nu_1 and nu_2 must leave a rounded modulus of at least 2')
    if cfg['log_Q_1'] < 1:
        raise ValueError('The collision bound needs at least two first-round queries (log_Q_1 >= 1)')
    if cfg['proof_model'] not in PROOF_MODELS:
        raise ValueError(f'proof_model must be one of {PROOF_MODELS}')
    if cfg['secret_distribution'] != 'CBD2' or cfg['error_distribution'] != 'CBD2':
        raise ValueError('The security derivation supports CBD2 only; Gaussian studies are comparisons')
    if cfg['width_convention'] != 'standard_deviation':
        raise ValueError('Widths must use the standard-deviation convention')
    if cfg['challenge_rule'] != 'full_fixed_weight':
        raise ValueError('Only the full fixed-weight challenge set of the write-up is supported')
    if cfg['log_eta_inv'] != 160:
        raise ValueError('This version keeps the audited cutoff eta = 2^-160')
    if not isinstance(cfg['study_version'], str):
        raise ValueError('study_version must be a string')
    nonce_policy = cfg.get('nonce_policy', 'derived')
    if nonce_policy not in ('derived', 'fixed'):
        raise ValueError("nonce_policy must be 'derived' or 'fixed'")
    if nonce_policy == 'fixed':
        for field in ('s_0', 's_1'):
            if not _is_positive_int(cfg.get(field)):
                raise ValueError(f'A fixed nonce policy needs a positive integer {field}')
    elif 's_0' in cfg or 's_1' in cfg:
        raise ValueError("s_0 and s_1 are only read when nonce_policy is 'fixed'")
    policy = cfg['attack_policy']
    attacks = policy.get('attacks') if isinstance(policy, dict) else None
    if (not isinstance(attacks, list) or len(attacks) != len(set(attacks)) or set(attacks) - set(ATTACKS)
            or 'sis' not in attacks or len(attacks) < 2):
        raise ValueError('attack_policy.attacks must list distinct supported attacks, including sis and an MLWE attack')
    if not _is_positive_int(policy.get('timeout')):
        raise ValueError('attack_policy.timeout must be a positive integer')
    requirements = cfg['requirements']
    for field in REQUIRED_TARGETS:
        if not _is_positive_int(requirements.get(field)):
            raise ValueError(f'requirements.{field} must be a positive integer')
    for field in SIZE_LIMITS:
        limit = requirements.get(field + '_max')
        if limit is not None and not _is_positive_int(limit):
            raise ValueError(f'requirements.{field}_max must be a positive integer')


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


@dataclass(frozen=True)
class Encoding:
    q_nu1: int
    q_nu2: int
    E_1: int           # first-round rounding error per coefficient, 2^nu_1 / 2
    E_2: int           # second-round rounding error per coefficient, 2^nu_2 / 2
    R_inf: int         # l-infinity rounding error of z_0
    R_2: int           # l2 rounding error of z_0
    beta_z: int        # ||(z_0_hat, z_1)||_2, including both rounding errors
    C0_hat: int        # ||(z_0_hat, z_1)||_inf, including both rounding errors
    beta_fork: Dec     # ordinary-fork extraction radius (old model)
    b_0: int           # coefficient bits for z_1
    b_1: int           # coefficient bits for z_2
    beta_h: int        # ||h||_inf
    b_h: int           # coefficient bits for h
    q_defect: int      # 2^nu_2 q_nu2 - q
    K_h: int           # ||h||_1
    codec_z1: dict
    codec_z2: dict
    codec_h: dict
    chal_bits: int
    chal_bytes: int
    q_bits: int
    q_nu1_bits: int
    round1_bytes: int
    round2_bytes: int

    @property
    def lossless_signature(self):
        return self.chal_bytes + self.codec_z1['bytes'] + self.codec_z2['bytes'] + self.codec_h['bytes']

    @property
    def contribution_bytes(self):
        return self.round1_bytes + self.round2_bytes


def encode(d, n, m, q, gamma_c, N, nu_1, nu_2, response, chal_size):
    """Rounding moduli and errors, hint bounds, the fork radius, and codec sizes.

    Source: archived research/full-loss-2026-10-14/audit_parameters.py (delta1 through Kh).
    """
    two_nu1, two_nu2 = 2 ** nu_1, 2 ** nu_2
    q_nu1 = (q + two_nu1 // 2) // two_nu1
    q_nu2 = (q + two_nu2 // 2) // two_nu2
    E_1, E_2 = two_nu1 // 2, two_nu2 // 2
    # Each of at most N signers rounds its commitment once; the sum is rounded once more.
    R_inf = N * E_1 + E_2
    R_2 = ceil_sqrt(d * n * R_inf ** 2)
    beta_z = response.beta_z_pre + R_2
    C0_hat = response.C0 + R_inf
    beta_fork = 2 * (Dec(beta_z) ** 2 + Dec(response.beta_z_prime) ** 2 + gamma_c).sqrt()
    b_0, b_1 = (2 * response.C0).bit_length(), (2 * response.C1).bit_length()
    beta_h = min(q_nu2 // 2, (response.C0 + N * E_1 + two_nu2 - 1) // two_nu2 + 1)
    b_h = (2 * beta_h).bit_length()
    q_defect = two_nu2 * q_nu2 - q
    K_h = min(d * n * beta_h,
              (ceil_sqrt(d * n * response.beta_z_pre ** 2) + d * n * (N * E_1 + q_defect + two_nu2 - 1)) // two_nu2)
    codec_z1 = rice_or_fixed(d * m, ceil_sqrt(d * m * response.beta_z_pre ** 2), b_0)
    codec_z2 = rice_or_fixed(d, ceil_sqrt(d * response.beta_z_prime ** 2), b_1)
    codec_h = rice_or_fixed(d * n, K_h, b_h)
    chal_bits = (chal_size - 1).bit_length()
    q_bits = (q - 1).bit_length()
    q_nu1_bits = (q_nu1 - 1).bit_length()
    return Encoding(
        q_nu1=q_nu1, q_nu2=q_nu2, E_1=E_1, E_2=E_2, R_inf=R_inf, R_2=R_2,
        beta_z=beta_z, C0_hat=C0_hat, beta_fork=beta_fork, b_0=b_0, b_1=b_1,
        beta_h=beta_h, b_h=b_h, q_defect=q_defect, K_h=K_h,
        codec_z1=codec_z1, codec_z2=codec_z2, codec_h=codec_h,
        chal_bits=chal_bits, chal_bytes=(chal_bits + 7) // 8, q_bits=q_bits, q_nu1_bits=q_nu1_bits,
        round1_bytes=(d * n * q_nu1_bits + 7) // 8, round2_bytes=(d * (m + 1) * q_bits + 7) // 8,
    )


def parameter_record(cfg, noise, enc, targets):
    """Name every derived quantity; the verifier and reports read this record."""
    d, n, m, q, gamma_c, N = (cfg[key] for key in ('d', 'n', 'm', 'q', 'gamma_c', 'N'))
    response = noise.response
    return dict(
        name=cfg['name'],
        d=d,
        n=n,
        m=m,
        q=q,
        q_bits=enc.q_bits,
        q_prime_defect=2 ** enc.q_bits - q,
        gamma_c=gamma_c,
        chal_set_size=chal_set_size(d, gamma_c),
        log_chal_set_size=noise.log_chal_set_size,
        chal_bits=enc.chal_bits,
        chal_bytes=enc.chal_bytes,
        log_Q_Hb=cfg['log_Q_Hb'],
        log_Q_Hc=cfg['log_Q_Hb'],
        log_Q_2=cfg['log_Q_2'],
        log_Q_1=cfg['log_Q_1'],
        N=N,
        T_range=[2, N],
        policy=cfg['policy'],
        secret_distribution='CBD(2)',
        kappa=KAPPA,
        log_eta=-cfg['log_eta_inv'],
        log_eps_smooth=log2(noise.eps_smooth),
        alpha=cfg['alpha'],
        B_c=noise.B_c_sq.sqrt(),
        t=noise.t,
        v=noise.v,
        s_0=noise.s_0,
        s_1=noise.s_1,
        eta_eps_0=noise.eta_eps_0,
        eta_eps_1=noise.eta_eps_1,
        rho=noise.rho,
        rho_max=noise.rho_max,
        D_alpha_sm=noise.D_alpha_sm,
        D_alpha=noise.D_alpha,
        beta_z_pre=response.beta_z_pre,
        beta_z_prime=response.beta_z_prime,
        C0=response.C0,
        C1=response.C1,
        nu_1=cfg['nu_1'],
        nu_2=cfg['nu_2'],
        nu_t=0,
        q_nu1=enc.q_nu1,
        q_nu2=enc.q_nu2,
        E_1=enc.E_1,
        E_2=enc.E_2,
        R_inf=enc.R_inf,
        R_2=enc.R_2,
        beta_z=enc.beta_z,
        C0_hat=enc.C0_hat,
        beta_fork=enc.beta_fork,
        beta_fork_over_q=enc.beta_fork / q,
        D=d * (n + m),
        msis_rows=d * n,
        msis_cols=d * (n + m + 2),
        mlwe_secret_dim=d * m,
        mlwe_samples=d * n,
        beta_h=enc.beta_h,
        b_h=enc.b_h,
        b_0=enc.b_0,
        b_1=enc.b_1,
        codec_z1=enc.codec_z1,
        codec_z2=enc.codec_z2,
        codec_h=enc.codec_h,
        fixed_signature=enc.chal_bytes + (d * n * enc.b_h + d * m * enc.b_0 + d * enc.b_1 + 7) // 8,
        lossless_signature=enc.lossless_signature,
        round1_bytes=enc.round1_bytes,
        round2_bytes=enc.round2_bytes,
        contribution_bytes=enc.contribution_bytes,
        # A seeded public key stores the kappa-bit seed of A and t.
        pk_seeded_bytes=KAPPA // 8 + (d * n * enc.q_bits + 7) // 8,
        pk_explicit_bytes=(d * n * (m + 1) * enc.q_bits + 7) // 8,
        log_mask_error=targets.log_mask_error,
        log_repeat_error=targets.log_repeat_error,
        log_expand_error=targets.log_expand_error,
        log_eps_pre=targets.log_eps_pre,
        query_factor=QUERY_FACTOR,
        x_star=targets.x_star,
        P_star=targets.P_star,
        required_mlwe_bits=targets.required_mlwe_bits,
        required_msis_bits=targets.required_msis_bits,
        required_log_chal_set_size=targets.required_log_chal_set_size,
    )


def derive_parameters(cfg):
    """Validate a configuration and derive its full parameter record at 120 digits."""
    validate_config(cfg)
    requirements = cfg['requirements']
    with localcontext() as context:
        context.prec = 120
        noise = noise_bounds(cfg)
        enc = encode(cfg['d'], cfg['n'], cfg['m'], cfg['q'], cfg['gamma_c'], cfg['N'], cfg['nu_1'], cfg['nu_2'],
                     noise.response, chal_set_size(cfg['d'], cfg['gamma_c']))
        targets = full_loss_targets(cfg, noise, requirements['security_bits'])
        record = parameter_record(cfg, noise, enc, targets)
        if cfg['proof_model'] == 'no_loss_v1':
            # Without reduction losses, raw attack costs and the challenge entropy
            # are compared directly with the targets.
            record['required_mlwe_bits'] = Dec(requirements['security_bits'])
            record['required_msis_bits'] = Dec(requirements['security_bits'])
            record['required_log_chal_set_size'] = Dec(requirements['chal_entropy_bits'])
        record['proof_model'] = cfg['proof_model']
        return record


def derive_product_variant(base, law, tail_method, secret_sd, nu_1, nu_2):
    """Recompute one saved product-tail tuple with the shared encoder.

    `base` is an archived parameter record renamed to write-up keys. This is a
    fixed-radius distribution comparison, not a security certificate.
    """
    with localcontext() as context:
        context.prec = 100
        widths = product_widths(base, law, tail_method, Dec(secret_sd))
        d, n, m, q, gamma_c, N = (int(base[key]) for key in ('d', 'n', 'm', 'q', 'gamma_c', 'N'))
        response = ResponseBounds(widths['beta_z_pre'], widths['beta_z_prime'], widths['C0'], widths['C1'])
        enc = encode(d, n, m, q, gamma_c, N, nu_1, nu_2, response, chal_set_size(d, gamma_c))
        result = dict(
            widths,
            nu_1=nu_1,
            nu_2=nu_2,
            beta_fork=enc.beta_fork,
            beta_z=enc.beta_z,
            C0_hat=enc.C0_hat,
            lossless_signature=enc.lossless_signature,
            contribution_bytes=enc.contribution_bytes,
            d=d,
            n=n,
            q=q,
        )
        # The saved study kept the old extraction radius as a cap.
        old_radius_sq = 4 * (int(base['beta_z']) ** 2 + int(base['beta_z_prime']) ** 2 + gamma_c)
        result['radius_preserved'] = enc.beta_fork ** 2 <= Dec(old_radius_sq) * (1 + Dec('1e-95'))
        result['no_wrap'] = 2 * max(enc.C0_hat, widths['C0'], widths['C1']) < q
        log_queries = int(base.get('log_Q_1', base['log_Q_Hb']))
        result['collision_log2'] = rounded_collision_log2(result, log_queries)
        return result
