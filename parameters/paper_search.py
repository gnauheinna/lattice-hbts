"""Search for the paper model: closed-form screening, then estimator confirmation.

Screening enumerates (alpha, secret width, n, m, q, nu_1, nu_2) for one row,
discards candidates that fail an arithmetic check or the closed-form MLWE/MSIS
approximations (paper_model.mlwe_meets, msis_radius_limit), and ranks the rest by
the selection cost. Confirmation re-derives each ranked candidate exactly and
runs the pinned estimator, cheapest candidate first, until one passes.
"""
import heapq
import itertools
import math

from bounds import chal_set_size
from paper_model import (CONTRIBUTION_WEIGHT, Row, bound_terms, derive, fast_rice, log2_total, min_gamma_c,
                         msis_radius_limit, mlwe_meets, ntt_prime_below, q_nu, required_bits, screen_candidate, widths)

SQRT_2PI = math.sqrt(2 * math.pi)


def rows_from_settings(settings):
    rows = []
    for profile, log_Q_H in settings['query_profiles'].items():
        for loss in settings['losses']:
            for scheme in settings['schemes']:
                for N in settings['N']:
                    rows.append(Row(scheme=scheme, loss=loss, profile=profile, log_Q_H=log_Q_H, N=N,
                                    kappa=settings['kappa'], d=settings['d'], log_Q_1=settings['log_Q_1'],
                                    log_Q_2=settings['log_Q_2'], correctness_bits=settings.get('correctness_bits', 128),
                                    kappa_cor=settings.get('kappa_cor', {}).get(scheme)))
    return rows


def _nu_choices(row, n, q, w, beta_z_max):
    """Rounding pairs to screen: every nu_1 within the radius budget, and the three largest feasible nu_2."""
    if row.scheme == 'lhbts':
        yield 0, 0
        return
    d, N = row.d, row.N
    sq = math.sqrt(d * n)
    allowance = beta_z_max - w.main
    nu_1 = 0
    while sq * N * (2 ** nu_1 - 1) < allowance and 2 ** nu_1 < q:
        rest = allowance / sq - N * (2 ** nu_1 - 1)
        if rest >= 0:
            top = min(int(math.log2(rest + 1)), (q - 1).bit_length() - 1)
            feasible = 0
            for nu_2 in range(top, -1, -1):
                beta_h = math.ceil((w.hint + N * (2 ** nu_1 - 1)) / 2 ** nu_2 * (1 + 1e-12)) + 1
                if q_nu(q, nu_2) >= 2 * beta_h + 3:
                    yield nu_1, nu_2
                    feasible += 1
                    if feasible == 3:
                        break
        nu_1 += 1


def _cost_lower_bound(row, n, m, q, gamma_c, w):
    """Selection cost of the candidate with no rounding error and one-bit hints (opt), else exact."""
    d = row.d
    q_bits = (q - 1).bit_length()
    chal_bytes = ((chal_set_size(d, gamma_c) - 1).bit_length() + 7) // 8

    def codec(count, bound):
        return fast_rice(count, math.ceil(math.sqrt(count) * bound), (2 * math.ceil(bound)).bit_length())['bytes']

    if row.scheme == 'lhbts':
        sig = chal_bytes + codec(d * (n + m + 1), w.beta_z_lhbts)
        comm = (d * n * q_bits + 7) // 8 + (d * (n + m + 1) * q_bits + 7) // 8
    else:
        sig = chal_bytes + codec(d * m, w.main) + codec(d, w.beta_z_prime) + (d * n + 7) // 8
        comm = (d * n + 7) // 8 + (d * (m + 1) * q_bits + 7) // 8
    return sig + CONTRIBUTION_WEIGHT * comm


def screen_row(row, space, keep=200):
    """The `keep` cheapest candidates that pass the arithmetic and approximate hardness checks."""
    d = row.d
    primes = {k: ntt_prime_below(k, d) for k in range(space['log_q'][0], space['log_q'][1] + 1)}
    n_lo, n_hi = space['n']
    m_lo, m_hi = space['m']
    best, counter, stats = [], itertools.count(), dict(widths=0, q_values=0, candidates=0)
    factor = 1 if row.loss == 'no_loss' else 2
    feasible = []
    for alpha in space['alpha']:
        try:
            feasible.append((alpha, min_gamma_c(d, required_bits(row, alpha)['log_chal'])))
        except ValueError:
            continue  # this alpha needs a larger challenge set than d allows; try the others
    if not feasible:
        min_gamma_c(d, max(required_bits(row, alpha)['log_chal'] for alpha in space['alpha']))
    for alpha, gamma_c in feasible:
        req = required_bits(row, alpha)
        for sd in space['secret_sd']:
            sigma_sk = sd * SQRT_2PI
            for n in range(n_lo, n_hi + 1):
                for m in range(m_lo, m_hi + 1):
                    w = widths(row, n, m, gamma_c, sigma_sk, alpha)
                    stats['widths'] += 1
                    beta_z_min = w.beta_z_lhbts if row.scheme == 'lhbts' else w.main
                    extra = 0 if row.scheme == 'lhbts' else w.beta_z_prime ** 2
                    radius_min = factor * math.sqrt(beta_z_min ** 2 + extra + gamma_c)
                    k_lo = max(space['log_q'][0], math.ceil(math.log2(radius_min)) + 1)
                    for k in range(k_lo, space['log_q'][1] + 1):
                        q = primes[k]
                        if not mlwe_meets(d, n, m, q, sd, req['mlwe']):
                            break  # a larger q only weakens MLWE
                        if len(best) == keep and _cost_lower_bound(row, n, m, q, gamma_c, w) > -best[0][0]:
                            break  # the bound grows with q
                        stats['q_values'] += 1
                        limit = min(msis_radius_limit(d, n, m, q, req['msis']), q)
                        if radius_min >= limit:
                            continue
                        beta_z_max = math.sqrt(max((limit / factor) ** 2 - extra - gamma_c, 0))
                        for nu_1, nu_2 in _nu_choices(row, n, q, w, beta_z_max):
                            cand = screen_candidate(row, n, m, q, gamma_c, sigma_sk, alpha, nu_1, nu_2, w, limit)
                            if cand is None:
                                continue
                            cand['secret_sd'] = sd
                            stats['candidates'] += 1
                            item = (-cand['selection_cost'], -cand['signature_bytes'], next(counter), cand)
                            if len(best) < keep:
                                heapq.heappush(best, item)
                            elif item > best[0]:
                                heapq.heapreplace(best, item)
    ranked = [item[3] for item in sorted(best, key=lambda item: (-item[0], -item[1], item[2]))]
    return ranked, stats


def evaluate(row, record, attacks):
    """Hardness from estimator results, the targets, and the pass/fail decision."""
    req = required_bits(row, record['alpha'])
    lwe = [r['bits'] for name, r in attacks.items() if not name.startswith('sis') and r.get('status') == 'returned']
    lwe_ok = all(r.get('status') == 'returned' for name, r in attacks.items() if not name.startswith('sis'))
    sis_name = 'sis' if row.loss == 'no_loss' else 'sis_fork'
    sis = attacks.get(sis_name, {})
    mlwe_bits = min(lwe) if lwe and lwe_ok else None
    msis_bits = sis.get('bits') if sis.get('status') == 'returned' else None
    out = dict(required=req, mlwe_bits=mlwe_bits, msis_bits=msis_bits, msis_attack=sis_name)
    if mlwe_bits is None or msis_bits is None:
        out.update(status='UNKNOWN', reason='an attack did not return a finite cost')
        return out
    terms = bound_terms(row, record, mlwe_bits, msis_bits)
    limit = 0.0 if row.loss == 'no_loss' else -2.0
    checks = dict(record['checks'])
    checks.update(
        mlwe_bits=mlwe_bits >= req['mlwe'],
        msis_bits=msis_bits >= req['msis'],
        chal_entropy=record['log2_chal_set_size'] >= req['log_chal'],
        collision=record['log2_collision'] <= req['collision'],
        **{f'term_{name}': value <= limit + 1e-9 for name, value in terms.items()},
    )
    if row.loss == 'with_loss':
        out['log2_total'] = log2_total(row, record, mlwe_bits, msis_bits)
        checks['total'] = out['log2_total'] <= 0
    out.update(terms=terms, term_limit=limit, checks=checks,
               status='PASS' if all(checks.values()) else 'FAIL',
               failed=[name for name, ok in checks.items() if not ok])
    return out


def confirm_row(row, ranked, estimate, screen_attacks, full_attacks, max_attempts):
    """Estimate the ranked candidates in order; the first that passes the full attack list wins."""
    attempts = []
    # Costs of instances the estimator found too weak: MLWE bits per instance, and (radius,
    # bits) pairs per MSIS matrix shape. The targets depend on alpha, so a candidate is
    # skipped only when a recorded cost is below its own target.
    weak_mlwe, weak_msis = {}, {}
    for cand in ranked:
        if len(attempts) >= max_attempts:
            break
        req = required_bits(row, cand['alpha'])
        lwe_key, sis_key = (cand['n'], cand['m'], cand['q'], cand['secret_sd']), (cand['n'], cand['m'], cand['q'])
        if weak_mlwe.get(lwe_key, math.inf) < req['mlwe'] or any(
                cand['radius'] >= radius and bits < req['msis'] for radius, bits in weak_msis.get(sis_key, ())):
            continue
        record = derive(row, cand)
        attempt = dict(candidate=cand, record=record)
        attempts.append(attempt)
        if not all(record['checks'].values()):
            attempt.update(status='FAIL', stage='exact arithmetic',
                           failed=[k for k, ok in record['checks'].items() if not ok])
            continue
        for stage, names in (('screen attacks', screen_attacks), ('full attacks', full_attacks)):
            attacks = estimate(record, names)
            result = evaluate(row, record, attacks)
            attempt.update(stage=stage, evaluation=result, attacks=attacks, status=result['status'])
            failed = result.get('failed', [])
            if 'mlwe_bits' in failed:
                weak_mlwe[lwe_key] = min(result['mlwe_bits'], weak_mlwe.get(lwe_key, math.inf))
            if 'msis_bits' in failed:
                weak_msis.setdefault(sis_key, []).append((cand['radius'], result['msis_bits']))
            if result['status'] != 'PASS':
                break
        else:
            return attempt, attempts
    return None, attempts


def compress_pk(row, best, estimate):
    """L-HBTSopt: re-derive the confirmed candidate with the largest nu_pk that keeps beta_h and passes.

    Only the MSIS radius depends on nu_pk, so the MLWE estimates of `best` are reused and only
    the MSIS attacks are rerun. MSIS hardness falls as nu_pk grows, so nu_pk is found by bisection.
    """
    if row.scheme != 'lhbts_opt' or best is None:
        return best
    cand, beta_h = best['candidate'], best['record']['beta_h']
    mlwe = {name: r for name, r in best['attacks'].items() if not name.startswith('sis')}
    sis_names = [name for name in best['attacks'] if name.startswith('sis')]
    cap = 0
    while True:
        record = derive(row, dict(cand, nu_pk=cap + 1))
        if record['beta_h'] != beta_h or not all(record['checks'].values()):
            break
        cap += 1
    tries = []

    def attempt(nu_pk):
        record = derive(row, dict(cand, nu_pk=nu_pk))
        attacks = dict(mlwe, **estimate(record, sis_names))
        result = evaluate(row, record, attacks)
        tries.append(dict(nu_pk=nu_pk, msis_bits=result['msis_bits'], status=result['status']))
        return dict(candidate=dict(cand, nu_pk=nu_pk), record=record, stage='public-key rounding',
                    evaluation=result, attacks=attacks, status=result['status'])

    chosen, lo, hi = best, 0, cap
    while lo < hi:
        mid = (lo + hi + 1) // 2
        trial = attempt(mid)
        if trial['status'] == 'PASS':
            chosen, lo = trial, mid
        else:
            hi = mid - 1
    return dict(chosen, nu_pk_cap=cap, nu_pk_tries=tries)
