"""Lattice-estimator adapter and the verifier's checks. Importing starts no work."""
import hashlib
import inspect
import json
import math
import operator
import os
import signal
import sys
import textwrap
import time
import types
from dataclasses import asdict, dataclass
from decimal import Decimal as Dec, localcontext
from pathlib import Path
from types import SimpleNamespace
from functools import lru_cache

from bounds import CORRECTNESS_EVENTS, CORRECTNESS_TAIL_BITS, MSIS_RADIUS_MARGIN, fork_term_logs, rounded_collision_log2
from parameters import ATTACKS, SIZE_LIMITS, derive_parameters

ESTIMATOR_COMMIT = '53da5982597709ba0fdf94ea37a84d822310fd84'
# Fallback location of Maxima for the macOS SageMath app; override with SAGE_MAXIMA_FAS.
DEFAULT_MAXIMA_FAS = '/Applications/SageMath-10-8.app/Contents/Frameworks/Sage.framework/Versions/10.8/local/lib/ecl/maxima.fas'
OPERATORS = {'<=': operator.le, '<': operator.lt, '>=': operator.ge, '==': operator.eq}
# Comparisons this close to their target, relative to its size, are reported as UNKNOWN.
PRECISION_GUARD = Dec('1e-100')
CONDITIONAL_ON = 'Declared classical attack-cost model and reduction runtime hypotheses'


def instance_record(cfg, params=None):
    """The MLWE and MSIS instances that saved attack evidence must match exactly."""
    params = derive_parameters(cfg) if params is None else params
    return dict(
        d=params['d'],
        n=params['n'],
        m=params['m'],
        q=params['q'],
        secret=cfg['secret_distribution'],
        error=cfg['error_distribution'],
        msis_rows=params['msis_rows'],
        msis_cols=params['msis_cols'],
        msis_radius=str(params['beta_fork']),
        norm=2,
        proof_model=cfg['proof_model'],
        estimator_commit=ESTIMATOR_COMMIT,
        cost_model='ADPS16',
        shape='gsa',
    )


def instance_key(cfg, params=None):
    record = instance_record(cfg, params)
    return hashlib.sha256(json.dumps(record, sort_keys=True).encode()).hexdigest()


def is_prime64(n):
    """Deterministic Miller-Rabin for n < 2^64, with Jim Sinclair's seven bases.

    Validation rejects larger moduli. This test is independent of the lattice estimator.
    """
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    odd, power = n - 1, 0
    while odd % 2 == 0:
        odd //= 2
        power += 1
    for base in (2, 325, 9375, 28178, 450775, 9780504, 1795265022):
        if base % n == 0:
            continue
        x = pow(base, odd, n)
        if x in (1, n - 1):
            continue
        for _ in range(power - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _raise_timeout(signum, frame):
    raise TimeoutError('Per-attack time limit')


WORKAROUNDS = ['numeric large integer sqrt', 'numeric dual pi', '256-bit real BKW modulus']
# Applied only when a block-size cap max_beta is given (see _run_attacks).
MAX_BETA_WORKAROUNDS = ['primal and dual max_beta', 'BDD svp dimension capped at max_beta', 'finite zeta search']
# Stands in for an infinite cost in the hybrid's zeta search: larger than any real log-cost, and
# small enough that SciPy's arithmetic on it stays finite.
INFINITE_LOG_COST = 1e30


def _finite_objective(fun):
    """fun with non-finite values replaced by INFINITE_LOG_COST, so a minimizer never picks them."""
    def finite(x):
        y = float(fun(x))
        return y if math.isfinite(y) else INFINITE_LOG_COST
    return finite


def _svp_dimension_gsa(original, cap):
    """The estimator's own PrimalHybrid.svp_dimension_gsa with its fixed limit 1754 replaced by cap.

    Above lattice rank 4096 the estimator searches only SVP dimensions up to 1755
    ("chosen since RC.ADPS16(1754, 1754).log(2.) = 512.168"), so the BDD cost it reports
    cannot exceed about 2^512.8. The estimator is a separate project under its own license, so
    this project carries no copy of the method: it reads the method's source from the loaded estimator, changes
    only the line `min_i = d - 1754`, and compiles the result against the estimator
    module's own globals, so everything else behaves exactly as in the estimator.
    """
    func = original.__func__
    source = textwrap.dedent(inspect.getsource(func))
    source = source[source.index('def '):]  # drop the @classmethod line
    limit = 'min_i = d - 1754'
    if source.count(limit) != 1:
        raise RuntimeError(f'svp_dimension_gsa does not contain {limit!r} exactly once; '
                           f'expected the estimator at {ESTIMATOR_COMMIT}')
    source = source.replace(limit, f'min_i = max(0, d - {int(cap)})')
    module = compile(source, '<svp_dimension_gsa capped at %d>' % int(cap), 'exec')
    code = next(c for c in module.co_consts if isinstance(c, types.CodeType) and c.co_name == func.__name__)
    capped = types.FunctionType(code, func.__globals__, func.__name__, func.__defaults__)
    capped.__kwdefaults__ = func.__kwdefaults__
    return classmethod(capped)


def _load_estimator(archive):
    """Import the pinned estimator from the archive. Requires SageMath and SIGALRM."""
    if not hasattr(signal, 'SIGALRM'):
        raise RuntimeError('Timed attacks require macOS, Linux or WSL')
    maxima = os.environ.get('SAGE_MAXIMA_FAS', DEFAULT_MAXIMA_FAS)
    if Path(maxima).exists():
        os.environ.setdefault('MAXIMA_FAS', maxima)
    sys.dont_write_bytecode = True
    # A paper-only run may use a standalone pinned checkout instead of the legacy archive.
    root = Path(archive)
    path = str(root if (root / 'estimator/__init__.py').is_file() else root / 'research/lattice-estimator')
    if path not in sys.path:
        sys.path.insert(0, path)
    from sage.all import RR, Integer, RealField
    from estimator import LWE, ND, SIS
    from estimator.reduction import RC
    import estimator.lwe_dual as dual
    import estimator.lwe_primal as primal
    return SimpleNamespace(RR=RR, Integer=Integer, RealField=RealField, LWE=LWE, ND=ND, SIS=SIS, RC=RC,
                           dual=dual, primal=primal)


def _lwe_calls(est, lwe):
    """The MLWE attacks, keyed by the names in parameters.ATTACKS."""
    LWE, RC = est.LWE, est.RC
    return {
        'usvp': lambda: LWE.primal_usvp(lwe, red_cost_model=RC.ADPS16, red_shape_model='gsa'),
        'bdd': lambda: LWE.primal_bdd(lwe, red_cost_model=RC.ADPS16, red_shape_model='gsa'),
        'bdd_hybrid': lambda: LWE.primal_hybrid(lwe, mitm=False, babai=False, red_cost_model=RC.ADPS16,
                                                red_shape_model='gsa'),
        'bdd_mitm_hybrid': lambda: LWE.primal_hybrid(lwe, mitm=True, babai=True, red_cost_model=RC.ADPS16,
                                                     red_shape_model='gsa'),
        'dual': lambda: LWE.dual(lwe, red_cost_model=RC.ADPS16),
        'dual_hybrid': lambda: LWE.dual_hybrid(lwe, red_cost_model=RC.ADPS16),
        'arora-gb': lambda: LWE.estimate(lwe, deny_list=tuple(a for a in ATTACKS if a not in ('arora-gb', 'sis')),
                                         quiet=True, catch_exceptions=False)['arora-gb'],
        # Workaround: coded BKW needs a real-valued modulus.
        'bkw': lambda: LWE.coded_bkw(lwe.updated(q=est.RealField(256)(lwe.q))),
    }


def _run_attacks(est, calls, names, timeout, label, max_beta=None):
    """Run each named call under a per-attack alarm, with the numerical workarounds patched in.

    max_beta, if given, replaces the estimator's largest BKZ block size (conf.max_beta = 1754,
    about 2^512 under ADPS16) in the primal and dual searches. Past that block size the
    estimator reports an infinite cost instead of a number. It also applies the other
    MAX_BETA_WORKAROUNDS: the same cap on the BDD SVP dimension (_svp_dimension_gsa), and a
    zeta search in the primal hybrid that treats an infinite cost as a very large finite one.
    The estimator assumes the cost is finite on its zeta interval; on large instances the
    Babai probability underflows inside it and SciPy fails on infinity - infinity.
    The estimator caches hybrid costs per process, so one process should keep one max_beta;
    each paper row runs in its own worker.
    """
    RR, Integer = est.RR, est.Integer
    attacks = {}
    old_sqrt, old_pi = est.primal.sqrt, est.dual.pi
    old_caps = est.primal.max_beta_global, est.dual.max_beta_global
    hybrid = est.primal.PrimalHybrid
    old_svp_dim, old_minimize = hybrid.__dict__['svp_dimension_gsa'], est.primal.minimize_scalar

    def finite_minimize_scalar(fun, *args, **kwargs):
        return old_minimize(_finite_objective(fun), *args, **kwargs)

    def numeric_sqrt(x, *args, **kwargs):
        if isinstance(x, (int, Integer)) and x > 0 and int(x).bit_length() > 1024:
            return RR(x).sqrt()
        return old_sqrt(x, *args, **kwargs)

    previous_handler = signal.signal(signal.SIGALRM, _raise_timeout)
    try:
        est.primal.sqrt = numeric_sqrt
        est.dual.pi = RR(old_pi)
        if max_beta is not None:
            est.primal.max_beta_global = est.dual.max_beta_global = max_beta
            hybrid.svp_dimension_gsa = _svp_dimension_gsa(old_svp_dim, max_beta)
            est.primal.minimize_scalar = finite_minimize_scalar
        for name in names:
            start = time.monotonic()
            signal.alarm(timeout)
            try:
                cost = calls[name]()
                bits = float(RR(cost['rop']).log2())
                if math.isfinite(bits):
                    row = dict(status='returned', bits=bits, detail=str(cost))
                else:
                    row = dict(status='non_finite', bits=None, detail=str(cost))
            except TimeoutError as exc:
                row = dict(status='timeout', reason=str(exc))
            except Exception as exc:
                row = dict(status='error', reason=str(exc))
            finally:
                signal.alarm(0)
            row['seconds'] = time.monotonic() - start
            attacks[name] = row
            print(label, name, row['status'], flush=True)
    finally:
        est.primal.sqrt, est.dual.pi = old_sqrt, old_pi
        est.primal.max_beta_global, est.dual.max_beta_global = old_caps
        hybrid.svp_dimension_gsa, est.primal.minimize_scalar = old_svp_dim, old_minimize
        signal.signal(signal.SIGALRM, previous_handler)
    return attacks


def estimate_attacks(cfg, archive):
    """Run the configured attack estimates. Requires SageMath and SIGALRM.

    The pinned estimator source stays unchanged. Three numerical workarounds are
    patched in memory and restored afterwards. A Python-level alarm cannot
    interrupt compiled code, so an attack may overrun its limit; the worker's
    overall time limit in run.py covers that case.
    """
    est = _load_estimator(archive)
    policy = cfg['attack_policy']
    params = derive_parameters(cfg)
    # The estimator's LWE (n, m) are the write-up's (d m, d n): the secret has
    # d m coefficients and A supplies d n samples.
    lwe = est.LWE.Parameters(n=params['mlwe_secret_dim'], q=params['q'], Xs=est.ND.CenteredBinomial(2),
                             Xe=est.ND.CenteredBinomial(2), m=params['mlwe_samples'])
    msis = est.SIS.Parameters(n=params['msis_rows'], q=params['q'], m=params['msis_cols'],
                              length_bound=est.RealField(512)(str(params['beta_fork'])), norm=2)
    calls = _lwe_calls(est, lwe)
    calls['sis'] = lambda: est.SIS.lattice(msis, red_cost_model=est.RC.ADPS16)
    return dict(
        instance=instance_record(cfg, params),
        instance_key=instance_key(cfg, params),
        policy=policy,
        attacks=_run_attacks(est, calls, policy['attacks'], policy['timeout'], cfg['name']),
        runtime=sys.version,
        workarounds=WORKAROUNDS,
    )


def estimate_paper(record, names, timeout, archive, max_beta=None):
    """Attack estimates for one paper-model record (paper_model.derive).

    MLWE: secret dimension d m, d n samples, discrete Gaussian secret and error
    with standard deviation sigma_sk / sqrt(2 pi). MSIS: d n rows and
    d(n + m + 2) columns, at radius beta_msis ('sis') and 2 beta_msis ('sis_fork').
    max_beta: optional largest BKZ block size for the MLWE searches (see _run_attacks).
    """
    est = _load_estimator(archive)
    d, n, m, q = record['d'], record['n'], record['m'], record['q']
    sd = est.RR(str(record['secret_sd']))
    lwe = est.LWE.Parameters(n=d * m, q=q, Xs=est.ND.DiscreteGaussian(sd), Xe=est.ND.DiscreteGaussian(sd), m=d * n)
    calls = _lwe_calls(est, lwe)

    def sis_call(radius):
        msis = est.SIS.Parameters(n=d * n, q=q, m=d * (n + m + 2), length_bound=est.RealField(512)(str(radius)),
                                  norm=2)
        return lambda: est.SIS.lattice(msis, red_cost_model=est.RC.ADPS16)

    for label, radius in (('sis', record['beta_msis']), ('sis_fork', 2 * record['beta_msis'])):
        if radius < q:
            calls[label] = sis_call(radius)
    names = [name for name in names if name in calls]
    # Independent rows often have identical MLWE instances. Cache only finite returned
    # costs, under a lock, keyed by the complete instance, policy and estimator sources.
    # SIS is cheap and is always rerun at the current correctness-derived radius.
    cache = os.environ.get('HBTS_PAPER_CACHE')
    if not cache and os.environ.get('DOT_SAGE'):
        cache = str(Path(os.environ['DOT_SAGE']).parent / 'paper-attack-cache')
    if not cache:
        return _run_attacks(est, calls, names, timeout, record['row'], max_beta)
    from sage.version import version as sage_version
    identity = dict(d=d, n=n, m=m, q=q, sd=str(record['secret_sd']),
                    estimator=_estimator_digest(str(archive)), sage=sage_version,
                    reduction='ADPS16', shape='gsa', timeout=timeout, workarounds=WORKAROUNDS)
    if max_beta is not None:  # absent by default, so evidence cached at the estimator's own cap still matches
        identity.update(max_beta=max_beta, max_beta_workarounds=MAX_BETA_WORKAROUNDS)
    attacks = {}
    for name in names:
        if name.startswith('sis'):
            attacks.update(_run_attacks(est, calls, [name], timeout, record['row'], max_beta))
        else:
            attacks[name] = _cached_attack(cache, dict(identity, attack=name),
                lambda: _run_attacks(est, calls, [name], timeout, record['row'], max_beta)[name])
            if attacks[name].get('cache_hit'):
                print(record['row'], name, 'cached', flush=True)
    return attacks


@lru_cache(maxsize=None)
def _estimator_digest(source):
    root = Path(source)
    if not (root / 'estimator').is_dir():
        root = root / 'research/lattice-estimator'
    digest = hashlib.sha256()
    for path in sorted((root / 'estimator').rglob('*.py')):
        digest.update(str(path.relative_to(root)).encode())
        digest.update(path.read_bytes())
    return digest.hexdigest()


def _cached_attack(directory, identity, compute):
    """Reuse only matching finite evidence; a failed or interrupted computation is retryable."""
    import fcntl
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    key = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
    target = directory / (key + '.json')
    with (directory / (key + '.lock')).open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if target.exists():
            saved = json.loads(target.read_text())
            result = saved['result']
            if (saved['identity'] == identity and result.get('status') == 'returned'
                    and isinstance(result.get('bits'), (int, float)) and math.isfinite(result['bits'])):
                return dict(result, cache_hit=True)
        result = compute()
        if result.get('status') == 'returned' and math.isfinite(result['bits']):
            temporary = directory / (key + f'.{os.getpid()}.tmp')
            temporary.write_text(json.dumps(dict(identity=identity, result=result), allow_nan=False))
            temporary.replace(target)
        return result


@dataclass
class Check:
    id: str
    value: object
    operator: str
    target: object
    margin: object
    status: str
    source: str
    reason: str


def _make_check(check_id, value, op, target, unknown=False, reason='', source='docs/bounds.md'):
    if unknown:
        status = 'UNKNOWN'
    else:
        status = 'PASS' if OPERATORS[op](value, target) else 'FAIL'
        if isinstance(value, Dec) and isinstance(target, Dec):
            difference = abs(value - target)
            if difference and difference < max(abs(value), abs(target), Dec(1)) * PRECISION_GUARD:
                status, unknown = 'UNKNOWN', True
                reason = 'Numerical margin is too small for this precision policy'
    if unknown or isinstance(value, bool):
        margin = None
    elif op in ('<=', '<'):
        margin = target - value
    else:
        margin = value - target
    return Check(check_id, value, op, target, margin, status, source, reason if status != 'PASS' else '')


def _evidence_matches(cfg, params, estimates):
    return (estimates is not None
            and estimates.get('instance_key') == instance_key(cfg, params)
            and estimates.get('instance') == instance_record(cfg, params)
            and estimates.get('policy') == cfg['attack_policy'])


def verify_parameters(cfg, estimates=None):
    """Recompute every bound and check it. Never runs attacks; missing evidence is UNKNOWN."""
    checks = []

    def check(*args, **kwargs):
        checks.append(_make_check(*args, **kwargs))

    try:
        p = derive_parameters(cfg)
    except (ValueError, ArithmeticError, KeyError, TypeError) as exc:
        check('input', False, '==', True, reason=str(exc))
        return dict(name=cfg.get('name', '?'), proof_model=cfg.get('proof_model'),
                    study_version=cfg.get('study_version'), status='FAIL', conditional_on=CONDITIONAL_ON,
                    parameters=None, checks=[asdict(c) for c in checks])
    req = cfg['requirements']
    fork_model = cfg['proof_model'] == 'ordinary_msis_fork_v1'
    with localcontext() as context:
        context.prec = 120
        q = p['q']
        check('prime_modulus', is_prime64(q), '==', True)
        if req.get('require_ntt', False):
            check('ntt_congruence', q % (2 * p['d']), '==', 1)
        check('main_smoothing', Dec(p['s_0']), '>=', p['eta_eps_0'])
        check('last_smoothing', Dec(p['s_1']), '>=', p['eta_eps_1'])
        check('flooding_rho', p['rho'], '<=', p['rho_max'])
        check('no_wrap', 2 * max(p['C0_hat'], p['C0'], p['C1']), '<', q)
        check('msis_radius_below_q', p['beta_fork'], '<', Dec(q))
        check('msis_radius_margin', p['beta_fork'], '<', Dec(q) * MSIS_RADIUS_MARGIN)
        check('chal_set_entropy', p['log_chal_set_size'], '>=', Dec(req['chal_entropy_bits']))
        if fork_model:
            check('fork_chal_set_entropy', p['log_chal_set_size'], '>=', p['required_log_chal_set_size'])
            check('eps_pre_log2', p['log_eps_pre'], '<', Dec(-159))
        check('q_nu1_power_of_two', p['q_nu1'] & (p['q_nu1'] - 1), '==', 0)
        check('q_nu2_power_of_two', p['q_nu2'] & (p['q_nu2'] - 1), '==', 0)
        check('correctness_union', Dec(CORRECTNESS_EVENTS) * Dec(2) ** (-CORRECTNESS_TAIL_BITS), '<=',
              Dec(2) ** (-req['correctness_bits']))
        check('q_nu1_coverage', p['q_nu1'] * 2 ** p['nu_1'], '>=', q)
        check('q_nu2_coverage', p['q_nu2'] * 2 ** p['nu_2'], '>=', q)
        check('rounded_collision_log2', rounded_collision_log2(p, cfg['log_Q_1']), '<=', -req['collision_bits'])
        for field in SIZE_LIMITS:
            if field + '_max' in req:
                check(field, p[field], '<=', req[field + '_max'])
        codec_bytes = sum(p[codec]['bytes'] for codec in ('codec_z1', 'codec_z2', 'codec_h'))
        check('lossless_size_sum', p['lossless_signature'], '==', p['chal_bytes'] + codec_bytes)
        match = _evidence_matches(cfg, p, estimates)
        check('attack_evidence_matches', match, '==', True, unknown=estimates is None,
              reason='Evidence must match the exact instance, estimator revision and attack policy')
        costs = {}
        for name in cfg['attack_policy']['attacks']:
            row = estimates.get('attacks', {}).get(name, {}) if match else {}
            bits = row.get('bits')
            valid = row.get('status') == 'returned' and isinstance(bits, (int, float)) and math.isfinite(bits)
            target = p['required_msis_bits'] if name == 'sis' else p['required_mlwe_bits']
            check('attack_' + name, Dec(str(bits)) if valid else Dec(0), '>=', target,
                  unknown=not valid, reason=row.get('status', 'missing'))
            if valid:
                costs[name] = bits
        if fork_model:
            mlwe_costs = [bits for name, bits in costs.items() if name != 'sis']
            complete = match and len(costs) == len(cfg['attack_policy']['attacks']) and 'sis' in costs and mlwe_costs
            logs = fork_term_logs(p, min(mlwe_costs), costs['sis']) if complete else {}
            for term, value in logs.items():
                check(f'fork_{term}_log2', value, '<=', -Dec(req['security_bits']))
            total = sum(Dec(2) ** value for value in logs.values()) if complete else Dec(0)
            check('total_full_loss_rate', total, '<=', Dec(2) ** (-req['security_bits']), unknown=not complete,
                  reason='Needs every attack cost', source='docs/bounds.md: five-term ordinary-MSIS rate bound')
    statuses = {c.status for c in checks}
    status = 'FAIL' if 'FAIL' in statuses else 'UNKNOWN' if 'UNKNOWN' in statuses else 'PASS'
    return dict(
        name=cfg['name'],
        proof_model=cfg['proof_model'],
        study_version=cfg['study_version'],
        status=status,
        conditional_on=CONDITIONAL_ON,
        parameters=p,
        checks=[asdict(c) for c in checks],
    )
