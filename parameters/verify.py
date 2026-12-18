"""Lattice-estimator adapter for the paper study. Importing starts no work."""
import hashlib
import inspect
import json
import math
import os
import signal
import sys
import textwrap
import time
import types
from pathlib import Path
from types import SimpleNamespace
from functools import lru_cache

ESTIMATOR_COMMIT = '53da5982597709ba0fdf94ea37a84d822310fd84'
# Fallback location of Maxima for the macOS SageMath app; override with SAGE_MAXIMA_FAS.
DEFAULT_MAXIMA_FAS = '/Applications/SageMath-10-8.app/Contents/Frameworks/Sage.framework/Versions/10.8/local/lib/ecl/maxima.fas'
# Attack names; 'arora-gb' runs through LWE.estimate with all the others denied.
ATTACKS = ('usvp', 'bdd', 'bdd_hybrid', 'bdd_mitm_hybrid', 'dual', 'dual_hybrid', 'arora-gb', 'bkw', 'sis')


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


def _load_estimator(estimator):
    """Import the pinned estimator from its checkout. Requires SageMath and SIGALRM."""
    if not hasattr(signal, 'SIGALRM'):
        raise RuntimeError('Timed attacks require macOS, Linux or WSL')
    maxima = os.environ.get('SAGE_MAXIMA_FAS', DEFAULT_MAXIMA_FAS)
    if Path(maxima).exists():
        os.environ.setdefault('MAXIMA_FAS', maxima)
    sys.dont_write_bytecode = True
    path = str(Path(estimator))
    if not (Path(path) / 'estimator/__init__.py').is_file():
        raise ValueError(f'{path} is not a lattice-estimator checkout')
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
    """The MLWE attacks, keyed by the names in ATTACKS."""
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


def estimate_paper(record, names, timeout, estimator, max_beta=None):
    """Attack estimates for one paper-model record (paper_model.derive).

    MLWE: secret dimension d m, d n samples, discrete Gaussian secret and error
    with standard deviation sigma_sk / sqrt(2 pi). MSIS: d n rows and
    d(n + m + 2) columns, at radius beta_msis ('sis') and 2 beta_msis ('sis_fork').
    max_beta: optional largest BKZ block size for the MLWE searches (see _run_attacks).
    """
    est = _load_estimator(estimator)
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
                    estimator=_estimator_digest(str(estimator)), sage=sage_version,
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
