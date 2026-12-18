"""Bounded search over explicitly listed parameter values."""
import copy
import itertools
from fractions import Fraction

from verify import verify_parameters

SEARCH_FIELDS = ('n', 'm', 'q', 'gamma_c', 'nu_1', 'nu_2')
# The write-up's selection rule (concrete-parameters.tex): signature bytes plus
# 0.1 times one signer's communication (both rounds).
CONTRIBUTION_WEIGHT = Fraction(1, 10)


def candidates(config):
    """Yield one configuration per combination in config['search_ranges'].

    Each candidate is named after the values it varies, e.g. 'A[nu_1=24,nu_2=30]'.
    """
    ranges = config.get('search_ranges')
    if not ranges:
        raise ValueError('Declare search_ranges explicitly; there is no implicit search')
    unsupported = sorted(set(ranges) - set(SEARCH_FIELDS))
    if unsupported:
        raise ValueError(f'Unsupported search fields: {", ".join(unsupported)}')
    if any(not isinstance(values, list) or not values for values in ranges.values()):
        raise ValueError('Each search range must be a nonempty list')
    fields = list(ranges)
    for values in itertools.product(*(ranges[field] for field in fields)):
        candidate = copy.deepcopy(config)
        candidate.update(zip(fields, values))
        label = ','.join(f'{field}={value}' for field, value in zip(fields, values))
        candidate['name'] = f"{config['name']}[{label}]"
        yield candidate


def selection_cost(params):
    return params['lossless_signature'] + CONTRIBUTION_WEIGHT * params['contribution_bytes']


def _rank(result):
    params = result['parameters']
    return selection_cost(params), params['lossless_signature']


def search_parameters(config, estimate):
    """Find the smallest candidate that passes verification with fresh attack evidence.

    Every candidate's arithmetic is checked first. Candidates that already fail
    are never sent to the estimator. The rest are estimated in order of
    selection_cost, and the search stops at the first candidate that passes.
    `estimate(candidate)` returns attack evidence. The search is local to the
    listed values; it makes no global optimality claim.
    """
    results = []
    for candidate in candidates(config):
        result = verify_parameters(candidate)
        result['input'] = candidate
        results.append(result)
    open_indices = sorted((i for i, r in enumerate(results) if r['status'] != 'FAIL'), key=lambda i: _rank(results[i]))
    best = None
    for position, i in enumerate(open_indices):
        candidate = results[i]['input']
        results[i] = dict(verify_parameters(candidate, estimates=estimate(candidate)), input=candidate)
        if results[i]['status'] == 'PASS':
            best = results[i]
            for j in open_indices[position + 1:]:
                results[j]['note'] = 'Attacks not estimated: a smaller candidate passed first'
            break
    return dict(
        scope='Bounded search over the listed values; no global optimality claim',
        ranges=config['search_ranges'],
        results=results,
        best_pass=best,
    )
