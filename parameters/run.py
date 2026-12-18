"""Command-line entry point: reference tests, comparisons, attack estimates, verification and search.

    python3 run.py test | comparisons | verify | search | all | paper  [options]

Every command except `test` writes a new directory under runs/ (or --out) and
exits with 0 when its workflow passed, 2 otherwise.
"""
import sys

sys.dont_write_bytecode = True

import argparse
import itertools
import os
import shutil
import subprocess
import time
from dataclasses import asdict
from decimal import localcontext
from pathlib import Path

from bounds import combined_comparison, rounded_collision_log2
from paper_report import correctness_report, fixed_tuple_rows, latex_tables, markdown_report
from paper_search import compress_pk, confirm_row, evaluate, rows_from_settings, screen_row
from paper_model import derive
from parameters import derive_product_variant
from reporting import (PARAMETER_KEYS, legacy_reproduction, new_run_dir, read_json, rename_keys, sha256_tree,
                       verify_archive, write_json, write_report)
from search import search_parameters
from verify import estimate_attacks, estimate_paper, instance_key, instance_record, verify_parameters

ROOT = Path(__file__).resolve().parent
COMPARISON_STUDIES = ('combined', 'collision', 'product_tail_selected', 'legacy_reproduction')
# Extra seconds a Sage worker gets beyond the sum of its per-attack limits.
WORKER_GRACE_SECONDS = 120
# The collision comparison caps first-round queries at Q_1 = 2^64.
COLLISION_LOG_Q_1 = 64
ESTIMATOR_COMMIT = '53da5982597709ba0fdf94ea37a84d822310fd84'


def archive_path(option):
    archive = Path(option).resolve() if option else ROOT.parent / 'estimation'
    if not archive.is_dir():
        raise ValueError('Archive not found. Set --archive to parameters/estimation')
    return archive


def run_unit_tests(archive, capture=False):
    return subprocess.run([sys.executable, '-B', '-m', 'unittest', 'discover', '-s', str(ROOT / 'tests')],
                          cwd=ROOT, capture_output=capture, text=True,
                          env=dict(os.environ, HBTS_ARCHIVE=str(archive)))


def load_configs(args):
    """Configurations from --config, or every file listed in configs/studies.json."""
    if args.config:
        files = [Path(args.config)]
    else:
        files = [ROOT / 'configs' / name for name in read_json(ROOT / 'configs' / 'studies.json')['parameter_configs']]
    configs = []
    for path in files:
        loaded = read_json(path)
        configs.extend(loaded if isinstance(loaded, list) else [loaded])
    if getattr(args, 'timeout', None):
        for cfg in configs:
            cfg['attack_policy']['timeout'] = args.timeout
    return configs


def estimate_worker(cfg, archive, out, label):
    """Estimate attacks for one configuration in a separate SageMath process.

    A failed or overrunning worker yields matching evidence with no attack
    results, so every attack check becomes UNKNOWN instead of stopping the run.
    """
    sage = shutil.which('sage')
    if not sage:
        raise RuntimeError('SageMath is required for fresh attack estimates')
    config_file = out / f'input-{label}.json'
    target = out / f'estimates-{label}.json'
    write_json(config_file, cfg)
    policy = cfg['attack_policy']
    command = [sage, '-python', str(ROOT / 'run.py'), '_estimate', '--archive', str(archive),
               '--config', str(config_file), '--out', str(target)]
    try:
        with (out / f'attacks-{label}.log').open('w') as log:
            done = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT,
                                  env=dict(os.environ, DOT_SAGE=str(out / 'sage-runtime')),
                                  timeout=len(policy['attacks']) * policy['timeout'] + WORKER_GRACE_SECONDS)
        reason = None if done.returncode == 0 and target.exists() else 'Worker failed; see the attack log'
    except subprocess.TimeoutExpired:
        reason = 'Worker exceeded its overall time limit; see the attack log'
    if reason:
        return dict(instance_key=instance_key(cfg), instance=instance_record(cfg), policy=policy,
                    attacks={}, reason=reason)
    return read_json(target)


def combined_study(archive, out):
    no_loss = read_json(archive / 'research/concrete-savings-2026-11-03/no-loss-backup/comparison.json')['baselines']
    full_loss = read_json(archive / 'output/full-loss-parameter-study.json')['rows']
    with localcontext() as context:
        context.prec = 90
        rows = [combined_comparison(rename_keys(record, PARAMETER_KEYS), family)
                for family, records in (('no-loss layout', no_loss), ('full-loss layout', full_loss))
                for record in records]
    write_json(out / 'combined-comparison.json',
               dict(scope='Fixed-layout Gaussian/full-challenge comparison only', rows=rows))
    # The comparison raises ArithmeticError if its internal consistency checks fail.
    return dict(study='combined', status='COMPUTED')


def product_tail_study(archive, out):
    saved = read_json(archive / 'research/product-tail-2026-11-03/parameters/comparison.json')['rows']
    rows = []
    for record in saved:
        base = rename_keys(record['baseline'], PARAMETER_KEYS)
        for label, variant in record['variants'].items():
            if not variant['feasible']:
                continue
            values = derive_product_variant(base, variant['secret_law'], variant['tail'], variant['secret_sd_proxy'],
                                            variant['nu1'], variant['nuf'])
            rows.append(dict(family=record['family'], name=record['name'], variant=label, values=values))
    scope = 'Recalculation of saved feasible tuples, not a new rounding search or Gaussian security claim'
    write_json(out / 'product-tail-comparison.json', dict(scope=scope, rows=rows))
    passed = all(row['values']['radius_preserved'] and row['values']['no_wrap'] for row in rows)
    return dict(study='product_tail_selected', status='PASS' if passed else 'FAIL')


def collision_study(archive, out):
    families = read_json(archive / 'inputs/nonce-tape-comparison.json')['families']
    rows = []
    with localcontext() as context:
        context.prec = 90
        for family, settings in families.items():
            for name, record in settings.items():
                params = rename_keys(record['parameters'], PARAMETER_KEYS)
                bound = rounded_collision_log2(params, COLLISION_LOG_Q_1)
                rows.append(dict(family=family, name=name, log2_bound=bound))
    write_json(out / 'collision-comparison.json', dict(scope='Saved tuples with first-round query cap 2^64', rows=rows))
    passed = all(row['log2_bound'] < -160 for row in rows)
    return dict(study='collision', status='PASS' if passed else 'FAIL')


def run_comparisons(archive, out):
    selected = read_json(ROOT / 'configs' / 'comparisons.json')['studies']
    unknown = sorted(set(selected) - set(COMPARISON_STUDIES))
    if unknown:
        raise ValueError(f'Unsupported comparison studies: {", ".join(unknown)}')
    studies = []
    if 'combined' in selected:
        studies.append(combined_study(archive, out))
    if 'product_tail_selected' in selected:
        studies.append(product_tail_study(archive, out))
    if 'collision' in selected:
        studies.append(collision_study(archive, out))
    if 'legacy_reproduction' in selected:
        studies.append(legacy_reproduction(archive, out))
    status = 'FAIL' if any(study['status'] == 'FAIL' for study in studies) else 'PASS'
    return dict(status=status, scope='Comparison and reproduction only', studies=studies)


def verify_configs(configs, archive, out, saved_estimates=None, fresh=False):
    rows = []
    for index, cfg in enumerate(configs):
        evidence = estimate_worker(cfg, archive, out, index) if fresh else saved_estimates
        row = verify_parameters(cfg, estimates=evidence)
        rows.append(row)
        print(cfg['proof_model'], cfg['name'], row['status'], flush=True)
    write_json(out / 'verification.json', rows)
    write_report(out / 'report.md', rows, 'Verification under each explicitly selected proof model.')
    return rows


def command_comparisons(args, archive, out):
    reference = run_comparisons(archive, out)
    return dict(passed=reference['status'] == 'PASS', reference=reference, results=[])


def command_verify(args, archive, out, configs):
    saved = read_json(args.estimates) if args.estimates else None
    rows = verify_configs(configs, archive, out, saved_estimates=saved)
    return dict(passed=all(row['status'] == 'PASS' for row in rows), reference=None,
                results=[dict(name=row['name'], status=row['status']) for row in rows])


def command_all(args, archive, out, configs):
    tests = run_unit_tests(archive, capture=True)
    (out / 'tests.log').write_text(tests.stdout + tests.stderr)
    if tests.returncode:
        raise RuntimeError('Reference tests failed; see tests.log')
    reference = run_comparisons(archive, out)
    rows = verify_configs(configs, archive, out, fresh=True)
    passed = reference['status'] == 'PASS' and all(row['status'] == 'PASS' for row in rows)
    return dict(passed=passed, reference=reference,
                results=[dict(name=row['name'], status=row['status']) for row in rows])


def command_search(args, archive, out, configs):
    searches, rows = [], []
    for index, cfg in enumerate(configs):
        counter = itertools.count(1)
        result = search_parameters(cfg, lambda candidate: estimate_worker(candidate, archive, out,
                                                                          f'{index}-{next(counter)}'))
        write_json(out / f'search-{index}.json', result)
        rows.extend(result['results'])
        best = result['best_pass']
        searches.append(dict(config=cfg['name'], best_pass=best['name'] if best else None))
        print(cfg['name'], 'best pass:', best['name'] if best else None, flush=True)
    write_json(out / 'verification.json', rows)
    write_report(out / 'report.md', rows, 'Search candidates, screened by arithmetic and then estimated in size order.')
    return dict(passed=all(s['best_pass'] for s in searches), reference=None, search=searches,
                results=[dict(name=row['name'], status=row['status']) for row in rows])


def paper_space(settings, row):
    return dict(alpha=settings['alpha'][row.loss], secret_sd=settings['secret_sd'], n=settings['n'][row.loss],
                m=settings['m'][row.loss], log_q=settings['log_q'])


def paper_row(settings, index, archive):
    """Screen and confirm one row of the paper study; runs inside a SageMath worker."""
    row = rows_from_settings(settings)[index]
    start = time.monotonic()
    space = paper_space(settings, row)
    ranked, stats = screen_row(row, space, keep=settings['keep'])
    stats.update(ranked=len(ranked), seconds=time.monotonic() - start)
    print(row.name, 'screened', stats, flush=True)
    def estimate(record, names):
        return estimate_paper(record, names, settings['timeout'], archive, settings.get('max_beta'))

    baseline = None
    if settings.get('baseline'):
        candidate = settings['baseline'][row.name]
        record = derive(row, candidate)
        attacks = estimate(record, settings['full_attacks'])
        evaluation = evaluate(row, record, attacks)
        baseline = dict(candidate=candidate, record=record, attacks=attacks, evaluation=evaluation,
                        status=evaluation['status'], stage='fixed tuple')
        print(row.name, 'fixed tuple', baseline['status'], flush=True)
        if baseline['status'] == 'PASS':
            ranked = [c for c in ranked if c['selection_cost'] < record['sizes']['selection_cost']]

    best, attempts = confirm_row(row, ranked, estimate, settings['screen_attacks'], settings['full_attacks'],
                                 settings['max_attempts'])
    best = compress_pk(row, best, estimate)
    if baseline and baseline['status'] == 'PASS' and (
            best is None or baseline['record']['sizes']['selection_cost'] <= best['record']['sizes']['selection_cost']):
        best = baseline
    return dict(row=row.name, fields=asdict(row), space=space, screening=stats,
                status='PASS' if best else 'NO_PASS', best=best, baseline=baseline, attempts=attempts,
                seconds=time.monotonic() - start)


def command_paper(args, archive, out):
    """Run every selected row of the paper study in parallel SageMath workers."""
    sage = shutil.which('sage')
    version = subprocess.check_output([sage, '--version'], text=True,
                                      env=dict(os.environ, DOT_SAGE=str(out / 'sage-runtime-metadata'))).strip()
    write_json(out / 'runtime.json', dict(sage_executable=sage, sage_version=version,
                                        estimator_commit=ESTIMATOR_COMMIT))
    settings = read_json(args.settings)
    if args.baseline:
        settings['baseline'] = read_json(args.baseline)['candidates']
    settings_file = out / 'paper-settings.json'
    write_json(settings_file, settings)
    rows = rows_from_settings(settings)
    filters = args.rows.split(',') if args.rows else []
    pending = [i for i, row in enumerate(rows) if not filters or any(f in row.name for f in filters)]
    order, running, results = list(pending), [], {}
    while pending or running:
        while pending and len(running) < (args.jobs or settings['jobs']):
            i = pending.pop(0)
            target, log = out / f'row-{i:02d}.json', (out / f'row-{i:02d}.log').open('w')
            source_option = '--estimator' if args.estimator else '--archive'
            command = [sage, '-python', str(ROOT / 'run.py'), '_paper_row', source_option, str(archive),
                       '--settings', str(settings_file), '--row', str(i), '--out', str(target)]
            proc = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT,
                                    env=dict(os.environ, DOT_SAGE=str(out / f'sage-runtime-{i:02d}')))
            running.append((i, proc, target, log, time.monotonic()))
        time.sleep(5)
        for item in list(running):
            i, proc, target, log, started = item
            if proc.poll() is None and time.monotonic() - started < settings['worker_timeout']:
                continue
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            log.close()
            running.remove(item)
            if proc.returncode == 0 and target.exists():
                results[i] = read_json(target)
            else:
                results[i] = dict(row=rows[i].name, fields=asdict(rows[i]), status='ERROR', best=None,
                                  reason='Worker failed or exceeded worker_timeout; see the row log')
            print(rows[i].name, results[i]['status'], flush=True)
    ordered = [results[i] for i in order]
    write_json(out / 'paper-rows.json', ordered)
    (out / 'tables.tex').write_text(latex_tables(ordered))
    (out / 'report.md').write_text(markdown_report(ordered))
    if args.baseline:
        fixed = fixed_tuple_rows(ordered)
        write_json(out / 'fixed-rows.json', fixed)
        (out / 'fixed-tables.tex').write_text(latex_tables(fixed))
        if all(row.get('best') and row.get('baseline') for row in ordered):
            (out / 'savings.md').write_text(correctness_report(ordered, read_json(args.baseline)['previous']))
    return dict(passed=all(row['status'] == 'PASS' for row in ordered), reference=None,
                results=[dict(name=row['row'], status=row['status']) for row in ordered])


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest='command', required=True,
                                     metavar='{test,comparisons,verify,search,all,paper}')
    for name, help_text in (('test', 'run the reference tests'),
                            ('comparisons', 'recompute the archived comparison studies'),
                            ('verify', 'check configurations against saved attack evidence'),
                            ('search', 'search the configured ranges with fresh attack estimates'),
                            ('all', 'tests, comparisons, and verification with fresh attack estimates'),
                            ('paper', 'parameter study for the scheme as written in the paper'),
                            ('_estimate', argparse.SUPPRESS), ('_paper_row', argparse.SUPPRESS)):
        sub = commands.add_parser(name, help=help_text)
        sub.add_argument('--archive', help='path to parameters/estimation')
        if name != 'test':
            sub.add_argument('--out', help='new output directory (default: runs/<timestamp>)')
        if name in ('verify', 'search', 'all', '_estimate'):
            sub.add_argument('--config', help='one configuration file (default: configs/studies.json)')
        if name in ('verify', 'search', 'all'):
            sub.add_argument('--timeout', type=int, help='override the per-attack seconds; this changes the policy')
        if name == 'verify':
            sub.add_argument('--estimates', help='saved attack evidence for the single configuration')
        if name in ('paper', '_paper_row'):
            sub.add_argument('--estimator', help='standalone checkout of the pinned estimator (no legacy archive needed)')
            sub.add_argument('--settings', default=str(ROOT / 'configs' / 'paper_settings.json'),
                             help='paper study settings (default: configs/paper_settings.json)')
        if name == 'paper':
            sub.add_argument('--baseline', help='fixed tuples to recheck and retain if the search finds no improvement')
            sub.add_argument('--jobs', type=int, help='parallel workers (default: settings jobs)')
            sub.add_argument('--rows', help='comma-separated substrings; run only rows whose name contains one')
        if name == '_paper_row':
            sub.add_argument('--row', type=int, required=True)
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    if args.command == '_estimate':
        cfg = read_json(args.config)
        write_json(args.out, estimate_attacks(cfg, archive_path(args.archive)))
        return 0
    if args.command == '_paper_row':
        source = Path(args.estimator).resolve() if args.estimator else archive_path(args.archive)
        write_json(args.out, paper_row(read_json(args.settings), args.row, source))
        return 0
    standalone = args.command == 'paper' and args.estimator
    archive = Path(args.estimator).resolve() if standalone else archive_path(args.archive)
    if args.command == 'test':
        return run_unit_tests(archive).returncode
    if standalone:
        commit = subprocess.check_output(['git', '-C', str(archive), 'rev-parse', 'HEAD'], text=True).strip()
        if commit != ESTIMATOR_COMMIT:
            raise ValueError(f'The paper requires estimator commit {ESTIMATOR_COMMIT}; got {commit}')
        if subprocess.check_output(['git', '-C', str(archive), 'status', '--porcelain'], text=True).strip():
            raise ValueError('The pinned estimator checkout must be clean')
    else:
        verify_archive(archive)
    if args.command in ('all', 'search', 'paper') and not shutil.which('sage'):
        raise RuntimeError('Install SageMath before starting this workflow')
    configs = load_configs(args) if args.command not in ('comparisons', 'paper') else []
    if args.command == 'verify' and args.estimates and len(configs) != 1:
        raise ValueError('--estimates needs --config with exactly one configuration object')
    before = sha256_tree(archive, exclude_git=bool(standalone))
    out = new_run_dir(ROOT, args.out)
    write_json(out / 'archive-before.json', before)
    try:
        write_json(out / 'source-hashes.json',
                   {path: digest for path, digest in sha256_tree(ROOT).items() if not path.startswith('runs/')})
        if configs:
            write_json(out / 'resolved-inputs.json', configs)
        if args.command == 'comparisons':
            summary = command_comparisons(args, archive, out)
        elif args.command == 'paper':
            summary = command_paper(args, archive, out)
        else:
            command = {'verify': command_verify, 'all': command_all, 'search': command_search}[args.command]
            summary = command(args, archive, out, configs)
    finally:
        after = sha256_tree(archive, exclude_git=bool(standalone))
        write_json(out / 'archive-after.json', after)
        if after != before:
            raise RuntimeError('Archive changed during execution')
    summary['archive_unchanged'] = True
    write_json(out / 'summary.json', summary)
    print('Saved:', out)
    return 0 if summary['passed'] else 2


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (ValueError, RuntimeError, FileExistsError) as exc:
        print('ERROR:', exc, file=sys.stderr)
        raise SystemExit(2)
