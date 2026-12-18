"""Command-line entry point for the paper's parameter study (Tables 6 and 7).

    python3 run.py paper --estimator DIR [--settings FILE] [--baseline FILE] [--rows ...] [--jobs K]

DIR is a clean checkout of the lattice estimator at ESTIMATOR_COMMIT. The
command writes a new directory under runs/ (or --out) and exits with 0 when
every selected row passed, 2 otherwise.
"""
import sys

sys.dont_write_bytecode = True

import argparse
import os
import shutil
import subprocess
import time
from dataclasses import asdict
from pathlib import Path

from paper_report import correctness_report, fixed_tuple_rows, latex_tables, markdown_report
from paper_search import compress_pk, confirm_row, evaluate, rows_from_settings, screen_row
from paper_model import derive
from reporting import new_run_dir, read_json, sha256_tree, write_json
from verify import ESTIMATOR_COMMIT, estimate_paper

ROOT = Path(__file__).resolve().parent


def paper_space(settings, row):
    return dict(alpha=settings['alpha'][row.loss], secret_sd=settings['secret_sd'], n=settings['n'][row.loss],
                m=settings['m'][row.loss], log_q=settings['log_q'])


def paper_row(settings, index, estimator):
    """Screen and confirm one row of the paper study; runs inside a SageMath worker."""
    row = rows_from_settings(settings)[index]
    start = time.monotonic()
    space = paper_space(settings, row)
    ranked, stats = screen_row(row, space, keep=settings['keep'])
    stats.update(ranked=len(ranked), seconds=time.monotonic() - start)
    print(row.name, 'screened', stats, flush=True)
    def estimate(record, names):
        return estimate_paper(record, names, settings['timeout'], estimator, settings.get('max_beta'))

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


def command_paper(args, estimator, out):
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
            command = [sage, '-python', str(ROOT / 'run.py'), '_paper_row', '--estimator', str(estimator),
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
    commands = parser.add_subparsers(dest='command', required=True, metavar='{paper}')
    for name, help_text in (('paper', 'parameter study for the scheme as written in the paper'),
                            ('_paper_row', argparse.SUPPRESS)):
        sub = commands.add_parser(name, help=help_text)
        sub.add_argument('--estimator', required=True,
                         help=f'clean checkout of the lattice estimator at commit {ESTIMATOR_COMMIT}')
        sub.add_argument('--out', help='new output directory (default: runs/<timestamp>)')
        sub.add_argument('--settings', default=str(ROOT / 'configs' / 'paper_settings.json'),
                         help='paper study settings (default: configs/paper_settings.json)')
        if name == 'paper':
            sub.add_argument('--baseline', help='fixed tuples to recheck and retain if the search finds no improvement')
            sub.add_argument('--jobs', type=int, help='parallel workers (default: settings jobs)')
            sub.add_argument('--rows', help='comma-separated substrings; run only rows whose name contains one')
        else:
            sub.add_argument('--row', type=int, required=True)
    return parser.parse_args(argv)


def estimator_git(estimator, *args):
    """Run a git query in the estimator checkout; a missing or non-git directory is a usage error."""
    if not estimator.is_dir():
        raise ValueError(f'No lattice estimator checkout at {estimator}; set --estimator')
    try:
        return subprocess.check_output(['git', '-C', str(estimator), *args], text=True,
                                       stderr=subprocess.DEVNULL).strip()
    except (OSError, subprocess.CalledProcessError):
        raise ValueError(f'{estimator} is not a git checkout of the lattice estimator; '
                         f'clone it and check out {ESTIMATOR_COMMIT}') from None


def main(argv=None):
    args = parse_args(argv)
    estimator = Path(args.estimator).resolve()
    if args.command == '_paper_row':
        write_json(args.out, paper_row(read_json(args.settings), args.row, estimator))
        return 0
    commit = estimator_git(estimator, 'rev-parse', 'HEAD')
    if commit != ESTIMATOR_COMMIT:
        raise ValueError(f'The paper requires estimator commit {ESTIMATOR_COMMIT}; got {commit}')
    if estimator_git(estimator, 'status', '--porcelain'):
        raise ValueError('The pinned estimator checkout must be clean')
    if not shutil.which('sage'):
        raise RuntimeError('Install SageMath before starting this workflow')
    before = sha256_tree(estimator, exclude_git=True)
    out = new_run_dir(ROOT, args.out)
    write_json(out / 'estimator-before.json', before)
    try:
        write_json(out / 'source-hashes.json',
                   {path: digest for path, digest in sha256_tree(ROOT).items() if not path.startswith('runs/')})
        summary = command_paper(args, estimator, out)
    finally:
        after = sha256_tree(estimator, exclude_git=True)
        write_json(out / 'estimator-after.json', after)
        if after != before:
            raise RuntimeError('The estimator checkout changed during execution')
    summary['estimator_unchanged'] = True
    write_json(out / 'summary.json', summary)
    print('Saved:', out)
    return 0 if summary['passed'] else 2


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (ValueError, RuntimeError, FileExistsError) as exc:
        print('ERROR:', exc, file=sys.stderr)
        raise SystemExit(2)
