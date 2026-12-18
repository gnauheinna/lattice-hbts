"""Recheck saved paper results and export their tables without rerunning Sage.

python3 parameters/audit_paper.py --run RUN_DIR --out NEW_DIR
"""
import argparse
import hashlib
import sys
from pathlib import Path

from paper_model import Row, derive
from paper_report import correctness_report, fixed_tuple_rows, latex_tables, markdown_report
from paper_search import evaluate
from reporting import read_json, to_jsonable, write_json

ROOT = Path(__file__).resolve().parent
MLWE_ATTACKS = ('usvp', 'bdd', 'bdd_hybrid', 'bdd_mitm_hybrid', 'dual', 'dual_hybrid')


def audit_record(fields, saved):
    """Require reproducible arithmetic and the full finite attack evidence for a passing row."""
    row = Row(**fields)
    record = derive(row, saved['candidate'])
    if to_jsonable(record) != saved['record']:
        raise ValueError(f'{row.name}: saved arithmetic differs from the current model')
    required = MLWE_ATTACKS + (('sis',) if row.loss == 'no_loss' else ('sis_fork',))
    if any(name not in saved['attacks'] for name in required):
        raise ValueError(f'{row.name}: missing full attack evidence')
    result = evaluate(row, record, saved['attacks'])
    if result['status'] != 'PASS' or saved['status'] != 'PASS':
        raise ValueError(f'{row.name}: verification did not pass: {result}')
    return record


def export(run, out, baseline):
    rows = read_json(run / 'paper-rows.json')
    summary = read_json(run / 'summary.json')
    if 'estimator_unchanged' not in summary:
        raise ValueError(f'{run} was written by an earlier version of run.py; rerun the search')
    if not summary['passed'] or not summary['estimator_unchanged']:
        raise ValueError('The search did not finish successfully with unchanged estimator sources')
    previous = read_json(baseline)['previous']
    start_hashes = read_json(run / 'source-hashes.json')
    for name in ('paper_model.py', 'paper_search.py', 'configs/paper_settings.json'):
        if hashlib.sha256((ROOT / name).read_bytes()).hexdigest() != start_hashes[name]:
            raise ValueError(f'{name} changed since this run; rerun before publishing its results')
    for row in rows:
        fixed = audit_record(row['fields'], row['baseline'])
        selected = audit_record(row['fields'], row['best'])
        if selected['sizes']['selection_cost'] > fixed['sizes']['selection_cost']:
            raise ValueError(f'{row["row"]}: selected cost exceeds the rechecked baseline')
    out.mkdir(parents=True, exist_ok=False)
    # Keep complete evidence for both reported tuples; verbose rejected attempts remain in RUN_DIR.
    compact = [dict((k, v) for k, v in row.items() if k != 'attempts') for row in rows]
    for result, row in zip(compact, rows):
        result['attempt_summary'] = [dict(status=a['status'], stage=a['stage'], candidate=a['candidate'],
                                         failed=a.get('evaluation', {}).get('failed', a.get('failed', [])))
                                     for a in row.get('attempts', [])]
    write_json(out / 'paper-rows.json', compact)
    (out / 'tables.tex').write_text(latex_tables(rows))
    (out / 'fixed-tables.tex').write_text(latex_tables(fixed_tuple_rows(rows)))
    (out / 'report.md').write_text(markdown_report(rows))
    (out / 'savings.md').write_text(correctness_report(rows, previous))
    settings = read_json(run / 'paper-settings.json')
    settings.pop('baseline', None)
    write_json(out / 'settings.json', settings)
    runtime = read_json(run / 'runtime.json')
    runtime.pop('sage_executable', None)
    write_json(out / 'provenance.json', dict(
        runtime=runtime,
        reduction_cost_model='ADPS16 classical', primal_shape_model='GSA', sis_norm=2,
        rows=len(rows), verified_fixed_and_selected=2 * len(rows), estimator_sources_unchanged=True,
        model_unchanged_since_search=True,
        source_hashes={str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
                       for p in sorted(list(ROOT.glob('*.py')) + list((ROOT / 'configs').glob('paper*.json')))}))
    print(f'Audited {len(rows)} fixed and selected pairs; wrote {out}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--baseline', type=Path, default=ROOT / 'configs/paper_baseline.json')
    args = parser.parse_args()
    try:
        export(args.run, args.out, args.baseline)
    except (ValueError, FileNotFoundError, FileExistsError) as exc:
        print('ERROR:', exc, file=sys.stderr)
        raise SystemExit(2)
