"""JSON input and output, archive integrity, reference reproduction, and reports."""
import hashlib
import json
import math
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path

# Archived records use the older code names; the toolkit uses the write-up's
# notation. This table translates archived parameter records (old -> new).
# Keys not listed are unchanged.
PARAMETER_KEYS = {
    'degree': 'd', 'k': 'n', 'ell': 'm', 'tau': 'gamma_c', 'kappa': 'kappa_c_archived',
    'amax': 'N', 'Nmax': 'N', 'threshold_range': 'T_range',
    'log_Qb': 'log_Q_Hb', 'log_Qc': 'log_Q_Hc', 'log_Q2': 'log_Q_2', 'log_Q1': 'log_Q_1',
    'eta_bits': 'log_eta_inv', 'proof_alpha': 'alpha', 'seed_bits': 'kappa',
    'nu1': 'nu_1', 'nuf': 'nu_2', 'nut': 'nu_t', 'qnu1': 'q_nu1', 'qnuf': 'q_nu2',
    'qbits': 'q_bits', 'prime_defect': 'q_prime_defect',
    'challenge_cardinality': 'chal_set_size', 'challenge_entropy': 'log_chal_set_size',
    'challenge_bits': 'chal_bits', 'challenge_bytes': 'chal_bytes',
    'u': 't', 'Bshift': 'B_c', 'Bshift2': 'B_c_sq', 'sigma0': 's_0', 'sigma1': 's_1',
    'smoothing0': 'eta_eps_0', 'smoothing1': 'eta_eps_1',
    'log_epsilon': 'log_eps_smooth', 'log_epsilon_s': 'log_eta',
    'rho_cap': 'rho_max', 'smoothing_divergence': 'D_alpha_sm', 'proof_divergence': 'D_alpha',
    'Bmain': 'beta_z_pre', 'Blast': 'beta_z_prime', 'Cmain': 'C0', 'Clast': 'C1',
    'Bverify': 'beta_z', 'Cverify': 'C0_hat', 'E1': 'E_1', 'Ef': 'E_2', 'Rinf': 'R_inf', 'R2': 'R_2',
    'beta_sis': 'beta_fork', 'beta_over_q': 'beta_fork_over_q', 'main_dimension': 'D',
    'sis_rows': 'msis_rows', 'sis_columns': 'msis_cols', 'lwe_n': 'mlwe_secret_dim', 'lwe_m': 'mlwe_samples',
    'hint_bound': 'beta_h', 'hint_bits': 'b_h', 'width0': 'b_0', 'width1': 'b_1',
    'codec_A': 'codec_z1', 'codec_b': 'codec_z2',
    'log_pre_error': 'log_eps_pre', 'log_peak_runtime': 'x_star', 'penalty': 'P_star',
    'required_lwe': 'required_mlwe_bits', 'required_sis': 'required_msis_bits',
    'required_entropy': 'required_log_chal_set_size',
}
# Saved outputs of the combined-gains study (research/combined-gains-2026-11-04).
COMBINED_KEYS = dict(PARAMETER_KEYS, gamma='gamma_c', tail='t', key_width='sigma_sk', epsilon='eps_smooth',
                     log_comparison_budget='d_alpha', old_Bc='B_c_old', new_Bc='B_c_new')
# Saved outputs of the product-tail study, where `tail` names the tail method.
PRODUCT_TAIL_KEYS = dict(PARAMETER_KEYS, tail='tail_method', secret_rho_width='sigma_sk')


def rename_keys(record, mapping):
    """Copy a record with its top-level keys translated through `mapping`."""
    return {mapping.get(key, key): value for key, value in record.items()}


def read_json(path):
    return json.loads(Path(path).read_text())


def to_jsonable(value):
    """Decimals become strings so that no digit is lost; non-finite floats become strings."""
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, dict):
        return {key: to_jsonable(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [to_jsonable(item) for item in value]
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)
    return value


def write_json(path, value):
    Path(path).write_text(json.dumps(to_jsonable(value), indent=2, allow_nan=False) + '\n')


def sha256_tree(root, exclude_git=False):
    """SHA-256 of every file below root, keyed by relative path."""
    return {str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(Path(root).rglob('*')) if path.is_file()
            and not (exclude_git and '.git' in path.relative_to(root).parts)}


def verify_archive(root):
    """Check every file listed in the archive's MANIFEST.sha256; return the count."""
    count = 0
    for line in (Path(root) / 'MANIFEST.sha256').read_text().splitlines():
        if not line.strip():
            continue
        digest, relative = line.split('  ', 1)
        if hashlib.sha256((Path(root) / relative).read_bytes()).hexdigest() != digest:
            raise ValueError(f'Archive hash mismatch: {relative}')
        count += 1
    return count


def new_run_dir(root, path=None):
    """Create a fresh output directory; an existing directory is an error."""
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out = Path(path) if path else Path(root) / 'runs' / stamp
    out.mkdir(parents=True, exist_ok=False)
    return out.resolve()


def _cell(value):
    if isinstance(value, Decimal):
        value = f'{value:.6g}' if value else '0'
    return str(value).replace('|', '\\|').replace('\n', ' ')


def write_report(path, rows, scope):
    """Markdown report: one table of checks per parameter set. JSON keeps full precision."""
    lines = ['# Parameter verification report', '', scope, '',
             'Attack costs are estimates under the declared model and runtime hypotheses. '
             'Numbers are rounded to six significant figures; verification.json has every digit.', '']
    for row in rows:
        lines += [f"## {row['name']} — {row['status']}", '']
        if row.get('note'):
            lines += [row['note'], '']
        lines += ['| Check | Value | Target | Margin | Status |', '|---|---|---|---|---|']
        for check in row['checks']:
            cells = [check['id'], _cell(check['value']), f"{check['operator']} {_cell(check['target'])}",
                     _cell(check['margin']), check['status']]
            lines.append('| ' + ' | '.join(cells) + ' |')
        reasons = [f"- {c['id']}: {c['reason']}" for c in row['checks'] if c['reason']]
        lines += [''] + reasons + ([''] if reasons else [])
    Path(path).write_text('\n'.join(lines) + '\n')


def legacy_reproduction(archive, out):
    """Run the five original independent checks on a temporary copy of the archive."""
    with tempfile.TemporaryDirectory(prefix='hbts-reference-') as tmp:
        copy = Path(tmp) / 'estimation'
        shutil.copytree(archive, copy, ignore=shutil.ignore_patterns('__pycache__', '*.pyc', 'runs'))
        done = subprocess.run([sys.executable, str(copy / 'run_checks.py'), '--out', str(Path(tmp) / 'results')],
                              capture_output=True, text=True)
        (out / 'legacy.log').write_text(done.stdout + done.stderr)
        if (Path(tmp) / 'results').exists():
            shutil.copytree(Path(tmp) / 'results', out / 'legacy-results')
        return dict(study='legacy_reproduction', status='PASS' if done.returncode == 0 else 'FAIL',
                    scope='Reference reproduction only', exit_code=done.returncode)
