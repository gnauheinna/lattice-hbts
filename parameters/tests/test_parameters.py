"""Reference tests against the archived studies, plus rejection and boundary cases."""
import math
import os
import sys
import unittest
from copy import deepcopy
from decimal import localcontext
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from bounds import ceil_sqrt, chal_set_size, combined_comparison, fork_term_logs, rounded_collision_log2  # noqa: E402
from parameters import derive_parameters, derive_product_variant  # noqa: E402
from reporting import COMBINED_KEYS, PARAMETER_KEYS, read_json, rename_keys, to_jsonable  # noqa: E402
from search import search_parameters  # noqa: E402
from verify import instance_key, instance_record, is_prime64, verify_parameters  # noqa: E402

ARCHIVE = Path(os.environ.get('HBTS_ARCHIVE', str(ROOT.parent / 'estimation')))
FULL_LOSS = ARCHIVE / 'research/full-loss-2026-10-14'
# Archived audit check names and the verifier's check ids.
ARCHIVED_CHECKS = {
    'main_smoothing': 'main_smoothing', 'last_smoothing': 'last_smoothing', 'flooding_rho': 'flooding_rho',
    'no_wrap': 'no_wrap', 'sis_nontrivial': 'msis_radius_below_q', 'sis_margin': 'msis_radius_margin',
    'challenge': 'fork_chal_set_entropy', 'pre_errors': 'eps_pre_log2', 'ntt': 'ntt_congruence',
    'rounding_q1': 'q_nu1_power_of_two', 'rounding_qf': 'q_nu2_power_of_two',
}


def full_loss_configs():
    return read_json(ROOT / 'configs/full_loss_msis.json')


def no_loss_configs():
    return read_json(ROOT / 'configs/no_loss.json')


def synthetic_evidence(cfg, bits=600):
    """Matching evidence in which every attack returned `bits`."""
    return dict(instance_key=instance_key(cfg), instance=instance_record(cfg), policy=cfg['attack_policy'],
                attacks={name: dict(status='returned', bits=bits) for name in cfg['attack_policy']['attacks']})


def check_status(report, check_id):
    return next(c['status'] for c in report['checks'] if c['id'] == check_id)


class ArchivedFullLossReference(unittest.TestCase):
    def setUp(self):
        self.configs = full_loss_configs()
        self.references = read_json(FULL_LOSS / 'audited-parameters.json')
        self.assertEqual(len(self.configs), len(self.references))

    def test_every_archived_field_is_reproduced(self):
        for cfg, reference in zip(self.configs, self.references):
            result = to_jsonable(derive_parameters(cfg))
            for old_key, saved in reference.items():
                if old_key == 'checks':
                    continue
                with self.subTest(set=cfg['name'], field=old_key):
                    self.assertEqual(result[PARAMETER_KEYS.get(old_key, old_key)], saved)

    def test_archived_check_flags_agree_with_the_verifier(self):
        for cfg, reference in zip(self.configs, self.references):
            report = verify_parameters(cfg, estimates=synthetic_evidence(cfg))
            for old_name, flag in reference['checks'].items():
                with self.subTest(set=cfg['name'], check=old_name):
                    self.assertEqual(check_status(report, ARCHIVED_CHECKS[old_name]), 'PASS' if flag else 'FAIL')

    def test_fork_terms_match_archived_validation(self):
        validation = {row['name']: row for row in read_json(FULL_LOSS / 'parameter-validation.json')['results']}
        attacks = read_json(FULL_LOSS / 'search-attack-summary.json')
        msis = {row['name']: row for row in read_json(FULL_LOSS / 'sis-primality-audit.json')}
        old_terms = {'pre': 'eps_pre', 'programming': 'msg_mlwe', 'remaining_lwe': 'pk_target_mlwe',
                     'fork_repeat': 'chal_guess', 'sis': 'msis_fork'}
        for cfg in self.configs:
            name = cfg['name']
            params = derive_parameters(cfg)
            with localcontext() as context:
                context.prec = 120
                logs = fork_term_logs(params, attacks[name]['minimum_bits'], msis[name]['sis_bits'])
            saved = validation[name]['log2_component_max_rate']
            for old_term, new_term in old_terms.items():
                with self.subTest(set=name, term=new_term):
                    self.assertAlmostEqual(float(logs[new_term]), saved[old_term], delta=1e-10)
            security = -math.log2(sum(2 ** float(value) for value in logs.values()))
            self.assertAlmostEqual(security, validation[name]['conditional_rate_security'], delta=1e-10)


class Validation(unittest.TestCase):
    def test_invalid_values_fail_with_the_field_named(self):
        cases = [('q', 4, 'q'), ('d', 255, 'd'), ('gamma_c', 257, 'gamma_c'), ('nu_1', 100, 'nu_1'),
                 ('N', 3, 'N'), ('alpha', 1, 'alpha'), ('log_eta_inv', 100, 'eta')]
        for field, value, mentioned in cases:
            cfg = deepcopy(full_loss_configs()[0])
            cfg[field] = value
            with self.subTest(field=field):
                report = verify_parameters(cfg)
                self.assertEqual(report['status'], 'FAIL')
                self.assertIn(mentioned, report['checks'][0]['reason'])

    def test_missing_fields_fail_without_crashing(self):
        for field in ('study_version', 'challenge_rule', 'attack_policy'):
            cfg = deepcopy(full_loss_configs()[0])
            del cfg[field]
            with self.subTest(field=field):
                report = verify_parameters(cfg)
                self.assertEqual(report['status'], 'FAIL')
                self.assertIn(field, report['checks'][0]['reason'])

    def test_old_key_names_are_rejected(self):
        cfg = deepcopy(full_loss_configs()[0])
        cfg['kappa'] = cfg['gamma_c']
        report = verify_parameters(cfg)
        self.assertEqual(report['status'], 'FAIL')
        self.assertIn('kappa', report['checks'][0]['reason'])

    def test_renaming_a_set_does_not_change_its_parameters(self):
        cfg = deepcopy(full_loss_configs()[0])
        before = derive_parameters(cfg)
        cfg['name'] = 'custom'
        after = derive_parameters(cfg)
        self.assertEqual(before['s_0'], after['s_0'])
        self.assertEqual(before['required_msis_bits'], after['required_msis_bits'])

    def test_precision_does_not_leak(self):
        with localcontext() as context:
            context.prec = 35
            derive_parameters(full_loss_configs()[0])
            self.assertEqual(context.prec, 35)

    def test_integer_boundaries(self):
        self.assertEqual([ceil_sqrt(n) for n in [0, 1, 4, 5, 9]], [0, 1, 2, 3, 3])
        self.assertEqual(chal_set_size(4, 2), 24)
        self.assertTrue(is_prime64(4398046504961))
        self.assertFalse(is_prime64(341550071728321))  # strong pseudoprime to bases 2 through 17


class Verification(unittest.TestCase):
    def test_missing_evidence_is_unknown_and_mismatched_evidence_fails(self):
        cfg = full_loss_configs()[0]
        self.assertEqual(verify_parameters(cfg)['status'], 'UNKNOWN')
        self.assertEqual(verify_parameters(cfg, estimates={'instance_key': 'wrong'})['status'], 'FAIL')

    def test_timeouts_never_pass(self):
        cfg = full_loss_configs()[0]
        evidence = synthetic_evidence(cfg)
        evidence['attacks'] = {name: dict(status='timeout') for name in cfg['attack_policy']['attacks']}
        self.assertEqual(verify_parameters(cfg, estimates=evidence)['status'], 'UNKNOWN')

    def test_complete_evidence_passes_and_a_weak_msis_cost_fails(self):
        cfg = full_loss_configs()[0]
        self.assertEqual(verify_parameters(cfg, estimates=synthetic_evidence(cfg))['status'], 'PASS')
        weak = synthetic_evidence(cfg)
        weak['attacks']['sis']['bits'] = 10
        self.assertEqual(verify_parameters(cfg, estimates=weak)['status'], 'FAIL')

    def test_stricter_correctness_budget_fails(self):
        cfg = deepcopy(full_loss_configs()[0])
        cfg['requirements']['correctness_bits'] = 200
        self.assertEqual(check_status(verify_parameters(cfg), 'correctness_union'), 'FAIL')

    def test_low_challenge_entropy_fails_in_every_model(self):
        for cfg in (deepcopy(full_loss_configs()[0]), deepcopy(no_loss_configs()[3])):
            cfg['gamma_c'] = 1
            with self.subTest(model=cfg['proof_model']):
                report = verify_parameters(cfg, estimates=synthetic_evidence(cfg))
                self.assertEqual(check_status(report, 'chal_set_entropy'), 'FAIL')
                self.assertEqual(report['status'], 'FAIL')

    def test_passing_checks_carry_no_reason(self):
        cfg = full_loss_configs()[0]
        report = verify_parameters(cfg, estimates=synthetic_evidence(cfg))
        self.assertFalse([c['id'] for c in report['checks'] if c['status'] == 'PASS' and c['reason']])


class Search(unittest.TestCase):
    def test_candidates_are_named_and_the_search_stops_at_the_first_pass(self):
        cfg = full_loss_configs()[0]
        cfg['search_ranges'] = {'nu_1': [cfg['nu_1'], cfg['nu_1'] + 1, 40]}
        estimated = []

        def evidence(candidate):
            estimated.append(candidate['name'])
            return synthetic_evidence(candidate)

        result = search_parameters(cfg, evidence)
        names = [r['name'] for r in result['results']]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(len(estimated), 1)
        self.assertEqual(result['best_pass']['name'], estimated[0])
        self.assertEqual(result['best_pass']['status'], 'PASS')
        self.assertEqual(next(r for r in result['results'] if r['input']['nu_1'] == 40)['status'], 'FAIL')


class ArchivedComparisons(unittest.TestCase):
    def test_combined_reference(self):
        saved = read_json(ARCHIVE / 'output/combined-parameter-gains-2026-11-04.json')['rows']
        no_loss_file = ARCHIVE / 'research/concrete-savings-2026-11-03/no-loss-backup/comparison.json'
        no_loss = read_json(no_loss_file)['baselines']
        full_loss = read_json(ARCHIVE / 'output/full-loss-parameter-study.json')['rows']
        with localcontext() as context:
            context.prec = 90
            actual = [to_jsonable(combined_comparison(rename_keys(record, PARAMETER_KEYS), family))
                      for family, records in (('no-loss layout', no_loss), ('full-loss layout', full_loss))
                      for record in records]
        self.assertEqual(actual, [rename_keys(row, COMBINED_KEYS) for row in saved])

    def test_collision_reference(self):
        source = read_json(ARCHIVE / 'inputs/nonce-tape-comparison.json')['families']
        saved = read_json(ARCHIVE / 'output/rounded-nonce-collision-check-2026-11-04.json')['rows']
        with localcontext() as context:
            context.prec = 90
            for row in saved:
                params = rename_keys(source[row['family']][row['name']]['parameters'], PARAMETER_KEYS)
                with self.subTest(family=row['family'], name=row['name']):
                    self.assertEqual(str(rounded_collision_log2(params, 64)), row['log2_collision_bound'])

    def test_product_tail_variants(self):
        rows = read_json(ARCHIVE / 'research/product-tail-2026-11-03/parameters/comparison.json')['rows']
        compared = ['sigma0', 'sigma1', 'Bmain', 'Blast', 'Cmain', 'Clast', 'lossless_signature', 'contribution_bytes']
        for row in rows:
            base = rename_keys(row['baseline'], PARAMETER_KEYS)
            for label, saved in row['variants'].items():
                if not saved['feasible']:
                    continue
                actual = derive_product_variant(base, saved['secret_law'], saved['tail'], saved['secret_sd_proxy'],
                                                saved['nu1'], saved['nuf'])
                for old_key in compared:
                    with self.subTest(set=row['name'], variant=label, field=old_key):
                        self.assertEqual(actual[PARAMETER_KEYS.get(old_key, old_key)], saved[old_key])
                self.assertTrue(actual['radius_preserved'])
                self.assertTrue(actual['no_wrap'])


if __name__ == '__main__':
    unittest.main()
