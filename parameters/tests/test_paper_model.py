"""Tests for the paper model: Table 2 formulas, targets, sizes and screening."""
import math
import sys
import unittest
import tempfile
from unittest import mock
from decimal import Decimal as Dec
from pathlib import Path
from dataclasses import replace
from types import SimpleNamespace

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from paper_model import (Row, bound_terms, derive, is_prime, log2_chal_set_size, log2_total,  # noqa: E402
                         correctness_ok, min_gamma_c, mlwe_meets, msis_radius_limit, ntt_prime_below, q_nu,
                         required_bits, widths)
from paper_search import compress_pk, confirm_row, evaluate, rows_from_settings, screen_row  # noqa: E402
from reporting import read_json, to_jsonable  # noqa: E402
from verify import INFINITE_LOG_COST, _cached_attack, _finite_objective, _run_attacks, _svp_dimension_gsa  # noqa: E402
from paper_report import latex_tables  # noqa: E402
from audit_paper import audit_record, MLWE_ATTACKS  # noqa: E402

SQRT_2PI = math.sqrt(2 * math.pi)


def row(scheme='lhbts_opt', loss='no_loss', log_Q_H=60, N=64):
    return Row(scheme=scheme, loss=loss, profile='test', log_Q_H=log_Q_H, N=N, kappa=128, d=256, log_Q_1=60,
               log_Q_2=60)


def candidate(**changes):
    cand = dict(n=10, m=10, q=ntt_prime_below(54, 256), gamma_c=23, sigma_sk=SQRT_2PI, secret_sd=1, alpha=2,
                nu_1=30, nu_2=44, radius=0.0)
    cand.update(changes)
    return cand


class TableTwoFormulas(unittest.TestCase):
    def test_widths_and_bounds_match_the_table(self):
        r, c = row(), candidate()
        rec = derive(r, c)
        d, n, m, N, g, s = 256, c['n'], c['m'], r.N, c['gamma_c'], c['sigma_sk']
        D = d * (n + m)
        t = (2 * 60 + 128) * math.log(2)
        B_c = math.sqrt(s ** 2 * g / math.pi * (D + 2 * math.sqrt(D * g * t) + 2 * g * t))
        sigma_r = B_c * math.sqrt(2 * math.pi * 2 * 2 ** 60)
        sigma_r_prime = math.sqrt(2 * math.pi * 2 * 2 ** 60 * g)
        tc = 130 * math.log(2)
        radius = lambda width, dim: width * math.sqrt(N / (2 * math.pi)) * math.sqrt(dim + 2 * math.sqrt(dim * tc) + 2 * tc)
        main = radius(sigma_r, D) + g * s * math.sqrt(D)
        hint = sigma_r * math.sqrt(N * (math.log(2 * d * n) + tc) / math.pi) + g * s * math.sqrt(D)
        beta_z = main + math.sqrt(d * n) * (N * (2 ** c['nu_1'] - 1) + 2 ** c['nu_2'] - 1)
        beta_h = math.ceil((hint + N * (2 ** c['nu_1'] - 1)) / 2 ** c['nu_2']) + 1
        for key, value in (('B_c', B_c), ('sigma_r', sigma_r), ('sigma_r_prime', sigma_r_prime), ('beta_z', beta_z),
                           ('beta_z_prime', radius(sigma_r_prime, d))):
            self.assertAlmostEqual(float(rec[key]) / value, 1, places=12, msg=key)
        self.assertEqual(rec['beta_h'], beta_h)
        self.assertAlmostEqual(float(rec['beta_msis']) ** 2,
                               beta_z ** 2 + float(rec['beta_z_prime']) ** 2 + g, delta=beta_z ** 2 * 1e-12)

    def test_delta_is_e_inverse_for_opt_and_at_least_that_for_lhbts(self):
        self.assertAlmostEqual(float(derive(row(), candidate())['log2_delta']), -1 / math.log(2), places=20)
        self.assertGreaterEqual(float(derive(row('lhbts'), candidate(nu_1=0, nu_2=0))['log2_delta']),
                                -1 / math.log(2))

    def test_hint_condition_fails_when_q_nu2_is_too_small(self):
        rec = derive(row(), candidate(nu_2=53))
        self.assertLess(rec['q_nu2'], 2 * rec['beta_h'] + 3)
        self.assertFalse(rec['checks']['q_nu2_hint'])

    def test_public_key_rounding(self):
        r = row()
        old, new = derive(r, candidate()), derive(r, candidate(nu_pk=20))
        self.assertEqual(derive(r, candidate(nu_pk=0)), old)
        D, error = Dec(256 * 10).sqrt(), 23 * (2 ** 20 - 1)
        main = old['hint_pre_rounding']
        self.assertAlmostEqual(float((new['beta_z'] - old['beta_z']) / (D * error)), 1, places=20)
        self.assertEqual(new['beta_h'], math.ceil((main + 64 * (2 ** 30 - 1) + error) / 2 ** 44) + 1)
        msis = ((new['beta_z'] + D * error) ** 2 + new['beta_z_prime'] ** 2 + 23).sqrt()
        self.assertAlmostEqual(float(new['beta_msis'] / msis), 1, places=20)
        self.assertEqual(new['sizes']['pk_bytes'], 32 + 256 * 10 * (q_nu(new['q'], 20) - 1).bit_length() // 8)
        with self.assertRaises(ValueError):
            derive(row('lhbts'), candidate(nu_1=0, nu_2=0, nu_pk=1))

    def test_rounded_modulus(self):
        self.assertEqual(q_nu(100, 0), 100)
        self.assertEqual(q_nu(101, 2), 25)   # floor(25.25 + 0.5)
        self.assertEqual(q_nu(103, 2), 26)   # floor(25.75 + 0.5)

    def test_correctness_budget_is_separate_from_security(self):
        for scheme, exponent, dimension in [('lhbts', 129, 129), ('lhbts_opt', 130, 130)]:
            r = row(scheme)
            self.assertEqual(r.kappa_cor, exponent)
            self.assertTrue(correctness_ok(r, dimension))
            self.assertFalse(correctness_ok(r, dimension - 1))
            a = derive(r, candidate(nu_1=0, nu_2=0))
            b = derive(replace(r, kappa_cor=exponent + 32), candidate(nu_1=0, nu_2=0))
            for key in ['t', 'B_c', 'sigma_r', 'sigma_r_prime', 'log2_delta']:
                self.assertEqual(a[key], b[key])
            self.assertLess(a['beta_z'], b['beta_z'])
            self.assertFalse(correctness_ok(replace(r, kappa_cor=128), 5120))

    def test_float_and_decimal_bounds_and_coefficient_union_tail(self):
        for scheme in ['lhbts', 'lhbts_opt']:
            r, c = row(scheme), candidate(nu_1=0, nu_2=0)
            rec = derive(r, c)
            w = widths(r, c['n'], c['m'], c['gamma_c'], c['sigma_sk'], c['alpha'])
            key = 'beta_z_lhbts' if scheme == 'lhbts' else 'main'
            self.assertAlmostEqual(getattr(w, key) / float(rec['beta_z']), 1, places=12)
            self.assertAlmostEqual(w.hint / float(rec['hint_pre_rounding']), 1, places=12)
            self.assertEqual(rec['D_s'], 5120)
            self.assertEqual(rec['D_r'], 5376)
            tau = float(rec['hint_pre_rounding'] - rec['key_bound'])
            variance = float(rec['sigma_r']) ** 2 * r.N / (2 * math.pi)
            log_union = math.log(2 * r.d * c['n']) - tau * tau / (2 * variance)
            self.assertAlmostEqual(log_union / math.log(2), -r.kappa_cor, places=10)


class Sizes(unittest.TestCase):
    def test_all_forty_fixed_tuples_improve_without_changing_key_or_communication(self):
        baseline = read_json(ROOT / 'configs/paper_baseline.json')
        for r in rows_from_settings(read_json(ROOT / 'configs/paper_settings.json')):
            rec = derive(r, baseline['candidates'][r.name])
            old = baseline['previous'][r.name]
            with self.subTest(row=r.name):
                self.assertTrue(all(rec['checks'].values()), rec['checks'])
                self.assertLess(rec['beta_msis'], Dec(old['beta_msis']))
                self.assertLess(rec['sizes']['signature_bytes'], old['sizes']['signature_bytes'])
                for key in ['pk_bytes', 'round1_bytes', 'round2_bytes']:
                    self.assertEqual(rec['sizes'][key], old['sizes'][key])
        r = row(N=1024)
        rec = derive(r, baseline['candidates']['lhbts_opt/no_loss/literature/N=1024'])
        self.assertEqual(rec['sizes']['signature_bytes'], 19010)
        self.assertEqual(rec['beta_h'], 12)
        self.assertEqual(rec['sizes']['codecs']['h']['bytes'], 1600)

    def test_communication_and_codecs(self):
        c = candidate()
        q_bits = (c['q'] - 1).bit_length()
        opt = derive(row(), c)['sizes']
        plain = derive(row('lhbts'), candidate(nu_1=0, nu_2=0))['sizes']
        self.assertEqual(opt['round2_bytes'], 256 * (10 + 1) * q_bits // 8)
        self.assertEqual(plain['round2_bytes'], 256 * (10 + 10 + 1) * q_bits // 8)
        self.assertEqual(plain['round1_bytes'], 256 * 10 * q_bits // 8)
        self.assertEqual(opt['round1_bytes'], 256 * 10 * (q_nu(c['q'], 30) - 1).bit_length() // 8)
        self.assertEqual(set(opt['codecs']), {'z_1', 'z_2', 'h'})
        self.assertEqual(set(plain['codecs']), {'z'})
        self.assertEqual(opt['pk_bytes'], 32 + 256 * 10 * q_bits // 8)


    def test_rounded_public_key_at_n_1024(self):
        # The L-HBTSopt literature-profile rows at N = 1024 of the 2026-11-12 run, without and with
        # public-key rounding; the sizes with rounding were also computed independently.
        no_loss = candidate(nu_1=34, nu_2=46)
        with_loss = candidate(n=24, m=15, q=ntt_prime_below(61, 256), gamma_c=41, sigma_sk=2 * SQRT_2PI, alpha=16,
                              nu_1=40, nu_2=52)
        for loss, cand, nu_pk, before, after in (('no_loss', no_loss, 32, (17312, 19003), (7072, 19003)),
                                                 ('with_loss', with_loss, 36, (46880, 30492), (19232, 30492))):
            r = row(loss=loss, N=1024)
            for nu, sizes in ((0, before), (nu_pk, after)):
                rec = derive(r, dict(cand, nu_pk=nu))
                self.assertEqual((rec['sizes']['pk_bytes'], rec['sizes']['signature_bytes']), sizes, (loss, nu))
                self.assertTrue(all(rec['checks'].values()), rec['checks'])


class Targets(unittest.TestCase):
    def test_no_loss_targets(self):
        self.assertEqual(required_bits(row(log_Q_H=60), 2)['mlwe'], 128)
        runtime = required_bits(row(log_Q_H=128), 2)
        self.assertAlmostEqual(runtime['mlwe'], 128 + 1 + 1 / math.log(2), places=9)
        self.assertEqual(runtime['msis_radius_factor'], 1)

    def test_with_loss_runtime_targets_at_alpha_two(self):
        req = required_bits(row(loss='with_loss', log_Q_H=128), 2)
        log_3e = math.log2(3 * math.e)
        self.assertAlmostEqual(req['mlwe'], 1 + 2 * 130 + log_3e, places=9)        # t = 1
        self.assertAlmostEqual(req['msis'], 2 * (0.5 + 2 * 130 + log_3e), places=9)
        self.assertAlmostEqual(req['log_chal'], 2 * 130 + log_3e, places=9)
        self.assertEqual(req['msis_radius_factor'], 2)

    def test_literature_profile_rewards_large_alpha(self):
        reqs = [required_bits(row(loss='with_loss', log_Q_H=60), a)['mlwe'] for a in (2, 4, 16, 256)]
        self.assertEqual(reqs, sorted(reqs, reverse=True))

    def test_terms_at_the_targets_meet_their_limits(self):
        for loss, limit in (('no_loss', 0), ('with_loss', -2)):
            for log_Q_H in (60, 128):
                r = row(loss=loss, log_Q_H=log_Q_H)
                req = required_bits(r, 4)
                rec = dict(log2_chal_set_size=req['log_chal'], log2_delta=-1 / math.log(2), alpha=4,
                           log2_collision=req['collision'])
                terms = bound_terms(r, rec, req['mlwe'], req['msis'])
                self.assertLessEqual(max(terms.values()), limit + 1e-9, (loss, log_Q_H, terms))

    def test_total_matches_a_grid_over_t_and_counts_the_seeds(self):
        r = row(loss='with_loss', log_Q_H=60, N=1024)
        req = required_bits(r, 16)
        rec = dict(log2_chal_set_size=req['log_chal'], log2_delta=-1 / math.log(2), alpha=16,
                   log2_collision=req['collision'])
        mlwe, msis, beta = req['mlwe'], req['msis'], 16 / 15
        seeds = 1024 * 1023

        def ratio(lt, seed_bits):
            q, t = 2.0 ** min(lt, 60), 2.0 ** lt
            x = t * 2 ** -mlwe * (1 + q) + q * math.sqrt(q * 2 * t * 2 ** -msis) + q * q * 2 ** -req['log_chal']
            adv = (q * t * 2 ** -mlwe + 2 ** -130 + (x * math.e) ** (1 / beta) + 2 ** req['collision']
                   + (seeds * (seeds - 1) / 2 + seeds * q) * 2 ** -seed_bits)
            return math.log2(adv) - (lt - 128)
        grid = max(ratio(i / 8, r.seed_bits) for i in range(128 * 8 + 1))
        total = log2_total(r, rec, mlwe, msis)
        self.assertAlmostEqual(total, grid, places=9)
        self.assertLessEqual(total, 0)
        # Short seeds: at t = 1 the C(N(N-1), 2) 2^-seed term alone is about 2^(39 + 128 - 166) = 2.
        short = replace(r, seed_bits=166)
        self.assertAlmostEqual(log2_total(short, rec, mlwe, msis), max(ratio(i / 8, 166) for i in range(1025)),
                               places=9)
        self.assertGreater(log2_total(short, rec, mlwe, msis), 0)

    def test_challenge_weight(self):
        g = min_gamma_c(256, 128)
        self.assertGreaterEqual(log2_chal_set_size(256, g), 128)
        self.assertLess(log2_chal_set_size(256, g - 1), 128)


class Primes(unittest.TestCase):
    def test_ntt_primes(self):
        for bits in (30, 54, 64, 82):
            q = ntt_prime_below(bits, 256)
            self.assertLess(q, 2 ** bits)
            self.assertEqual(q % 512, 1)
            self.assertTrue(is_prime(q))
        self.assertFalse(is_prime(3215031751))  # strong pseudoprime to bases 2, 3, 5, 7
        self.assertTrue(is_prime(2 ** 61 - 1))


class Screening(unittest.TestCase):
    def test_export_rejects_missing_or_stale_evidence(self):
        r, c = row(), candidate()
        saved = dict(candidate=c, record=to_jsonable(derive(r, c)), status='PASS',
                     attacks={name: dict(status='returned', bits=200.0) for name in MLWE_ATTACKS + ('sis',)})
        audit_record(r.__dict__, saved)
        changed = dict(saved, record=dict(saved['record'], beta_h=saved['record']['beta_h'] + 1))
        with self.assertRaisesRegex(ValueError, 'arithmetic differs'):
            audit_record(r.__dict__, changed)
        missing = dict(saved, attacks={k: v for k, v in saved['attacks'].items() if k != 'bdd_hybrid'})
        with self.assertRaisesRegex(ValueError, 'missing full attack'):
            audit_record(r.__dict__, missing)
        weak = dict(saved, attacks=dict(saved['attacks'], sis=dict(status='returned', bits=100.0)))
        with self.assertRaisesRegex(ValueError, 'did not pass'):
            audit_record(r.__dict__, weak)

    def test_failed_estimates_are_not_printed_as_valid_table_rows(self):
        r = replace(row(), profile='literature')
        rec = derive(r, candidate())
        result = dict(fields=r.__dict__, status='UNKNOWN', best=dict(record=rec))
        table = latex_tables([result])
        self.assertIn('no candidate passed (UNKNOWN)', table)
        self.assertIn('2^{-128}', table)

    def test_attack_cache_matches_instances_and_never_caches_timeouts(self):
        with tempfile.TemporaryDirectory() as directory:
            compute = mock.Mock(return_value=dict(status='returned', bits=129.5))
            identity = dict(q=1009, sd='1', attack='bdd', estimator='pinned')
            self.assertNotIn('cache_hit', _cached_attack(directory, identity, compute))
            self.assertTrue(_cached_attack(directory, identity, compute)['cache_hit'])
            self.assertEqual(compute.call_count, 1)
            _cached_attack(directory, dict(identity, q=1013), compute)
            self.assertEqual(compute.call_count, 2)
            compute.return_value = dict(status='timeout')
            for _ in range(2):
                self.assertEqual(_cached_attack(directory, dict(identity, sd='2'), compute)['status'], 'timeout')
            self.assertEqual(compute.call_count, 4)

    def test_approximations_are_monotone(self):
        q = ntt_prime_below(45, 256)
        self.assertTrue(mlwe_meets(256, 6, 6, q, 2.0, 80))
        self.assertFalse(mlwe_meets(256, 6, 6, q, 2.0, 95))
        self.assertGreater(msis_radius_limit(256, 6, 6, q, 120), msis_radius_limit(256, 6, 6, q, 140))

    def test_top_screened_candidate_passes_exact_arithmetic(self):
        r = row(N=16)
        ranked, _ = screen_row(r, dict(alpha=[2], secret_sd=[1], n=[8, 11], m=[8, 11], log_q=[40, 60]), keep=5)
        self.assertTrue(ranked)
        rec = derive(r, ranked[0])
        self.assertTrue(all(rec['checks'].values()), rec['checks'])
        attacks = {name: dict(status='returned', bits=200.0) for name in ('usvp', 'dual', 'sis', 'sis_fork')}
        self.assertEqual(evaluate(r, rec, attacks)['status'], 'PASS')

    def test_alpha_without_a_large_enough_challenge_set_is_skipped(self):
        # kappa = 256 with losses at d = 256: alpha = 2 needs log2|C| >= 519 > 401.5, alpha = 16 needs 334.
        space = dict(alpha=[2, 16], secret_sd=[1], n=[1, 1], m=[1, 1], log_q=[20, 21])
        r = replace(row(loss='with_loss'), kappa=256, seed_bits=None)
        screen_row(r, space, keep=1)
        with self.assertRaises(ValueError):
            screen_row(replace(r, log_Q_H=256), space, keep=1)

    def test_failed_instance_is_retried_at_a_lower_target(self):
        r = row(loss='with_loss', log_Q_H=60)
        low, high = required_bits(r, 256)['mlwe'], required_bits(r, 16)['mlwe']
        self.assertLess(low, high)
        q = ntt_prime_below(58, 256)
        cands = [candidate(alpha=16, gamma_c=41, q=q), candidate(alpha=256, gamma_c=41, q=q)]
        calls = []

        def estimate(record, names):
            calls.append(record['alpha'])
            bits = {name: dict(status='returned', bits=1000.0) for name in names}
            for name in names:
                if not name.startswith('sis'):
                    bits[name]['bits'] = (low + high) / 2
            return bits
        _, attempts = confirm_row(r, cands, estimate, ['usvp', 'sis_fork'], ['usvp', 'sis_fork'], 5)
        self.assertEqual(attempts[0]['stage'], 'screen attacks')
        self.assertIn('mlwe_bits', attempts[0]['evaluation']['failed'])
        self.assertIn(256, calls)
        self.assertNotIn('mlwe_bits', attempts[1]['evaluation']['failed'])

    def test_compress_pk_takes_the_largest_passing_rounding(self):
        r, cand = row(), candidate()
        record = derive(r, cand)
        self.assertTrue(all(record['checks'].values()), record['checks'])
        best = dict(candidate=cand, record=record, status='PASS',
                    attacks=dict(usvp=dict(status='returned', bits=1000.0), sis=dict(status='returned', bits=200.0)))
        limit = float(derive(r, candidate(nu_pk=25))['beta_msis'])
        calls = []

        def estimate(rec, names):
            calls.append(rec['nu_pk'])
            bits = 128 + 10 * (math.log2(limit) - math.log2(float(rec['beta_msis'])))
            return {name: dict(status='returned', bits=bits) for name in names}
        result = compress_pk(r, best, estimate)
        self.assertGreater(result['nu_pk_cap'], 25)
        self.assertEqual(derive(r, candidate(nu_pk=result['nu_pk_cap']))['beta_h'], record['beta_h'])
        self.assertNotEqual(derive(r, candidate(nu_pk=result['nu_pk_cap'] + 1))['beta_h'], record['beta_h'])
        self.assertEqual((result['record']['nu_pk'], result['status']), (25, 'PASS'))
        self.assertLessEqual(len(calls), math.ceil(math.log2(result['nu_pk_cap'] + 1)))
        self.assertIs(compress_pk(row('lhbts'), best, estimate), best)

    def test_block_size_cap_applies_only_during_the_attacks(self):
        class Real(float):
            def log2(self):
                return math.log2(self)

        def minimize(fun, bounds):
            values = {x: fun(x) for x in range(bounds[0], bounds[1] + 1)}
            if not all(map(math.isfinite, values.values())):
                raise RuntimeError('infinity - infinity')  # as SciPy's bounded search does
            return min(values, key=values.get)

        class Hybrid:
            @classmethod
            def svp_dimension_gsa(cls, d):
                min_i = d - 1754  # the limit that a block-size cap replaces
                return min_i
        original = Hybrid.__dict__['svp_dimension_gsa']
        est = SimpleNamespace(RR=Real, Integer=int, dual=SimpleNamespace(pi=math.pi, max_beta_global=1754),
                              primal=SimpleNamespace(sqrt=math.sqrt, max_beta_global=1754, PrimalHybrid=Hybrid,
                                                     minimize_scalar=minimize))
        seen = []

        def usvp():
            seen.append((est.primal.max_beta_global, est.dual.max_beta_global,
                         Hybrid.__dict__['svp_dimension_gsa'] is original))
            # zeta 0 and 1 have infinite cost; zeta 3 is the minimum.
            return {'rop': 2 ** est.primal.minimize_scalar(lambda x: [math.inf, math.inf, 5.0, 4.0, 6.0][x], (0, 4))}
        for cap, expected, status in ((None, (1754, 1754, True), 'error'), (4000, (4000, 4000, False), 'returned')):
            attacks = _run_attacks(est, {'usvp': usvp}, ['usvp'], 60, 'test', cap)
            self.assertEqual((seen[-1], attacks['usvp']['status']), (expected, status))
            self.assertEqual((est.primal.max_beta_global, est.dual.max_beta_global, est.primal.minimize_scalar),
                             (1754, 1754, minimize))
            self.assertIs(Hybrid.__dict__['svp_dimension_gsa'], original)
        self.assertEqual(attacks['usvp']['bits'], 3.0)

    def test_svp_dimension_cap_rewrites_only_the_limit(self):
        class Hybrid:
            @classmethod
            def svp_dimension_gsa(cls, d, offset=0):
                if d > 4096:
                    min_i = d - 1754
                else:
                    min_i = 0
                return min_i + offset
        capped = _svp_dimension_gsa(Hybrid.__dict__['svp_dimension_gsa'], 4000)
        self.assertEqual([Hybrid.svp_dimension_gsa(d) for d in (4000, 5000)], [0, 3246])
        Hybrid.svp_dimension_gsa = capped
        self.assertEqual([Hybrid.svp_dimension_gsa(d) for d in (4000, 5000, 9000)], [0, 1000, 5000])
        self.assertEqual(Hybrid.svp_dimension_gsa(5000, offset=1), 1001)

        class Other:
            @classmethod
            def svp_dimension_gsa(cls, d):
                return d
        with self.assertRaises(RuntimeError):
            _svp_dimension_gsa(Other.__dict__['svp_dimension_gsa'], 4000)

    def test_finite_objective_hides_infinite_costs(self):
        f = _finite_objective(lambda x: math.inf if x < 2 else float(x))
        self.assertEqual([f(x) for x in (0, 3)], [INFINITE_LOG_COST, 3.0])

    def test_settings_give_forty_rows(self):
        rows = rows_from_settings(read_json(ROOT / 'configs' / 'paper_settings.json'))
        self.assertEqual(len(rows), 40)
        self.assertEqual(len({r.name for r in rows}), 40)


if __name__ == '__main__':
    unittest.main()
