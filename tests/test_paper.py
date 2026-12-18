"""The paper's kappa = 128 parameter sets without reduction losses (Table 6)
and with them (Table 7): derivation, sizes, and an honest run."""

import math
from dataclasses import replace
from decimal import Decimal, ROUND_HALF_UP
import unittest

from lhbts.paper import (COMPARISON_N1024, DEGREE, KAPPA, NO_LOSSES, PRINTED_NO_LOSSES,
                         PRINTED_WITH_LOSSES, SETTINGS, TEXT_N1024, WITH_LOSSES,
                         paper_parameters)
from lhbts.ring import is_prime
from lhbts.sampling import DeterministicRandomSource
from lhbts.scheme import Scheme


def rows():
    for (setting, optimized), table in NO_LOSSES.items():
        for parties in table:
            yield setting, optimized, parties


def payload(params, optimized):
    """The scheme and its encoded lengths without the 21-byte wire header."""
    scheme = Scheme(params, optimized=optimized)
    lengths = scheme.encoded_lengths()
    return scheme, {key: value - lengths["header"] for key, value in lengths.items()}


def kb(size, places=1):
    """Bytes in KB (1000 bytes), rounded half up as the paper prints them."""
    return float((Decimal(size) / 1000).quantize(Decimal(1).scaleb(-places), ROUND_HALF_UP))


class PaperParameterTests(unittest.TestCase):
    """Rows without reduction losses: Table 6 for L-HBTSopt, and the rows the
    code keeps for the earlier variant without bit dropping."""

    def test_moduli(self):
        # The largest prime below 2**ceil(log q) with q = 1 mod 2d (Section 6.2).
        for setting, optimized, parties in rows():
            with self.subTest(setting=setting, optimized=optimized, parties=parties):
                log_q = NO_LOSSES[setting, optimized][parties][2]
                q = paper_parameters(optimized, parties, setting=setting).modulus
                self.assertTrue(is_prime(q))
                self.assertEqual(q % (2 * DEGREE), 1)
                self.assertEqual(q.bit_length(), log_q)
                # No larger prime of that form exists below 2**log_q.
                self.assertFalse(any(is_prime(x) for x in range(q + 2 * DEGREE, 2**log_q, 2 * DEGREE)))

    def test_variances_meet_table_2_lower_bounds(self):
        # Independent floating-point evaluation of Table 2, with widths
        # sigma = sqrt(2 pi v) for the integer variances v. The variant without
        # bit dropping uses sigma_r = sigma_r' = max(B_c, sqrt(gamma_c)) sqrt(2 pi alpha Q2).
        for setting, optimized, parties in rows():
            with self.subTest(setting=setting, optimized=optimized, parties=parties):
                n, m, _, gamma, scale, alpha, *_ = NO_LOSSES[setting, optimized][parties]
                p = paper_parameters(optimized, parties, setting=setting)
                v_sk, v_r, v_r2 = (int(v) for v in (p.secret_variance, p.nonce_variance,
                                                     p.nonce2_variance))
                # sigma_sk = k sqrt(2 pi) and, for L-HBTSopt, sigma_r' =
                # sqrt(2 pi alpha Q2 gamma_c) have integer variances exactly.
                self.assertEqual(v_sk, scale**2)
                if optimized:
                    self.assertEqual(v_r2, alpha * 2**60 * gamma)
                sigma_sk = scale * math.sqrt(2 * math.pi)
                t = (2 * SETTINGS[setting] + KAPPA) * math.log(2)
                dim = DEGREE * (n + m)
                bc = math.sqrt(sigma_sk**2 * gamma / math.pi
                               * (dim + 2 * math.sqrt(dim * gamma * t) + 2 * gamma * t))
                flood = math.sqrt(2 * math.pi * alpha * 2**60)
                need_r = (bc if optimized else max(bc, math.sqrt(gamma))) * flood
                need_r2 = flood * math.sqrt(gamma) if optimized else need_r
                sr, sr2 = math.sqrt(2 * math.pi * v_r), math.sqrt(2 * math.pi * v_r2)
                self.assertGreaterEqual(sr, need_r * (1 - 1e-12))
                self.assertLessEqual(sr, need_r * (1 + 1e-9))
                self.assertGreaterEqual(sr2, need_r2 * (1 - 1e-12))
                self.assertLessEqual(sr2, need_r2 * (1 + 1e-9))
                if optimized:
                    log_r, log_r2 = PRINTED_NO_LOSSES[setting][parties][:2]
                    self.assertEqual((round(math.log2(sr), 1), round(math.log2(sr2), 1)),
                                     (log_r, log_r2))

    def test_sizes_reproduce_table_6(self):
        # The rows were selected and sized with the bounds of Theorem 4.2.
        for setting, optimized, parties in rows():
            with self.subTest(setting=setting, optimized=optimized, parties=parties):
                scheme, sizes = payload(paper_parameters(optimized, parties, setting=setting),
                                        optimized)
                self.assertEqual(scheme.p.correctness_bits, 130 if optimized else 129)
                if optimized:
                    measured = tuple(kb(sizes[key]) for key in
                                     ("public_key", "signature", "commitment", "response"))
                    self.assertEqual(measured, PRINTED_NO_LOSSES[setting][parties][2:])

    def test_our_row_of_table_1(self):
        _, sizes = payload(paper_parameters(True, 1024), True)
        # Communication is rounded once, after adding both rounds.
        self.assertEqual((kb(sizes["public_key"]), kb(sizes["signature"]),
                          kb(sizes["commitment"] + sizes["response"])), COMPARISON_N1024)

    def test_coarse_cutoffs_do_not_fit_most_rows(self):
        # The L-HBTSopt rows were chosen with the hint bound of Theorem 4.2. With
        # the coarser cutoffs (Lemma 2.7 (3), and the hint through the Euclidean
        # bound), all but one violate q_nu2 >= 2 beta_h + 3.
        fits = set()
        for setting, optimized, parties in rows():
            if optimized:
                coarse = replace(paper_parameters(True, parties, setting=setting),
                                 coarse_bounds=True)
                try:
                    Scheme(coarse, optimized=True)
                    fits.add((setting, parties))
                except ValueError:
                    pass
        self.assertEqual(fits, {("prior-work", 64)})

    def test_full_signer_set_at_the_smallest_rows(self):
        # |SS| = N is where the (Theorem 4.2) correctness bounds are tightest.
        message = b"paper parameters"
        for optimized in (False, True):
            with self.subTest(optimized=optimized):
                self.assertFalse(paper_parameters(optimized, 4).coarse_bounds)
                scheme = Scheme(paper_parameters(optimized, 4, threshold=4), optimized=optimized)
                rng = DeterministicRandomSource(b"paper-" + bytes((optimized,)))
                pk, shares = scheme.keygen(rng)
                signers = {s.party: scheme.signer(pk, s, rng) for s in shares}
                commitments = {i: signer.sign1(b"eid", message) for i, signer in signers.items()}
                responses = {i: signer.sign2(b"eid", commitments) for i, signer in signers.items()}
                signature = scheme.combine(pk, message, commitments, responses)
                self.assertTrue(scheme.verify(pk, message, signature))
                encoded = scheme.encode_signature(signature)
                self.assertEqual(len(encoded), scheme.encoded_lengths()["signature"])
                self.assertEqual(scheme.decode_signature(encoded), signature)
                self.assertTrue(scheme.verify(scheme.decode_public_key(
                    scheme.encode_public_key(pk)), message, encoded))
                self.assertFalse(scheme.verify(pk, message + b"!", encoded))

    def test_unknown_rows_are_rejected(self):
        with self.assertRaises(ValueError):
            paper_parameters(True, 1000)
        with self.assertRaises(ValueError):
            paper_parameters(True, 1024, setting="with-losses")


def loss_rows():
    for setting, table in WITH_LOSSES.items():
        for parties in table:
            yield setting, parties


class ReductionLossParameterTests(unittest.TestCase):
    """Table 7: L-HBTSopt parameters with reduction losses, in both settings."""

    def test_moduli(self):
        for setting, parties in loss_rows():
            with self.subTest(setting=setting, parties=parties):
                log_q = WITH_LOSSES[setting][parties][2]
                q = paper_parameters(True, parties, setting=setting, losses=True).modulus
                self.assertTrue(is_prime(q))
                self.assertEqual(q % (2 * DEGREE), 1)
                self.assertEqual(q.bit_length(), log_q)
                self.assertFalse(any(is_prime(x) for x in range(q + 2 * DEGREE, 2**log_q, 2 * DEGREE)))
                # Within the C core's fused-sum arithmetic: (cols + 2) q < 2**64.
                self.assertLess((WITH_LOSSES[setting][parties][1] + 2) * q, 2**64)

    def test_variances_meet_table_2_lower_bounds(self):
        # Independent floating-point evaluation, with the targets with reduction
        # losses: eta = 2**-(kappa + 2), so t = ln(Q_max**2 * 2**(kappa + 2)).
        for setting, parties in loss_rows():
            with self.subTest(setting=setting, parties=parties):
                n, m, _, gamma, scale, alpha, *_ = WITH_LOSSES[setting][parties]
                self.assertEqual(alpha, 16 if setting == "prior-work" else 2)
                p = paper_parameters(True, parties, setting=setting, losses=True)
                v_sk, v_r, v_r2 = (int(v) for v in (p.secret_variance, p.nonce_variance,
                                                     p.nonce2_variance))
                self.assertEqual(v_sk, scale**2)
                self.assertEqual(v_r2, alpha * 2**60 * gamma)
                sigma_sk = scale * math.sqrt(2 * math.pi)
                t = (2 * SETTINGS[setting] + KAPPA + 2) * math.log(2)
                dim = DEGREE * (n + m)
                bc = math.sqrt(sigma_sk**2 * gamma / math.pi
                               * (dim + 2 * math.sqrt(dim * gamma * t) + 2 * gamma * t))
                flood = math.sqrt(2 * math.pi * alpha * 2**60)
                sr, sr2 = math.sqrt(2 * math.pi * v_r), math.sqrt(2 * math.pi * v_r2)
                self.assertGreaterEqual(sr, bc * flood * (1 - 1e-12))
                self.assertLessEqual(sr, bc * flood * (1 + 1e-9))
                self.assertAlmostEqual(sr2, flood * math.sqrt(gamma), delta=sr2 * 1e-12)
                log_r, log_r2 = PRINTED_WITH_LOSSES[setting][parties][:2]
                self.assertEqual((round(math.log2(sr), 1), round(math.log2(sr2), 1)),
                                 (log_r, log_r2))
                # The C core's sampler keeps v < 2**94 on its 256-bit path.
                self.assertLess(v_r, 2**94)

    def test_sizes_reproduce_table_7(self):
        for setting, parties in loss_rows():
            with self.subTest(setting=setting, parties=parties):
                scheme, sizes = payload(paper_parameters(True, parties, setting=setting,
                                                         losses=True), True)
                self.assertEqual(scheme.p.correctness_bits, 130)
                measured = tuple(kb(sizes[key]) for key in
                                 ("public_key", "signature", "commitment", "response"))
                self.assertEqual(measured, PRINTED_WITH_LOSSES[setting][parties][2:])

    def test_n1024_sizes_in_section_6_3(self):
        for setting, printed in TEXT_N1024.items():
            with self.subTest(setting=setting):
                _, sizes = payload(paper_parameters(True, 1024, setting=setting, losses=True), True)
                self.assertEqual((kb(sizes["signature"], 2),
                                  kb(sizes["commitment"] + sizes["response"], 2)), printed)

    def test_rows_without_losses_are_unchanged(self):
        # Reduction losses only add rows: the others keep eta = 2**-kappa and
        # their names, which are part of the parameter identifier.
        p = paper_parameters(True, 1024)
        self.assertEqual(p.name, "paper-table3-prior-work-opt-N1024")
        self.assertNotEqual(p, paper_parameters(True, 1024, losses=True))

    def test_full_signer_set_at_the_smallest_rows(self):
        message = b"paper parameters with reduction losses"
        for setting in SETTINGS:
            with self.subTest(setting=setting):
                scheme = Scheme(paper_parameters(True, 4, threshold=4, setting=setting,
                                                 losses=True), optimized=True)
                rng = DeterministicRandomSource(b"paper-losses-" + setting.encode())
                pk, shares = scheme.keygen(rng)
                signers = {s.party: scheme.signer(pk, s, rng) for s in shares}
                commitments = {i: signer.sign1(b"eid", message) for i, signer in signers.items()}
                responses = {i: signer.sign2(b"eid", commitments) for i, signer in signers.items()}
                signature = scheme.combine(pk, message, commitments, responses)
                self.assertTrue(scheme.verify(pk, message, signature))
                encoded = scheme.encode_signature(signature)
                self.assertEqual(scheme.decode_signature(encoded), signature)
                self.assertFalse(scheme.verify(pk, message + b"!", encoded))

    def test_only_l_hbtsopt_has_rows(self):
        with self.assertRaises(ValueError):
            paper_parameters(False, 4, losses=True)
        with self.assertRaises(ValueError):
            paper_parameters(True, 1000, losses=True)


if __name__ == "__main__":
    unittest.main()
