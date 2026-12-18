"""Canonical serialization, hash-stream, and correctness-bound checks."""

from dataclasses import replace
from decimal import Decimal, localcontext
from fractions import Fraction
import hashlib
import itertools
import math
import random
import unittest

from lhbts.encoding import (BitReader, BitWriter, HashStream, frame, pack_values,
                            rice_read, rice_worst_case, rice_write, unpack_values)
from lhbts.parameters import (PI_UPPER, Bounds, Parameters, ceil_sqrt, exploratory_parameters,
                              ln_up, sqrt_up, toy_parameters)
from lhbts.scheme import Scheme


class EncodingTests(unittest.TestCase):
    def test_known_little_endian_bit_pattern(self):
        # Three 3-bit coefficients: bits 001 010 100 from low to high.
        self.assertEqual(pack_values((1, 2, 4), 5), b"\x11\x01")
        self.assertEqual(unpack_values(b"\x11\x01", 3, 5), (1, 2, 4))

    def test_exhaustive_small_roundtrips(self):
        for modulus in range(2, 12):
            for values in itertools.product(range(modulus), repeat=3):
                data = pack_values(values, modulus)
                self.assertEqual(unpack_values(data, len(values), modulus), values)

    def test_large_coefficient_roundtrip(self):
        rng = random.Random(1234)
        for modulus in (257, 65537, 8380417, 2**54 - 10751, 2**62 - 57):
            values = tuple(rng.randrange(modulus) for _ in range(13))
            data = pack_values(values, modulus)
            self.assertEqual(unpack_values(data, len(values), modulus), values)
            self.assertEqual(len(data), (len(values) * (modulus - 1).bit_length() + 7) // 8)

    def test_padding_rejects_every_unused_bit(self):
        data = pack_values((1, 2, 4), 5)
        # Nine payload bits leave bits 1..7 unused in byte two.
        for bit in range(1, 8):
            with self.assertRaises(ValueError):
                unpack_values(data[:-1] + bytes((data[-1] | (1 << bit),)), 3, 5)

    def test_rejects_values_between_modulus_and_bit_limit(self):
        for invalid in (5, 6, 7):
            with self.assertRaises(ValueError):
                unpack_values(bytes((invalid,)), 1, 5)
        for value in (-1, 5, True, 1.0):
            with self.assertRaises((ValueError, TypeError)):
                pack_values((value,), 5)

    def test_length_and_empty_encodings(self):
        self.assertEqual(pack_values((), 5), b"")
        self.assertEqual(unpack_values(b"", 0, 5), ())
        for malformed in (b"", b"\x11", b"\x11\x01\x00"):
            with self.assertRaises(ValueError):
                unpack_values(malformed, 3, 5)

    def test_integer_arguments(self):
        for modulus in (0, 1, -1, True, 3.5, "5"):
            with self.assertRaises((ValueError, TypeError)):
                pack_values((1,), modulus)
            with self.assertRaises((ValueError, TypeError)):
                unpack_values(b"\x01", 1, modulus)
        for count in (-1, True, 1.0, "1"):
            with self.assertRaises((ValueError, TypeError)):
                unpack_values(b"\x01", count, 5)
        with self.assertRaises((ValueError, TypeError)):
            unpack_values(bytearray(b"\x01"), 1, 5)

    def test_framing_is_unambiguous_and_domain_separated(self):
        self.assertNotEqual(frame(b"a", b"bc", b"d"), frame(b"a", b"b", b"cd"))
        self.assertNotEqual(frame(b"a", b"b"), frame(b"b", b"a"))
        self.assertNotEqual(frame(b"a"), frame(b"a", b""))
        self.assertNotEqual(frame(b"", b"a"), frame(b"a", b""))
        for parts in (("tag", b"payload"), (b"tag", "payload"),
                      (b"tag", bytearray(b"payload"))):
            with self.assertRaises(TypeError):
                frame(*parts)


class BitCodecTests(unittest.TestCase):
    def roundtrip(self, values, k, limit):
        writer = BitWriter()
        for value in values:
            rice_write(writer, value, k)
        reader = BitReader(writer.getvalue())
        self.assertEqual([rice_read(reader, k, limit) for _ in values], list(values))
        reader.skip_zeros_to(-(-writer.length // 8) * 8)
        reader.finish()
        return writer.length

    def test_rice_exhaustive_small_and_large_coefficients(self):
        for k in range(4):
            self.roundtrip(range(-20, 21), k, 20)
        rng = random.Random(7)
        values = [rng.randrange(-2**53, 2**53) for _ in range(200)]
        self.roundtrip(values, 46, 2**53)

    def test_rice_worst_case_holds_at_the_euclidean_bound(self):
        rng = random.Random(11)
        for count, bound, limit in ((80, 768, 768), (32, 1143, 1143), (64, 10**6, 2**19)):
            bits, k = rice_worst_case(count, bound, limit)
            for _ in range(30):
                # A random direction scaled to the l2 bound, then a spike.
                raw = [rng.gauss(0, 1) for _ in range(count)]
                norm = sum(x * x for x in raw) ** 0.5
                values = [int(x / norm * bound) for x in raw]
                self.assertLessEqual(sum(x * x for x in values), bound * bound)
                self.assertLessEqual(self.roundtrip(values, k, limit), bits)
            spike = [min(bound, limit)] + [0] * (count - 1)
            self.assertLessEqual(self.roundtrip(spike, k, limit), bits)
            # Equal magnitudes maximize the l1 norm for a given l2 norm.
            flat = [ceil_sqrt(Fraction(bound * bound, count)) - 1] * count
            self.assertLessEqual(self.roundtrip(flat, k, limit), bits)

    def test_rice_rejects_out_of_bound_and_truncated_inputs(self):
        writer = BitWriter()
        rice_write(writer, 21, 2)
        with self.assertRaises(ValueError):
            rice_read(BitReader(writer.getvalue()), 2, 20)
        with self.assertRaises(ValueError):
            rice_read(BitReader(b""), 2, 20)
        # An all-ones stream is an unterminated unary run.
        with self.assertRaises(ValueError):
            rice_read(BitReader(b"\xff" * 8), 0, 20)

    def test_bit_reader_padding_and_trailing_data(self):
        writer = BitWriter()
        writer.write(5, 3)
        writer.pad_to(12)
        data = writer.getvalue()
        self.assertEqual(len(data), 2)
        reader = BitReader(data)
        self.assertEqual(reader.read(3), 5)
        reader.skip_zeros_to(12)
        reader.finish()
        for bad in (data + b"\x00", bytes((data[0] | 8,)) + data[1:]):
            reader = BitReader(bad)
            reader.read(3)
            with self.assertRaises(ValueError):
                reader.skip_zeros_to(12)
                reader.finish()
        with self.assertRaises(ValueError):
            BitWriter().write(8, 3)
        with self.assertRaises(ValueError):
            writer.pad_to(4)

    def test_challenge_ranking_is_a_bijection(self):
        p = replace(toy_parameters(), degree=8, challenge_weight=3)
        scheme = Scheme(p, optimized=False)
        self.assertEqual(scheme.challenge_space, 56 * 8)
        seen = set()
        for value in range(scheme.challenge_space):
            writer = BitWriter()
            writer.write(value, scheme.challenge_bits)
            c = scheme._decode_challenge(BitReader(writer.getvalue()))
            scheme._challenge(c)
            seen.add(c)
            again = BitWriter()
            scheme._encode_challenge(again, c)
            self.assertEqual(again.getvalue(), writer.getvalue())
        self.assertEqual(len(seen), scheme.challenge_space)


class HashStreamTests(unittest.TestCase):
    def test_chunking_and_growth_match_shake_prefix(self):
        data = frame(b"test", b"payload")
        stream = HashStream(data)
        lengths = (1, 0, 7, 248, 3, 0, 512, 1027)
        actual = b"".join(stream.token_bytes(n) for n in lengths)
        self.assertEqual(actual, hashlib.shake_256(data).digest(sum(lengths)))
        self.assertEqual(HashStream(data).token_bytes(sum(lengths)), actual)

    def test_invalid_counts_do_not_rewind_stream(self):
        stream = HashStream(b"test")
        prefix = stream.token_bytes(5)
        for invalid in (-1, True, 0.5, "2"):
            with self.assertRaises((ValueError, TypeError)):
                stream.token_bytes(invalid)
        self.assertEqual(prefix + stream.token_bytes(10), hashlib.shake_256(b"test").digest(15))

    def test_rejection_sampling_discards_out_of_range_candidates(self):
        class FixedStream(HashStream):
            def __init__(self, candidates):
                self.candidates = iter(candidates)
                self.calls = 0

            def token_bytes(self, count):
                self.calls += 1
                return next(self.candidates).to_bytes(count, "little")

        stream = FixedStream((7, 6, 5, 4))
        self.assertEqual(stream.randbelow(5), 4)
        self.assertEqual(stream.calls, 4)
        # The low k bits are used, with no modulo bias.
        self.assertEqual(FixedStream((255, 250)).randbelow(5), 2)
        self.assertEqual(FixedStream((255,)).randbelow(256), 255)

    def test_degenerate_and_invalid_bounds(self):
        stream = HashStream(b"test")
        self.assertEqual(stream.randbelow(1), 0)
        self.assertEqual(stream.token_bytes(8), hashlib.shake_256(b"test").digest(8))
        for bound in (0, -1, True, 2.0, "2"):
            with self.assertRaises((ValueError, TypeError)):
                stream.randbelow(bound)


class ParameterTests(unittest.TestCase):
    def test_rational_ceiling_square_root(self):
        for numerator in range(101):
            for denominator in range(1, 13):
                value = Fraction(numerator, denominator)
                upper = ceil_sqrt(value)
                self.assertGreaterEqual(upper * upper, value)
                if upper:
                    self.assertLess((upper - 1) ** 2, value)
        large = 2**200 + 17
        self.assertEqual(ceil_sqrt(Fraction(large**2)), large)
        self.assertEqual(ceil_sqrt(Fraction(large**2 + 1)), large + 1)
        self.assertEqual(ceil_sqrt(Fraction(large**2 - 1)), large)
        with self.assertRaises(ValueError):
            ceil_sqrt(Fraction(-1, 3))

    def test_rational_sqrt_and_log_enclosures(self):
        # sqrt_up is an upper bound at most 2**-64 above the square root.
        for value in (Fraction(0), Fraction(2), Fraction(10**30 + 7, 3), Fraction(1, 7)):
            upper = sqrt_up(value)
            self.assertGreaterEqual(upper * upper, value)
            lower = upper - Fraction(1, 2**64)
            self.assertTrue(lower < 0 or lower * lower < value)
        # ln_up is an upper bound at most 10**-49 above the logarithm.
        with localcontext() as ctx:
            ctx.prec = 90
            for value in (1, 2, 5120, 10**9):
                exact = Fraction(Decimal(value).ln())
                self.assertGreater(ln_up(value), exact + Fraction(1, 10**80))
                self.assertLess(ln_up(value) - exact, Fraction(1, 10**49))

    def test_pi_upper_bound_by_independent_rational_series(self):
        # PI_UPPER must exceed pi, so the bounds never undershoot.
        # Machin's identity: pi = 16*atan(1/5) - 4*atan(1/239).
        # Consecutive alternating-series partial sums give certified bounds.
        def arctan_interval(inverse):
            total = Fraction(0)
            k = 0
            while True:
                term = Fraction(1, (2*k + 1) * inverse**(2*k + 1))
                signed = term if k % 2 == 0 else -term
                if term < Fraction(1, 10**100):
                    return min(total, total + signed), max(total, total + signed)
                total += signed
                k += 1

        low5, high5 = arctan_interval(5)
        low239, high239 = arctan_interval(239)
        pi_low = 16 * low5 - 4 * high239
        pi_high = 16 * high5 - 4 * low239
        self.assertGreater(PI_UPPER, pi_high)
        self.assertLess(PI_UPPER - pi_low, Fraction(1, 10**80))

    @staticmethod
    def theorem_4_2(p, optimized):
        # Independent floating-point evaluation of Table 2 / Theorem 4.2.
        t = p.correctness_bits * math.log(2)
        ds, dn, n = p.degree * (p.rows + p.cols), p.degree * p.rows, p.parties
        # Widths sqrt(2 pi v) from the integer variances.
        sr, sr2, sk = (math.sqrt(2 * math.pi * int(v))
                       for v in (p.nonce_variance, p.nonce2_variance, p.secret_variance))
        tau2 = lambda s, d: s * math.sqrt(n / (2 * math.pi) * (d + 2 * math.sqrt(d * t) + 2 * t))
        tau_inf = lambda s, d: s * math.sqrt(n / math.pi * (math.log(2 * d) + t))
        key = p.challenge_weight * sk * math.sqrt(ds)
        if not optimized:
            return tau2(sr, ds + p.degree) + key, 0.0, 0.0
        e1, e2, epk = (1 << p.nu1) - 1, (1 << p.nu2) - 1, (1 << p.nu_pk) - 1
        response = tau2(sr, ds) + key + math.sqrt(dn) * (n * e1 + e2 + p.challenge_weight * epk)
        hint = (tau_inf(sr, dn) + key + n * e1 + p.challenge_weight * epk) / (1 << p.nu2)
        return response, tau2(sr2, p.degree), hint

    def test_bounds_follow_theorem_4_2(self):
        toy = toy_parameters(parties=4, threshold=2)
        cases = (toy, replace(toy, nu_pk=3), replace(toy, nu1=0, nu2=0),
                 replace(toy, correctness_bits=40), exploratory_parameters())
        for p in cases:
            for optimized in (False, True):
                with self.subTest(p=p, optimized=optimized):
                    bounds = p.bounds(optimized)
                    response, nonce2, hint = self.theorem_4_2(p, optimized)
                    self.assertEqual(bounds.response, math.ceil(response))
                    self.assertEqual(bounds.nonce2, math.ceil(nonce2))
                    self.assertEqual(bounds.hint, math.ceil(hint) + 1 if optimized else 0)

    def test_hand_computed_theorem_4_2_bounds(self):
        p = toy_parameters(parties=4, threshold=2)
        # Variances (3, 163, 11), t_cor = 128 ln 2. In terms of v, tau_2 is
        # sqrt(v k (D + 2 sqrt(D t) + 2 t)) and tau_inf is sqrt(2 v k (ln 2D + t)):
        # tau_2(163, 4, 64) = 505.65, K = 4 sqrt(2 pi 3 64) = 138.93,
        # sqrt(32)*(4*3 + 63) = 424.26, tau_2(11, 4, 16) = 108.75 and
        # tau_inf(163, 4, 32) = 348.02, so beta_h = ceil((348.02+138.93+12)/64)+1.
        self.assertEqual(p.bounds(True), Bounds(1069, 109, 9))
        # tau_2(163, 4, 80) + K = 526.99 + 138.93.
        self.assertEqual(p.bounds(False), Bounds(666, 0, 0))

    def test_hand_computed_coarse_bounds(self):
        p = toy_parameters(parties=4, threshold=2)
        coarse = replace(p, coarse_bounds=True)
        # ds=64, key term ceil(4 sqrt(2 pi 3 64))=139, nonce term
        # ceil(sqrt(2 pi 163 4 64))=513, rounding ceil(75*sqrt(32))=425, and
        # z2 term ceil(sqrt(2 pi 11 4 16))=67; hint ceil((652+12)/64)+1.
        self.assertEqual(coarse.bounds(True), Bounds(1077, 67, 12))
        # Without dropping, ceil(sqrt(2 pi 163 4 80))=573 and the key term is 139.
        self.assertEqual(coarse.bounds(False), Bounds(712, 0, 0))
        # coarse_bounds ignores correctness_bits.
        self.assertEqual(replace(coarse, correctness_bits=7).bounds(True), coarse.bounds(True))

    def test_hand_computed_public_key_rounding_bounds(self):
        p = replace(toy_parameters(parties=4, threshold=2), nu_pk=3, coarse_bounds=True)
        # The key error adds gamma_c*(2**3-1) = 28 to the rounding error
        # (4*3 + 63 + 28 = 103) and to the hint: ceil((652+12+28)/64)+1 = 12.
        self.assertEqual(p.bounds(True), Bounds(652 + 583, 67, 12))
        # The base construction ignores nu_pk.
        self.assertEqual(p.bounds(False), Bounds(712, 0, 0))
        # Theorem 4.2 adds the same 28 to (4) and (6): ceil(1068.84 + 28*sqrt(32))
        # and ceil((348.02 + 138.93 + 12 + 28)/64) + 1.
        self.assertEqual(replace(p, coarse_bounds=False).bounds(True), Bounds(1228, 109, 10))

    def test_zero_bit_drop_has_no_rounding_term(self):
        p = replace(toy_parameters(parties=4, threshold=2), nu1=0, nu2=0, coarse_bounds=True)
        self.assertEqual(p.bounds(True), Bounds(652, 67, 653))

    def test_invalid_correctness_parameters(self):
        for change in ({"correctness_bits": 0}, {"correctness_bits": True},
                       {"coarse_bounds": 1}, {"correctness_bits": 1025}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                replace(toy_parameters(), **change)

    def test_parameter_roundtrip(self):
        for p in (toy_parameters(), exploratory_parameters()):
            self.assertEqual(Parameters.from_dict(p.to_dict()), p)

    def test_reject_invalid_parameters(self):
        changes = ({"degree": 3}, {"degree": True}, {"modulus": 15},
                   {"modulus": 2**64 + 13}, {"rows": 0}, {"cols": 0},
                   {"parties": 0}, {"threshold": 0}, {"threshold": 6},
                   {"parties": 65537}, {"challenge_weight": 0},
                   {"challenge_weight": 17}, {"nu1": -1}, {"nu2": 17},
                   {"nu_pk": -1}, {"nu_pk": 17}, {"nu_pk": True},
                   {"seed_bytes": 15}, {"seed_bytes": 129}, {"name": ""},
                   {"secret_variance": "0"}, {"nonce_variance": "-1"},
                   {"nonce2_variance": "NaN"}, {"secret_variance": "1/2"},
                   {"secret_variance": 4}, {"nonce_variance": "007"},
                   {"nonce_variance": "1e3"}, {"nonce2_variance": "\uff11"})
        for change in changes:
            with self.subTest(change=change), self.assertRaises((ValueError, TypeError)):
                replace(toy_parameters(), **change)


if __name__ == "__main__":
    unittest.main()
