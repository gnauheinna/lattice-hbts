"""Deterministic checks and distribution smoke tests, not a proof of randomness."""

import math
import unittest
from collections import Counter
from fractions import Fraction

from lhbts.sampling import (
    DeterministicRandomSource,
    GaussianSampler,
    SystemRandomSource,
    _bernoulli_exp_ratio,
)


class ScriptedRandom:
    def __init__(self, values):
        self.values = iter(values)

    def randbelow(self, upper):
        value = next(self.values)
        assert 0 <= value < upper
        return value

    def token_bytes(self, length):
        raise AssertionError("unexpected byte request")


class RandomSourceTests(unittest.TestCase):
    def test_stream_reproducibility_and_chunking(self):
        direct = DeterministicRandomSource(b"replay").token_bytes(10000)
        chunked = DeterministicRandomSource(b"replay")
        self.assertEqual(
            direct, chunked.token_bytes(3) + chunked.token_bytes(4097) + chunked.token_bytes(5900)
        )
        self.assertNotEqual(direct[:64], DeterministicRandomSource(b"another").token_bytes(64))
        self.assertEqual(chunked.token_bytes(0), b"")

    def test_uniform_range_including_large_integers(self):
        rng = DeterministicRandomSource(b"uniform-ranges")
        for upper in [1, 2, 3, 257, (1 << 170) + 23]:
            values = [rng.randbelow(upper) for _ in range(300)]
            self.assertTrue(all(0 <= value < upper for value in values))
            if upper > 1:
                self.assertGreater(len(set(values)), 1)
        counts = Counter(rng.randbelow(3) for _ in range(12000))
        self.assertTrue(all(abs(counts[i] - 4000) < 250 for i in range(3)))

    def test_source_validation(self):
        for source in [SystemRandomSource(), DeterministicRandomSource(b"validation")]:
            for bad in [0, -1, True, 1.5]:
                with self.assertRaises(ValueError):
                    source.randbelow(bad)
            for bad in [-1, True, 1.5]:
                with self.assertRaises(ValueError):
                    source.token_bytes(bad)
        for seed in [b"", "not-bytes", 5]:
            with self.assertRaises(ValueError):
                DeterministicRandomSource(seed)
        self.assertEqual(len(SystemRandomSource().token_bytes(37)), 37)


class GaussianSamplingTests(unittest.TestCase):
    def test_bernoulli_exact_branches(self):
        # Bernoulli(exp(-numerator/denominator)).
        self.assertTrue(_bernoulli_exp_ratio(0, 1, ScriptedRandom([])))
        # x=1 forces the first continuation; stopping after it returns false.
        self.assertFalse(_bernoulli_exp_ratio(1, 1, ScriptedRandom([1])))
        # Continuing twice and then stopping returns true.
        self.assertTrue(_bernoulli_exp_ratio(1, 1, ScriptedRandom([0, 1])))
        # The whole-number factor rejects without evaluating a fractional factor.
        self.assertFalse(_bernoulli_exp_ratio(7, 2, ScriptedRandom([1])))

    def test_bernoulli_probabilities(self):
        rng = DeterministicRandomSource(b"exp-probabilities")
        for numerator, denominator in [(1, 3), (1, 1), (5, 2)]:
            rate = sum(_bernoulli_exp_ratio(numerator, denominator, rng)
                       for _ in range(12000)) / 12000
            self.assertLess(abs(rate - math.exp(-numerator / denominator)), 0.02)

    def test_small_gaussian_against_discrete_mass_function(self):
        rng = DeterministicRandomSource(b"integer-gaussian-pmf")
        sampler = GaussianSampler(Fraction(1, 2))
        count = 20000
        observations = Counter(sampler.sample(rng) for _ in range(count))
        normalizer = sum(math.exp(-k * k) for k in range(-12, 13))
        for k in range(-3, 4):
            expected = math.exp(-k * k) / normalizer
            self.assertLess(abs(observations[k] / count - expected), 0.015)
        self.assertLess(abs(sum(k * n for k, n in observations.items()) / count), 0.025)

    def test_integer_variance_against_discrete_mass_function(self):
        # The schemes use integer variances; v = 2 has mass exp(-k*k/4).
        rng = DeterministicRandomSource(b"integer-variance-pmf")
        sampler = GaussianSampler(2)
        count = 20000
        observations = Counter(sampler.sample(rng) for _ in range(count))
        normalizer = sum(math.exp(-k * k / 4) for k in range(-20, 21))
        for k in range(-5, 6):
            expected = math.exp(-k * k / 4) / normalizer
            self.assertLess(abs(observations[k] / count - expected), 0.012)

    def test_paper_scale_variance(self):
        # sigma_r ~ 2**41.8 means v ~ 2**81; the sample variance must match it.
        rng = DeterministicRandomSource(b"paper-scale-variance")
        v = 2336256913154302332304130
        samples = [GaussianSampler(v).sample(rng) for _ in range(4000)]
        self.assertLess(abs(sum(x * x for x in samples) / len(samples) / v - 1), 0.08)
        self.assertLess(abs(sum(samples) / len(samples)) / math.sqrt(v), 0.05)

    def test_variance_validation(self):
        for bad in [0, -1, 1.0, True, "2"]:
            with self.assertRaises(ValueError):
                GaussianSampler(bad)

    def test_huge_variance_keeps_integer_resolution(self):
        # A float-based normal sampler cannot resolve unit differences at this scale.
        rng = DeterministicRandomSource(b"very-wide-gaussian")
        sampler = GaussianSampler(1 << 177)
        samples = [sampler.sample(rng) for _ in range(120)]
        self.assertTrue(all(type(x) is int for x in samples))
        self.assertTrue(any(abs(x) > 1 << 80 for x in samples))
        self.assertEqual({x % 2 for x in samples}, {0, 1})
        self.assertEqual({x > 0 for x in samples}, {False, True})


if __name__ == "__main__":
    unittest.main()
