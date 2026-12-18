"""Independent arithmetic identities, backend cross-checks, and rounding edges."""

import random
import unittest

from lhbts.ring import Ring, centered, is_prime, round_coeff, round_poly, rounded_modulus


class RingTests(unittest.TestCase):
    def test_negacyclic_relation(self):
        for backend in ("ntt", "schoolbook"):
            ring = Ring(8, 97, backend)
            x7 = (0,) * 7 + (1,)
            x = (0, 1) + (0,) * 6
            self.assertEqual(ring.mul(x7, x), (96,) + (0,) * 7)

    def test_constant_ring(self):
        for backend in ("auto", "schoolbook"):
            ring = Ring(1, 17, backend)
            self.assertEqual(ring.mul((4,), (5,)), (3,))

    def test_ntt_against_independent_schoolbook(self):
        rng = random.Random(87210)
        for n, q in ((2, 17), (8, 97), (16, 12289), (256, 8380417),
                     (256, 2**54 - 10751), (256, 2**58 - 13823)):
            fast, slow = Ring(n, q, "ntt"), Ring(n, q, "schoolbook")
            for _ in range(3):
                a = tuple(rng.randrange(-q, 2 * q) for _ in range(n))
                b = tuple(rng.randrange(-q, 2 * q) for _ in range(n))
                self.assertEqual(fast.mul(a, b), slow.mul(a, b))

    def test_auto_fallback(self):
        ring = Ring(8, 19)
        self.assertEqual(ring.backend, "schoolbook")
        self.assertEqual(ring.mul((0, 1) + (0,) * 6, (0,) * 7 + (1,)),
                         (18,) + (0,) * 7)
        with self.assertRaises(ValueError):
            Ring(8, 19, "ntt")

    def test_distributivity_and_associativity(self):
        rng = random.Random(771)
        for backend in ("ntt", "schoolbook"):
            ring = Ring(8, 97, backend)
            for _ in range(10):
                a, b, c = [tuple(rng.randrange(97) for _ in range(8)) for _ in range(3)]
                self.assertEqual(ring.mul(a, ring.add(b, c)),
                                 ring.add(ring.mul(a, b), ring.mul(a, c)))
                self.assertEqual(ring.mul(ring.mul(a, b), c),
                                 ring.mul(a, ring.mul(b, c)))

    def test_matrix_vector(self):
        ring = Ring(2, 17)
        matrix = (((1, 0), (0, 1)), ((2, 0), (0, 3)))
        self.assertEqual(ring.matvec(matrix, ((1, 2), (3, 4))), ((14, 5), (7, 13)))
        self.assertEqual(ring.vec_sub(((1, 2),), ((3, 4),)), ((15, 15),))
        self.assertEqual(ring.vec_add(((1, 2),), ((3, 4),)), ((4, 6),))
        self.assertEqual(ring.scale((1, -2), -3), (14, 6))

    def test_invalid_parameters_and_shapes(self):
        for n, q in ((0, 17), (3, 17), (8, 2), (8, 15), (8, 341550071728321)):
            with self.assertRaises(ValueError):
                Ring(n, q)
        with self.assertRaises(ValueError):
            Ring(8, 2**64 + 13)
        with self.assertRaises(TypeError):
            Ring(True, 17)
        ring = Ring(2, 17)
        with self.assertRaises(ValueError):
            ring.mul((1,), (2, 3))
        with self.assertRaises(TypeError):
            ring.normalize((1.5, 3))
        with self.assertRaises(ValueError):
            ring.vec_add(((1, 2),), ())
        with self.assertRaises(ValueError):
            ring.matvec((((1, 2), (3, 4)),), ((1, 2),))

    def test_primality(self):
        for p in (2, 3, 97, 8380417, 2**61 - 1, 18446744073709551557):
            self.assertTrue(is_prime(p))
        for composite in (-1, 0, 1, 4, 561, 3215031751, 341550071728321,
                          3825123056546413051, 2**64 - 1):
            self.assertFalse(is_prime(composite))


class RoundingTests(unittest.TestCase):
    def test_centered_even_tie(self):
        self.assertEqual([centered(i, 4) for i in range(4)], [0, 1, 2, -1])
        self.assertEqual(centered(-2, 4), 2)
        self.assertEqual([centered(i, 5) for i in range(5)], [0, 1, 2, -2, -1])

    def test_rounding_exact_ties_and_wrap(self):
        # q=31, b=8: x=28 rounds to q_nu=4, then wraps to zero.
        self.assertEqual(rounded_modulus(31, 3), 4)
        self.assertEqual(round_coeff(28, 31, 3), 0)
        self.assertEqual(round_coeff(4, 31, 3), 1)
        self.assertEqual(round_coeff(-1, 31, 3), 0)
        # Positive q-b*q_nu makes the wrap error larger than b/2.
        self.assertEqual(rounded_modulus(19, 3), 2)
        self.assertEqual(round_coeff(12, 19, 3), 0)
        self.assertEqual(abs(centered(8 * round_coeff(12, 19, 3) - 12, 19)), 7)
        self.assertEqual(round_poly((1, 4, 28), 31, 3), (0, 1, 0))

    def test_exhaustive_reconstruction_bound(self):
        for q in range(3, 102, 2):
            for nu in range(q.bit_length()):
                if rounded_modulus(q, nu) < 2:
                    continue
                for a in range(q):
                    error = centered((1 << nu) * round_coeff(a, q, nu) - a, q)
                    self.assertLessEqual(abs(error), (1 << nu) - 1)

    def test_rounding_lift_invariance_and_zero_drop(self):
        for q in (17, 31, 97):
            for a in range(q):
                self.assertEqual(round_coeff(a, q, 0), a)
                self.assertEqual(round_coeff(a + 9 * q, q, 2), round_coeff(a, q, 2))

    def test_reject_invalid_rounding(self):
        for q, nu in ((1, 0), (17, -1), (17, 5)):
            with self.assertRaises(ValueError):
                round_coeff(2, q, nu)
        with self.assertRaises(TypeError):
            round_coeff(2, 17, 1.5)


if __name__ == "__main__":
    unittest.main()
