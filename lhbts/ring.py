"""Exact arithmetic in Z_q[X]/(X^n + 1), using Python integers.

Polynomials and vectors are immutable tuples.  Coefficients returned by ring
operations are canonical residues; ``centered`` is used only when taking norms.
The optional negacyclic NTT is an arithmetic optimization, not a different ring.
"""

from dataclasses import dataclass, field
from functools import lru_cache
from typing import Sequence, Tuple

Poly = Tuple[int, ...]
Vector = Tuple[Poly, ...]


def _integer(value: int, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError("%s must be an integer" % name)
    return value


def _modulus(modulus: int) -> int:
    _integer(modulus, "modulus")
    if modulus < 2:
        raise ValueError("modulus must be at least 2")
    return modulus


def is_prime(value: int) -> bool:
    """Deterministic Miller--Rabin primality test for integers below 2**64.

    The seven bases below suffice over this range.  Larger moduli are rejected,
    rather than silently treated as prime by a probabilistic test.
    """
    _integer(value, "value")
    if value >= 1 << 64:
        raise ValueError("primality validation supports moduli below 2**64")
    if value < 2:
        return False
    for small in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if value % small == 0:
            return value == small
    odd, powers = value - 1, 0
    while odd % 2 == 0:
        odd //= 2
        powers += 1
    for base in (2, 325, 9375, 28178, 450775, 9780504, 1795265022):
        if base % value == 0:
            continue
        x = pow(base, odd, value)
        if x in (1, value - 1):
            continue
        for _ in range(powers - 1):
            x = x * x % value
            if x == value - 1:
                break
        else:
            return False
    return True


def centered(x: int, modulus: int) -> int:
    """Return the representative in (-modulus/2, modulus/2].

    In particular, for even rounded moduli the midpoint has positive sign.
    """
    _integer(x, "coefficient")
    _modulus(modulus)
    residue = x % modulus
    return residue - modulus if 2 * residue > modulus else residue


def rounded_modulus(q: int, nu: int) -> int:
    """floor(q / 2**nu + 1/2), computed without floating point."""
    _modulus(q)
    _integer(nu, "nu")
    if nu < 0:
        raise ValueError("nu must be nonnegative")
    scale = 1 << nu
    return (q + scale // 2) // scale


def round_coeff(x: int, q: int, nu: int) -> int:
    """Canonical rounded high part modulo q_nu (manuscript rounding).

    First reduce modulo q into [0,q-1], round ties upward, then reduce modulo
    q_nu.  This last reduction matters at the modular boundary.
    """
    _integer(x, "coefficient")
    q_high = rounded_modulus(q, nu)
    if q_high < 2:
        raise ValueError("rounding must leave a modulus of at least 2")
    scale = 1 << nu
    return ((x % q + scale // 2) // scale) % q_high


def round_poly(poly: Sequence[int], q: int, nu: int) -> Poly:
    return tuple(round_coeff(x, q, nu) for x in poly)


@lru_cache(maxsize=32)
def _ntt_plan(n: int, q: int):
    """Cache only public transform parameters; never cache secret operands."""
    # If q == 1 mod 2n, a nonzero base raised to (q-1)/(2n) has order
    # dividing 2n.  psi**n == -1 establishes that its order is exactly 2n.
    exponent = (q - 1) // (2 * n)
    base = 2
    while True:
        psi = pow(base, exponent, q)
        if pow(psi, n, q) == q - 1:
            break
        base += 1
    psi_inv = pow(psi, -1, q)
    twist = [1] * n
    untwist = [1] * n
    for i in range(1, n):
        twist[i] = twist[i - 1] * psi % q
        untwist[i] = untwist[i - 1] * psi_inv % q
    # psi has order 2n; omega=psi^2 has order n for the cyclic transform.
    omega = psi * psi % q
    omega_inv = pow(omega, -1, q)
    forward, inverse = [], []
    size = 2
    while size <= n:
        forward.append(pow(omega, n // size, q))
        inverse.append(pow(omega_inv, n // size, q))
        size *= 2
    return tuple(twist), tuple(untwist), tuple(forward), tuple(inverse), pow(n, -1, q)


def _cyclic_ntt(values: Sequence[int], q: int, stage_roots: Sequence[int]):
    # Both directions use these butterflies with different roots. The caller
    # applies the factor 1/n after an inverse transform.
    a = list(values)
    n = len(a)
    j = 0
    # Bit-reversed input order lets successive stages combine adjacent blocks.
    for i in range(1, n):
        bit = n >> 1
        while j & bit:
            j ^= bit
            bit >>= 1
        j ^= bit
        if i < j:
            a[i], a[j] = a[j], a[i]
    size = 2
    for root in stage_roots:
        # This stage combines pairs of half-size transforms using butterflies.
        half = size // 2
        for offset in range(0, n, size):
            w = 1
            for j in range(offset, offset + half):
                left, right = a[j], a[j + half] * w % q
                a[j] = (left + right) % q
                a[j + half] = (left - right) % q
                w = w * root % q
        size *= 2
    return a


@dataclass(frozen=True)
class Ring:
    """Negacyclic ring with validated prime modulus and selectable backend.

    ``auto`` uses an NTT when 2n divides q-1 and schoolbook otherwise.  Explicit
    ``ntt`` rejects incompatible moduli.  Inputs may use any integer lifts.
    """

    n: int
    q: int
    backend: str = "auto"
    zero: Poly = field(init=False, repr=False, compare=False)

    def __post_init__(self):
        _integer(self.n, "ring degree")
        _integer(self.q, "modulus")
        if self.n < 1 or self.n & (self.n - 1):
            raise ValueError("ring degree must be a positive power of two")
        if self.q < 3 or self.q % 2 == 0 or not is_prime(self.q):
            raise ValueError("ring modulus must be an odd prime below 2**64")
        if self.backend not in ("auto", "ntt", "schoolbook"):
            raise ValueError("backend must be auto, ntt, or schoolbook")
        can_ntt = (self.q - 1) % (2 * self.n) == 0
        if self.backend == "ntt" and not can_ntt:
            raise ValueError("NTT requires q == 1 (mod 2n)")
        if self.backend == "auto":
            object.__setattr__(self, "backend", "ntt" if can_ntt else "schoolbook")
        object.__setattr__(self, "zero", (0,) * self.n)

    def normalize(self, poly: Sequence[int]) -> Poly:
        # Accept signed samples and other integer representatives at arithmetic
        # boundaries; return the unique coefficient tuple in [0, q).
        values = tuple(poly)
        if len(values) != self.n:
            raise ValueError("polynomial must contain exactly %d coefficients" % self.n)
        return tuple(_integer(x, "coefficient") % self.q for x in values)

    def add(self, a: Sequence[int], b: Sequence[int]) -> Poly:
        a, b = self.normalize(a), self.normalize(b)
        return tuple((x + y) % self.q for x, y in zip(a, b))

    def sub(self, a: Sequence[int], b: Sequence[int]) -> Poly:
        a, b = self.normalize(a), self.normalize(b)
        return tuple((x - y) % self.q for x, y in zip(a, b))

    def scale(self, a: Sequence[int], scalar: int) -> Poly:
        # Multiply by an integer field element, such as a Lagrange coefficient.
        # Multiplication by a polynomial challenge instead uses mul().
        scalar = _integer(scalar, "scalar") % self.q
        return tuple(x * scalar % self.q for x in self.normalize(a))

    def mul_schoolbook(self, a: Sequence[int], b: Sequence[int]) -> Poly:
        """Reference convolution with X**n = -1; independent of the NTT."""
        a, b = self.normalize(a), self.normalize(b)
        out = [0] * self.n
        for i, left in enumerate(a):
            for j, right in enumerate(b):
                if i + j < self.n:
                    out[i + j] += left * right
                else:
                    # X^(n+k) = -X^k: wrapping a product term flips its sign.
                    out[i + j - self.n] -= left * right
        return tuple(x % self.q for x in out)

    def mul(self, a: Sequence[int], b: Sequence[int]) -> Poly:
        if self.backend == "schoolbook":
            return self.mul_schoolbook(a, b)
        a, b = self.normalize(a), self.normalize(b)
        twist, untwist, forward, inverse, n_inv = _ntt_plan(self.n, self.q)
        # Multiplying coefficient i by psi^i turns negacyclic multiplication
        # into cyclic convolution. Transform, multiply pointwise, then invert.
        a_ntt = _cyclic_ntt([x * w % self.q for x, w in zip(a, twist)], self.q, forward)
        b_ntt = _cyclic_ntt([x * w % self.q for x, w in zip(b, twist)], self.q, forward)
        out = _cyclic_ntt([x * y % self.q for x, y in zip(a_ntt, b_ntt)], self.q, inverse)
        # Normalize the inverse transform and undo the initial twist.
        return tuple(x * n_inv * w % self.q for x, w in zip(out, untwist))

    def vec_add(self, a: Sequence[Sequence[int]], b: Sequence[Sequence[int]]) -> Vector:
        a, b = tuple(a), tuple(b)
        if len(a) != len(b):
            raise ValueError("vector dimensions do not match")
        return tuple(self.add(x, y) for x, y in zip(a, b))

    def vec_sub(self, a: Sequence[Sequence[int]], b: Sequence[Sequence[int]]) -> Vector:
        a, b = tuple(a), tuple(b)
        if len(a) != len(b):
            raise ValueError("vector dimensions do not match")
        return tuple(self.sub(x, y) for x, y in zip(a, b))

    def matvec(self, matrix: Sequence[Sequence[Sequence[int]]], vector: Sequence[Sequence[int]]) -> Vector:
        # Ordinary row-dot-vector structure, with polynomial ring products.
        vector = tuple(self.normalize(poly) for poly in vector)
        rows = tuple(tuple(row) for row in matrix)
        if any(len(row) != len(vector) for row in rows):
            raise ValueError("matrix and vector dimensions do not match")
        out = []
        for row in rows:
            total = self.zero
            for coefficient, value in zip(row, vector):
                total = self.add(total, self.mul(coefficient, value))
            out.append(total)
        return tuple(out)
