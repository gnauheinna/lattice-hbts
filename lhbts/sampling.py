"""Randomness and integer Gaussian sampling for the research implementation.

The sampler implements Algorithms 1--3 of Canonne, Kamath, and Steinke,
"The Discrete Gaussian for Differential Privacy", NeurIPS 2020, independently
from their published pseudocode:
https://proceedings.neurips.cc/paper/2020/file/b53b3a3d6ab90ce0268229151c9bde11-Supplemental.pdf

For a positive rational v, GaussianSampler(v) samples exactly with mass
proportional to exp(-x*x/(2*v)), over all integers. In particular, it neither
rounds continuous normal samples nor cuts off the tails. Its running time is
variable. Every probability is an explicit ratio of integers, used without
reduction: with v = a/b, a Laplace candidate y is accepted with probability
exp(-(|y|*t*b - a)**2 / (2*a*b*t*t)). The C core (c/gauss.c) evaluates the same
integers and consumes randomness identically, so for integer v, which is what
the schemes use, it reproduces these samples exactly.

The manuscript uses mass exp(-pi*x*x/s**2), i.e. width s = sqrt(2*pi*v). The
schemes choose integer variance parameters v (see parameters.py), so pi never
enters the sampler.

No third-party implementation code is included in this module.
"""

import hashlib
import secrets
from dataclasses import dataclass, field
from fractions import Fraction
from math import isqrt
from typing import Protocol


class RandomSource(Protocol):
    """The sole random interface used by the implementation."""

    def randbelow(self, upper: int) -> int:
        ...

    def token_bytes(self, length: int) -> bytes:
        ...


def _check_nonnegative_integer(value: int, name: str) -> None:
    if type(value) is not int or value < 0:
        raise ValueError("%s must be a nonnegative integer" % name)


class SystemRandomSource:
    """OS-backed randomness, used for ordinary key generation and signing."""

    def randbelow(self, upper: int) -> int:
        if type(upper) is not int or upper <= 0:
            raise ValueError("upper must be a positive integer")
        return secrets.randbelow(upper)

    def token_bytes(self, length: int) -> bytes:
        _check_nonnegative_integer(length, "length")
        return secrets.token_bytes(length)


class DeterministicRandomSource:
    """Reproducible SHAKE256 stream for tests and benchmarks only.

    This is deliberately not the default source. A fixed seed reproduces
    secret keys and signing randomness. Byte reads are independent of how
    callers split them into requests. Blocks use a framed seed and counter;
    this is a local test format, not a standardized DRBG construction.
    """

    _BLOCK_BYTES = 4096

    def __init__(self, seed: bytes):
        if not isinstance(seed, bytes) or not seed:
            raise ValueError("a nonempty bytes seed is required")
        self._prefix = (
            b"LHBTS/test-random/v1\x00" + len(seed).to_bytes(8, "big") + seed
        )
        self._counter = 0
        self._buffer = b""

    def token_bytes(self, length: int) -> bytes:
        _check_nonnegative_integer(length, "length")
        chunks = []
        while length:
            if not self._buffer:
                self._buffer = hashlib.shake_256(
                    self._prefix + self._counter.to_bytes(16, "big")
                ).digest(self._BLOCK_BYTES)
                self._counter += 1
            used = min(length, len(self._buffer))
            chunks.append(self._buffer[:used])
            self._buffer = self._buffer[used:]
            length -= used
        return b"".join(chunks)

    def randbelow(self, upper: int) -> int:
        if type(upper) is not int or upper <= 0:
            raise ValueError("upper must be a positive integer")
        if upper == 1:
            return 0
        bits = (upper - 1).bit_length()
        byte_count = (bits + 7) // 8
        mask = (1 << bits) - 1
        # Mask excess bits, then reject out-of-range values to avoid modulo bias.
        while True:
            candidate = int.from_bytes(self.token_bytes(byte_count), "big") & mask
            if candidate < upper:
                return candidate


def _bernoulli_unit_exp(numerator: int, denominator: int, rng: RandomSource) -> bool:
    """Bernoulli(exp(-numerator/denominator)) for 0 <= numerator <= denominator.

    The alternating exponential series is realized by the parity of a run
    whose kth continuation probability is x/k (CKS Algorithm 1). The ratio is
    used as given, not reduced, since it determines the random draws.
    """
    if not numerator:
        return True
    run = 0
    while True:
        threshold = denominator * (run + 1)
        if numerator != threshold and rng.randbelow(threshold) >= numerator:
            return run % 2 == 0
        run += 1


def _bernoulli_exp_ratio(numerator: int, denominator: int, rng: RandomSource) -> bool:
    """Exactly sample Bernoulli(exp(-numerator/denominator)), numerator >= 0."""
    whole, remainder = divmod(numerator, denominator)
    # exp(-(k+r)) = exp(-1)^k * exp(-r): all independent trials must succeed.
    for _ in range(whole):
        if not _bernoulli_unit_exp(1, 1, rng):
            return False
    return _bernoulli_unit_exp(remainder, denominator, rng)


def _discrete_laplace(scale: int, rng: RandomSource) -> int:
    """Sample with mass proportional to exp(-abs(x)/scale); scale is integer."""
    while True:
        # A geometric magnitude is decomposed into a remainder and blocks.
        while True:
            remainder = rng.randbelow(scale)
            if _bernoulli_unit_exp(remainder, scale, rng):
                break
        blocks = 0
        while _bernoulli_unit_exp(1, 1, rng):
            blocks += 1
        magnitude = blocks * scale + remainder
        negative = rng.randbelow(2) == 1
        # Zero has one representation, whereas each positive magnitude has two.
        if magnitude == 0 and negative:
            continue
        return -magnitude if negative else magnitude


@dataclass(frozen=True)
class GaussianSampler:
    """Integer Gaussian with rational variance parameter (not its exact variance)."""

    variance: Fraction
    _laplace_scale: int = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if isinstance(self.variance, bool) or not isinstance(self.variance, (int, Fraction)):
            raise ValueError("variance must be a positive rational, not a float")
        variance = Fraction(self.variance)
        if variance <= 0:
            raise ValueError("variance must be positive")
        object.__setattr__(self, "variance", variance)
        # The integer Laplace proposal scale is floor(sqrt(variance)) + 1,
        # computed without converting large rational values to floating point.
        object.__setattr__(
            self, "_laplace_scale", isqrt(variance.numerator // variance.denominator) + 1
        )

    def sample(self, rng: RandomSource) -> int:
        a, b, t = self.variance.numerator, self.variance.denominator, self._laplace_scale
        while True:
            candidate = _discrete_laplace(t, rng)
            # The Laplace proposal times the acceptance probability
            # exp(-(|candidate| - v/t)**2 / (2*v)) is proportional to
            # exp(-candidate**2 / (2*v)). With v = a/b, the exponent is
            # (|candidate|*t*b - a)**2 / (2*a*b*t*t).
            if _bernoulli_exp_ratio((abs(candidate) * t * b - a) ** 2, 2 * a * b * t * t, rng):
                return candidate
