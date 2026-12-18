"""Canonical byte framing and bounded fixed-bit coefficient encoding."""

import hashlib
from math import isqrt


def frame(tag: bytes, *parts: bytes) -> bytes:
    # Length prefixes distinguish (b"ab", b"c") from (b"a", b"bc").
    # The tag separates uses such as message, challenge, and mask hashing.
    if not isinstance(tag, bytes) or any(not isinstance(p, bytes) for p in parts):
        raise TypeError("framing accepts bytes only")
    return b"LHBTS-reference-v1\x00" + b"".join(
        len(p).to_bytes(8, "big") + p for p in (tag,) + parts)


def pack_values(values, modulus: int) -> bytes:
    if type(modulus) is not int or modulus < 2:
        raise ValueError("encoding modulus must be >= 2")
    width = (modulus - 1).bit_length()
    result = bytearray()
    acc = bits = 0
    # acc holds pending bits, least-significant first. Coefficients can cross
    # byte boundaries; bits records how many have not yet been emitted.
    for value in values:
        if type(value) is not int or not 0 <= value < modulus:
            raise ValueError("noncanonical coefficient")
        acc |= value << bits
        bits += width
        while bits >= 8:
            result.append(acc & 255)
            acc >>= 8
            bits -= 8
    if bits:
        result.append(acc)
    return bytes(result)


def unpack_values(data: bytes, count: int, modulus: int):
    if (not isinstance(data, bytes) or type(count) is not int or count < 0
            or type(modulus) is not int or modulus < 2):
        raise ValueError("invalid packed input")
    width = (modulus - 1).bit_length()
    if len(data) != (count * width + 7) // 8:
        raise ValueError("incorrect encoded length")
    acc = bits = offset = 0
    values = []
    for _ in range(count):
        while bits < width:
            acc |= data[offset] << bits
            offset += 1
            bits += 8
        value = acc & ((1 << width) - 1)
        acc >>= width
        bits -= width
        # A bit width can represent values beyond modulus-1 when the modulus
        # is not a power of two; those encodings are invalid.
        if value >= modulus:
            raise ValueError("noncanonical coefficient")
        values.append(value)
    # Unused bits in the final byte must be zero for a canonical encoding.
    if acc:
        raise ValueError("nonzero padding bits")
    return tuple(values)


class HashStream:
    """SHAKE256 stream and unbiased bounded integers for random-oracle outputs.

    hashlib's digest(n) returns a prefix; retain an offset and extend the cached
    prefix geometrically. Each stream belongs to exactly one framed hash input.
    """

    def __init__(self, data: bytes):
        self._hash = hashlib.shake_256(data)
        self._buffer = b""
        self._offset = 0

    def token_bytes(self, count: int) -> bytes:
        if type(count) is not int or count < 0:
            raise ValueError("byte count must be a nonnegative integer")
        end = self._offset + count
        if end > len(self._buffer):
            self._buffer = self._hash.digest(max(end, 256, 2 * len(self._buffer)))
        result = self._buffer[self._offset:end]
        self._offset = end
        return result

    def randbelow(self, bound: int) -> int:
        if type(bound) is not int or bound < 1:
            raise ValueError("bound must be positive")
        if bound == 1:
            return 0
        width = (bound - 1).bit_length()
        # Rejection gives a uniform value below bound; reducing modulo bound
        # would bias the result when bound does not divide the candidate range.
        while True:
            value = int.from_bytes(self.token_bytes((width + 7) // 8), "little")
            value &= (1 << width) - 1
            if value < bound:
                return value


class BitWriter:
    """Least-significant-bit-first writer, matching pack_values' bit order."""

    def __init__(self):
        self._out = bytearray()
        self._acc = 0
        self._bits = 0
        self.length = 0

    def write(self, value: int, width: int) -> None:
        if type(value) is not int or type(width) is not int or width < 0 or not 0 <= value < (1 << width):
            raise ValueError("value does not fit in the requested width")
        self._acc |= value << self._bits
        self._bits += width
        self.length += width
        while self._bits >= 8:
            self._out.append(self._acc & 255)
            self._acc >>= 8
            self._bits -= 8

    def unary(self, count: int) -> None:
        # count one-bits followed by a terminating zero-bit.
        while count >= 32:
            self.write((1 << 32) - 1, 32)
            count -= 32
        self.write((1 << count) - 1, count + 1)

    def pad_to(self, length: int) -> None:
        # Zero-fill up to an absolute bit length; exceeding it is an error.
        if self.length > length:
            raise ValueError("encoding exceeds its worst-case length")
        while self.length < length:
            self.write(0, min(32, length - self.length))

    def getvalue(self) -> bytes:
        return bytes(self._out) + (bytes((self._acc,)) if self._bits else b"")


class BitReader:
    """Streaming reader for BitWriter output that never reads past the data."""

    def __init__(self, data: bytes):
        if not isinstance(data, bytes):
            raise ValueError("invalid packed input")
        self._data = data
        self._offset = 0
        self._acc = 0
        self._bits = 0
        self.position = 0

    def read(self, width: int) -> int:
        while self._bits < width:
            if self._offset >= len(self._data):
                raise ValueError("truncated encoding")
            self._acc |= self._data[self._offset] << self._bits
            self._offset += 1
            self._bits += 8
        value = self._acc & ((1 << width) - 1)
        self._acc >>= width
        self._bits -= width
        self.position += width
        return value

    def unary(self, limit: int) -> int:
        count = 0
        while self.read(1):
            count += 1
            if count > limit:
                raise ValueError("unary run exceeds its bound")
        return count

    def skip_zeros_to(self, position: int) -> None:
        # Padding inside a fixed-length field must be zero (canonical form).
        if position < self.position:
            raise ValueError("field exceeds its worst-case length")
        while self.position < position:
            if self.read(min(32, position - self.position)):
                raise ValueError("nonzero padding bits")

    def finish(self) -> None:
        # Remaining bits of the final byte must be zero, with no trailing bytes.
        if self._acc or self._offset != len(self._data):
            raise ValueError("nonzero padding or trailing data")


def rice_worst_case(count: int, l2_bound: int, limit: int):
    """Best Rice parameter and its worst-case bit length for a block.

    A coefficient x with |x| <= limit is coded as the low k bits of |x|, the
    high part |x| >> k in unary (ones and a terminating zero), and a sign bit
    when x != 0: at most k + 2 + (|x| >> k) bits. If the block's Euclidean norm
    is at most l2_bound, its l1 norm is at most floor(sqrt(count) * l2_bound),
    so the block never exceeds count*(k+2) + (l1 >> k) bits.
    """
    l1 = min(isqrt(count * l2_bound * l2_bound), count * limit)
    return min(((count * (k + 2) + (l1 >> k), k) for k in range(limit.bit_length() + 1)))


def rice_write(writer: BitWriter, value: int, k: int) -> None:
    magnitude = abs(value)
    writer.write(magnitude & ((1 << k) - 1), k)
    writer.unary(magnitude >> k)
    if magnitude:
        writer.write(1 if value < 0 else 0, 1)


def rice_read(reader: BitReader, k: int, limit: int) -> int:
    low = reader.read(k)
    magnitude = (reader.unary(limit >> k) << k) | low
    if magnitude > limit:
        raise ValueError("coefficient exceeds its bound")
    if magnitude and reader.read(1):
        return -magnitude
    return magnitude
