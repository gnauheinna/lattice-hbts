"""KGen, Sign1, Sign2, Combine, Ver for L-HBTSopt and the earlier L-HBTS.

L-HBTSopt (optimized=True) follows the paper's L-HBTS, Fig. 3; L-HBTS
(optimized=False) is an earlier variant without bit dropping, which the paper
no longer contains. Wire sizes follow the paper's size accounting
(Section 6.2). Python is not constant time. See README.md.
"""

from dataclasses import dataclass
import hashlib
import json
from math import comb
import threading
from typing import Mapping, Optional, Tuple

from .encoding import (BitReader, BitWriter, HashStream, frame, pack_values,
                       rice_read, rice_worst_case, rice_write, unpack_values)
from .parameters import Parameters
from .ring import Ring, centered, round_poly, rounded_modulus
from .sampling import GaussianSampler, SystemRandomSource

# A polynomial is (a_0, ..., a_{n-1}) in Z_q[X]/(X^n + 1).
# Matrix entries are polynomials; vectors and matrix rows are nested tuples.
Poly = Tuple[int, ...]
Vector = Tuple[Poly, ...]
Matrix = Tuple[Vector, ...]


class ProtocolError(ValueError):
    """A signing or combination request was rejected."""


@dataclass(frozen=True)
class PublicKey:
    # Split the secret as (s0, s1), with rows and cols polynomials respectively.
    # A has dimension rows x cols and is expanded from the public seed
    # (Remark 4.1); only the seed is transmitted. t = s0 + A*s1 has rows
    # polynomials. In the optimized variant t holds t_hat = round(t, nu_pk)
    # modulo q_{nu_pk} (Fig. 3, KeyGen line 5); with nu_pk = 0 this is t itself.
    seed: bytes
    A: Matrix
    t: Vector
    parameter_id: bytes


@dataclass(frozen=True)
class SecretShare:
    # s is the Shamir sharing polynomial evaluated at this party's index.
    # Each seed entry is (peer_id, seed); i -> j and j -> i use distinct seeds.
    party: int
    s: Vector
    outgoing: Tuple[Tuple[int, bytes], ...]
    incoming: Tuple[Tuple[int, bytes], ...]
    parameter_id: bytes
    key_id: bytes


@dataclass(frozen=True)
class Signature:
    # c has challenge_weight nonzero coefficients, each +1 or -1.
    # Base z = (z0, z1, z2), with rows, cols, and 1 polynomials per block.
    # Optimized z = (z1, z2); h has rows polynomials modulo q2.
    c: Poly
    z: Vector
    h: Optional[Vector] = None


@dataclass
class Execution:
    # Private state links the two rounds. The nonce is retained after use,
    # while used prevents this Signer from issuing a second response.
    message: bytes
    nonce: Vector
    commitment: Vector
    used: bool = False


def _flatten(vectors):
    return tuple(x for poly in vectors for x in poly)


def _reshape(values, degree):
    return tuple(tuple(values[i:i + degree]) for i in range(0, len(values), degree))


def lagrange_coefficients(signers, q):
    """Reconstruct at zero from the actual selected set, including |S| > T."""
    # lambda_i = product_{j != i} (-j)/(i-j) modulo q, so
    # sum_i lambda_i * share_i recovers the sharing polynomial's constant term.
    result = {}
    for i in signers:
        numerator = denominator = 1
        for j in signers:
            if i != j:
                numerator = numerator * (-j) % q
                denominator = denominator * (i - j) % q
        result[i] = numerator * pow(denominator, -1, q) % q
    return result


class Scheme:
    # Shared parameters and protocol operations. 
    # Each Signer below owns a party's secret share, randomness source, and execution records.
    def __init__(self, parameters: Parameters, optimized=True, backend="auto"):
        if not isinstance(parameters, Parameters) or type(optimized) is not bool:
            raise ValueError("invalid scheme configuration")
        self.p = parameters
        self.optimized = optimized
        self.ring = Ring(parameters.degree, parameters.modulus, backend=backend)
        self.bounds = parameters.bounds(optimized)
        # q1 is the first-round commitment modulus; q2 is the modulus of the
        # rounded aggregate and hint. The base variant uses q throughout.
        self.q1 = rounded_modulus(parameters.modulus, parameters.nu1)
        self.q2 = rounded_modulus(parameters.modulus, parameters.nu2)
        # Modulus of the published key vector: q_{nu_pk} if optimized, else q.
        self.qpk = rounded_modulus(parameters.modulus, parameters.nu_pk) if optimized \
            else parameters.modulus
        if optimized and self.q2 < 2 * self.bounds.hint + 3:
            raise ValueError("q_nu2 must be >= 2*hint_bound+3 (correctness theorem)")
        # Bind hashes and wire formats to the variant and every parameter.
        # Arithmetic backend selection does not change this identifier.
        config = json.dumps(parameters.to_dict(), sort_keys=True,
                            separators=(",", ":")).encode("ascii")
        self.parameter_id = hashlib.sha256(frame(
            b"parameters", b"optimized" if optimized else b"base", config)).digest()[:16]
        # Integer variances: the C core reproduces these samplers exactly.
        self._key_sampler = GaussianSampler(int(parameters.secret_variance))
        self._nonce_sampler = GaussianSampler(int(parameters.nonce_variance))
        self._nonce2_sampler = GaussianSampler(int(
            parameters.nonce2_variance if optimized else parameters.nonce_variance))
        # Public matrices expanded from seeds; caching public data is safe.
        self._matrices = {}
        # |ChalSet| = 2**w * binomial(n, w); a challenge uses ceil(log2) bits.
        self.challenge_space = comb(parameters.degree, parameters.challenge_weight) \
            << parameters.challenge_weight
        self.challenge_bits = (self.challenge_space - 1).bit_length()

    @property
    def response_polynomials(self):
        # Optimized responses omit z0; both variants retain the final z2 block.
        return self.p.cols + 1 if self.optimized else self.p.rows + self.p.cols + 1

    def _vector(self, value, count, modulus=None):
        # Protocol objects must already be canonical. Unlike ring arithmetic,
        # this validator rejects out-of-range coefficients instead of reducing.
        mod = self.p.modulus if modulus is None else modulus
        if not isinstance(value, tuple) or len(value) != count:
            raise ValueError("incorrect vector shape; use immutable tuples")
        for poly in value:
            if not isinstance(poly, tuple) or len(poly) != self.p.degree:
                raise ValueError("incorrect polynomial shape")
            if any(type(x) is not int or not 0 <= x < mod for x in poly):
                raise ValueError("noncanonical coefficient")
        return value

    def expand_matrix(self, seed):
        """A = H_pp(seed) in R_q^{rows x cols} (Remark 4.1), cached by seed."""
        if not isinstance(seed, bytes) or len(seed) != self.p.seed_bytes:
            raise ValueError("invalid matrix seed")
        matrix = self._matrices.get(seed)
        if matrix is None:
            stream = HashStream(frame(b"H_A", self.parameter_id, seed))
            matrix = tuple(self._uniform_vector(self.p.cols, stream) for _ in range(self.p.rows))
            if len(self._matrices) >= 16:
                self._matrices.clear()
            self._matrices[seed] = matrix
        return matrix

    def _public_key(self, pk):
        if not isinstance(pk, PublicKey) or pk.parameter_id != self.parameter_id:
            raise ValueError("public key belongs to a different scheme/parameter set")
        # The matrix must be the expansion of the transmitted seed.
        if pk.A != self.expand_matrix(pk.seed):
            raise ValueError("public matrix does not match its seed")
        self._vector(pk.t, self.p.rows, self.qpk)

    def _key_vector(self, pk):
        # The verifier's stand-in for t: 2**nu_pk * t_hat if optimized (Fig. 3).
        if not self.optimized:
            return pk.t
        return tuple(self.ring.scale(x, 1 << self.p.nu_pk) for x in pk.t)

    @staticmethod
    def _message(message):
        if not isinstance(message, bytes):
            raise ValueError("messages must be bytes")

    def _ids(self, commitments):
        # Sorting gives every party the same transcript order regardless of
        # the insertion order of its local mapping.
        if not isinstance(commitments, Mapping):
            raise ProtocolError("commitments must be indexed by signer")
        if not self.p.threshold <= len(commitments) <= self.p.parties:
            raise ProtocolError("invalid number of signers")
        if any(type(i) is not int or not 1 <= i <= self.p.parties for i in commitments):
            raise ProtocolError("invalid signer index")
        return tuple(sorted(commitments))

    def _commitments(self, commitments):
        ids = self._ids(commitments)
        for i in ids:
            self._vector(commitments[i], self.p.rows, self.q1 if self.optimized else self.p.modulus)
        return ids

    def _sample_vector(self, sampler, count, rng):
        return tuple(tuple(sampler.sample(rng) for _ in range(self.p.degree))
                     for _ in range(count))

    def _uniform_vector(self, count, rng):
        return tuple(tuple(rng.randbelow(self.p.modulus) for _ in range(self.p.degree))
                     for _ in range(count))

    def keygen(self, rng=None):
        rng = SystemRandomSource() if rng is None else rng
        p, r = self.p, self.ring
        seed = rng.token_bytes(p.seed_bytes)
        A = self.expand_matrix(seed)
        # Sample the full secret once at the dealer: t = s0 + A*s1.
        secret = self._sample_vector(self._key_sampler, p.rows + p.cols, rng)
        t = r.vec_add(secret[:p.rows], r.matvec(A, secret[p.rows:]))
        if self.optimized:
            # Fig. 3 KeyGen line 5: publish t_hat = round(t, nu_pk) mod q_{nu_pk}.
            t = tuple(round_poly(x, p.modulus, p.nu_pk) for x in t)
        pk = PublicKey(seed, A, t, self.parameter_id)
        # Bind each share to this particular public key as well as its profile.
        key_id = hashlib.sha256(self.encode_public_key(pk)).digest()
        # Shamir polynomial coefficients are ring vectors, evaluated at 1..N.
        # The sharing variable is distinct from X inside each ring polynomial:
        # F(Y) = secret + coeffs[1]*Y + ... + coeffs[T-1]*Y**(T-1).
        coeffs = [tuple(r.normalize(x) for x in secret)]
        coeffs.extend(self._uniform_vector(p.rows + p.cols, rng)
                      for _ in range(p.threshold - 1))
        # Party i stores seed(i,j) as outgoing; party j stores it as incoming.
        seeds = {(i, j): rng.token_bytes(p.seed_bytes)
                 for i in range(1, p.parties + 1)
                 for j in range(1, p.parties + 1) if i != j}
        shares = []
        for i in range(1, p.parties + 1):
            # Horner evaluation computes F(i) without explicitly forming powers.
            value = coeffs[-1]
            for coefficient in reversed(coeffs[:-1]):
                value = r.vec_add(tuple(r.scale(x, i) for x in value), coefficient)
            outgoing = tuple((j, seeds[i, j]) for j in range(1, p.parties + 1) if i != j)
            incoming = tuple((j, seeds[j, i]) for j in range(1, p.parties + 1) if i != j)
            shares.append(SecretShare(i, value, outgoing, incoming,
                                      self.parameter_id, key_id))
        return pk, tuple(shares)

    def signer(self, pk, share, rng=None):
        return Signer(self, pk, share, rng)

    def hash_message(self, message):
        # H_b expands the message to a public rows-polynomial vector b.
        self._message(message)
        return self._uniform_vector(self.p.rows, HashStream(frame(
            b"H_b", self.parameter_id, message)))

    def hash_challenge(self, commitment, message):
        # H_c binds the aggregate commitment and message to a sparse challenge.
        # With w = challenge_weight nonzero coefficients, all +/-1, c*s is a
        # sum of w signed shifts of the secret. This limits its contribution to
        # the aggregate response z = nonce_sum + c*(secret, 0), whose norm is
        # checked during verification. There are binomial(degree, w) * 2**w
        # possible challenges: increasing w enlarges this space but also the
        # response bound. Challenge-space size alone does not establish security.
        # reference: ML-DSA's SampleInBall procedure also uses this hash-stream-and shuffle approach for fixed weight signed challenges.
        self._message(message)
        self._vector(commitment, self.p.rows, self.q2 if self.optimized else self.p.modulus)
        packed = pack_values(_flatten(commitment), self.q2 if self.optimized else self.p.modulus)
        # All sampling below uses this deterministic hash stream, so signers
        # and the verifier derive the same c from the same transcript inputs.
        stream = HashStream(frame(b"H_c", self.parameter_id, packed, message))
        positions = list(range(self.p.degree))
        c = [0] * self.p.degree
        # Partial Fisher-Yates gives a uniform weight-w subset, with fair signs.
        # Each swap selects from the remaining positions, preventing duplicates;
        # the separate sign choice then assigns +1 or -1 at that position.
        for i in range(self.p.challenge_weight):
            j = i + stream.randbelow(self.p.degree - i)
            positions[i], positions[j] = positions[j], positions[i]
            c[positions[i]] = 1 if stream.randbelow(2) == 0 else -1
        return tuple(c)

    def aggregate_commitment(self, commitments):
        ids = self._commitments(commitments)
        r, p = self.ring, self.p
        total = tuple(r.zero for _ in range(p.rows))
        for i in ids:
            item = commitments[i]
            if self.optimized:
                # Lift the transmitted high parts back to the original scale.
                item = tuple(r.scale(x, 1 << p.nu1) for x in item)
            total = r.vec_add(total, item)
        if self.optimized:
            # vec_add has already reduced the sum modulo q. This reduction
            # must happen before the second rounding, especially at wraparound.
            return tuple(round_poly(x, p.modulus, p.nu2) for x in total)
        return total

    def _request(self, pk, message, commitments):
        ids = self._commitments(commitments)
        transcript = tuple(frame(b"signer", i.to_bytes(8, "big"),
                                 self.encode_commitment(commitments[i])) for i in ids)
        parts = (message, frame(b"commitments", *transcript))
        if not self.optimized:
            parts = (self.encode_public_key(pk),) + parts
        return frame(b"request", *parts)

    def mask(self, pk, share, message, commitments):
        # For one common transcript, seed(i,j) contributes +v at i and -v at j.
        # Summing responses from the selected set therefore cancels all masks.
        self._message(message)
        ids = self._commitments(commitments)
        if share.party not in ids:
            raise ProtocolError("signer is absent from the request")
        # H_msk(seed, req) is instantiated as SHAKE256(seed, SHAKE256(req)):
        # req holds all |SS| commitments, so hashing it once, rather than once
        # per pairwise mask, keeps Sign2 linear in |SS| instead of quadratic.
        # The 64-byte digest is collision resistant far beyond 2*kappa bits.
        request = hashlib.shake_256(self._request(pk, message, commitments)).digest(64)
        outgoing, incoming = dict(share.outgoing), dict(share.incoming)
        r = self.ring
        total = tuple(r.zero for _ in range(self.response_polynomials))
        for j in ids:
            if j == share.party:
                continue
            for seed, sign in ((outgoing[j], 1), (incoming[j], -1)):
                stream = HashStream(frame(b"H_mask", self.parameter_id, seed, request))
                term = self._uniform_vector(self.response_polynomials, stream)
                total = r.vec_add(total, term) if sign == 1 else r.vec_sub(total, term)
        return total

    def _y(self, pk, message, c, z):
        # Input z contains only (z1, z2), even for the base variant.
        # Return y = A*z1 + H_b(message)*z2 - c*t, where the optimized variant
        # uses 2**nu_pk * t_hat in place of t (Fig. 3, Combine/Ver line 7/3).
        r, p = self.ring, self.p
        value = r.matvec(pk.A, z[:p.cols])
        value = r.vec_add(value, tuple(r.mul(b, z[-1]) for b in self.hash_message(message)))
        return r.vec_sub(value, tuple(r.mul(c, t) for t in self._key_vector(pk)))

    def combine(self, pk, message, commitments, responses):
        self._public_key(pk)
        self._message(message)
        ids = self._commitments(commitments)
        if (not isinstance(responses, Mapping)
                or any(type(i) is not int for i in responses)
                or set(responses) != set(ids)):
            raise ProtocolError("one response per selected signer is required")
        total = tuple(self.ring.zero for _ in range(self.response_polynomials))
        # Honest masks cancel, and the weighted shares reconstruct the secret:
        # total = sum(nonce_i) + c*(secret, 0), with z0 omitted if optimized.
        for i in ids:
            self._vector(responses[i], self.response_polynomials)
            total = self.ring.vec_add(total, responses[i])
        commitment = self.aggregate_commitment(commitments)
        c = self.hash_challenge(commitment, message)
        if not self.optimized:
            return Signature(c, total)
        y = self._y(pk, message, c, total)
        high_y = tuple(round_poly(x, self.p.modulus, self.p.nu2) for x in y)
        # The hint supplies the difference needed to recover the exact rounded
        # aggregate from public data: commitment = high_y + h modulo q2.
        h = tuple(tuple((a - b) % self.q2 for a, b in zip(w, v))
                  for w, v in zip(commitment, high_y))
        # Like the manuscript, Combine need not accept a malicious transcript.
        # The caller must use Ver to determine whether the result is valid.
        return Signature(c, total, h)

    def _challenge(self, c):
        if not isinstance(c, tuple) or len(c) != self.p.degree:
            raise ValueError("incorrect challenge shape")
        if any(type(x) is not int or x not in (-1, 0, 1) for x in c):
            raise ValueError("invalid challenge coefficient")
        if sum(x != 0 for x in c) != self.p.challenge_weight:
            raise ValueError("incorrect challenge weight")

    @staticmethod
    def _norm2(vec, modulus):
        # Compare squared Euclidean norms to squared bounds without floats.
        # Center residues first: q-1 represents -1 for the norm calculation.
        return sum(centered(x, modulus)**2 for poly in vec for x in poly)

    def verify(self, pk, message, signature):
        try:
            self._public_key(pk)
            self._message(message)
            sig = self.decode_signature(signature) if isinstance(signature, bytes) else signature
            if not isinstance(sig, Signature):
                return False
            self._challenge(sig.c)
            self._vector(sig.z, self.response_polynomials)
            p = self.p
            if not self.optimized:
                if sig.h is not None or self._norm2(sig.z, p.modulus) > self.bounds.response**2:
                    return False
                commitment, _ = self._reconstruct(pk, message, sig)
            else:
                self._vector(sig.h, p.rows, self.q2)
                # Hints have a coefficientwise bound; the final nonce block
                # has its own Euclidean bound because it uses a separate width.
                if self._hint_norm(sig.h) > self.bounds.hint:
                    return False
                if self._norm2((sig.z[-1],), p.modulus) > self.bounds.nonce2**2:
                    return False
                # Check the recovered z0 together with z1; z2 was checked above.
                commitment, z0 = self._reconstruct(pk, message, sig)
                if self._norm2(z0 + sig.z[:-1], p.modulus) > self.bounds.response**2:
                    return False
            # Both branches must reconstruct the commitment hashed by signers.
            return sig.c == self.hash_challenge(commitment, message)
        except (ValueError, TypeError, AttributeError, OverflowError):
            return False

    def _hint_norm(self, h):
        return max(abs(centered(x, self.q2)) for poly in h for x in poly)

    def _reconstruct(self, pk, message, sig):
        """The commitment that Ver hashes and, if optimized, the recovered z0."""
        r, p = self.ring, self.p
        if not self.optimized:
            # z0 + A*z1 + b*z2 - c*t recovers sum_i w_i because
            # t = s0 + A*s1 cancels the challenge-times-secret terms.
            y = self._y(pk, message, sig.c, sig.z[p.rows:])
            return r.vec_add(sig.z[:p.rows], y), None
        y = self._y(pk, message, sig.c, sig.z)
        high_y = tuple(round_poly(x, p.modulus, p.nu2) for x in y)
        commitment = tuple(tuple((a + b) % self.q2 for a, b in zip(v, h))
                           for v, h in zip(high_y, sig.h))
        # Recover a replacement for the omitted z0, including rounding error.
        z0 = r.vec_sub(tuple(r.scale(w, 1 << p.nu2) for w in commitment), y)
        return commitment, z0

    def signature_norms(self, pk, message, signature):
        """The quantities Ver compares with the bounds, as exact integers:
        the squared Euclidean norm of the response (with z0 recovered in the
        optimized variant), of z2, and the hint's infinity norm. For measuring
        correctness margins; it does not check that the signature is valid."""
        sig = self.decode_signature(signature) if isinstance(signature, bytes) else signature
        self._public_key(pk)
        self._challenge(sig.c)
        self._vector(sig.z, self.response_polynomials)
        if not self.optimized:
            return {"response": self._norm2(sig.z, self.p.modulus), "nonce2": None, "hint": None}
        self._vector(sig.h, self.p.rows, self.q2)
        _, z0 = self._reconstruct(pk, message, sig)
        return {"response": self._norm2(z0 + sig.z[:-1], self.p.modulus),
                "nonce2": self._norm2((sig.z[-1],), self.p.modulus),
                "hint": self._hint_norm(sig.h)}

    def _header(self, kind):
        # Wire prefix: 4-byte version magic, 1-byte object kind, 16-byte profile ID.
        return b"LHB1" + kind + self.parameter_id

    def _body(self, data, kind):
        header = self._header(kind)
        if not isinstance(data, bytes) or not data.startswith(header):
            raise ValueError("wrong encoding type, version, or parameter set")
        return data[len(header):]

    def encode_public_key(self, pk):
        self._public_key(pk)
        # Serialize the matrix seed followed by t (or t_hat); parameters are
        # supplied out of band. This matches the paper's size accounting (7.2).
        return self._header(b"P") + pk.seed + pack_values(_flatten(pk.t), self.qpk)

    def decode_public_key(self, data):
        p = self.p
        body = self._body(data, b"P")
        seed = body[:p.seed_bytes]
        if len(seed) != p.seed_bytes:
            raise ValueError("incorrect encoded length")
        values = unpack_values(body[p.seed_bytes:], p.rows * p.degree, self.qpk)
        return PublicKey(seed, self.expand_matrix(seed), _reshape(values, p.degree),
                         self.parameter_id)

    def encode_commitment(self, commitment):
        modulus = self.q1 if self.optimized else self.p.modulus
        self._vector(commitment, self.p.rows, modulus)
        return self._header(b"C") + pack_values(_flatten(commitment), modulus)

    def decode_commitment(self, data):
        values = unpack_values(self._body(data, b"C"), self.p.rows * self.p.degree,
                               self.q1 if self.optimized else self.p.modulus)
        return _reshape(values, self.p.degree)

    def encode_response(self, response):
        self._vector(response, self.response_polynomials)
        return self._header(b"R") + pack_values(_flatten(response), self.p.modulus)

    def decode_response(self, data):
        values = unpack_values(self._body(data, b"R"), self.response_polynomials * self.p.degree,
                               self.p.modulus)
        return _reshape(values, self.p.degree)

    def _signature_blocks(self):
        """Layout of the response blocks, following the size accounting of 7.2.

        Each entry is (polynomial_count, modulus, limit, rice_k, bits): every
        centered coefficient has |x| <= limit. Blocks with a Euclidean bound
        use the cheaper (in the worst case) of a Rice code with parameter
        rice_k and a fixed-width code (rice_k is None); bits is the block's
        worst-case length, and shorter encodings are zero-padded to it so
        signatures have a fixed length. The hint only has an infinity-norm
        bound and is always fixed width.
        """
        p, bounds = self.p, self.bounds
        if self.optimized:
            spec = ((p.cols, p.modulus, bounds.response, True),
                    (1, p.modulus, bounds.nonce2, True),
                    (p.rows, self.q2, bounds.hint, False))
        else:
            spec = ((self.response_polynomials, p.modulus, bounds.response, True),)
        blocks = []
        for polys, modulus, bound, euclidean in spec:
            count = polys * p.degree
            limit = min(bound, modulus // 2)
            fixed = count * (2 * limit).bit_length()
            rice, k = rice_worst_case(count, bound, limit) if euclidean else (fixed, None)
            blocks.append((polys, modulus, limit, k, rice) if rice < fixed
                          else (polys, modulus, limit, None, fixed))
        return tuple(blocks)

    def signature_bits(self):
        """Fixed signature payload length in bits, excluding the wire header."""
        return self.challenge_bits + sum(block[-1] for block in self._signature_blocks())

    def encoded_lengths(self):
        """Byte lengths of each wire object, including the 21-byte header."""
        p, header = self.p, len(self._header(b"S"))
        commitment = (p.rows * p.degree * ((self.q1 if self.optimized else p.modulus) - 1)
                      .bit_length() + 7) // 8
        return {
            "header": header,
            "public_key": header + p.seed_bytes
            + (p.rows * p.degree * (self.qpk - 1).bit_length() + 7) // 8,
            "commitment": header + commitment,
            "response": header + (self.response_polynomials * p.degree
                                  * (p.modulus - 1).bit_length() + 7) // 8,
            "signature": header + (self.signature_bits() + 7) // 8,
        }

    def _encode_challenge(self, writer, c):
        # Rank the sorted support in the combinatorial number system, then
        # append one sign bit per position: a bijection onto [0, |ChalSet|).
        support = [i for i, x in enumerate(c) if x]
        rank = sum(comb(position, index + 1) for index, position in enumerate(support))
        signs = sum(1 << index for index, position in enumerate(support) if c[position] < 0)
        writer.write((rank << self.p.challenge_weight) | signs, self.challenge_bits)

    def _decode_challenge(self, reader):
        value = reader.read(self.challenge_bits)
        if value >= self.challenge_space:
            raise ValueError("challenge encoding out of range")
        weight, degree = self.p.challenge_weight, self.p.degree
        signs, rank = value & ((1 << weight) - 1), value >> weight
        c = [0] * degree
        upper = degree
        for index in range(weight - 1, -1, -1):
            # Largest position whose binomial does not exceed the remaining rank.
            low, high = index, upper - 1
            while low < high:
                middle = (low + high + 1) // 2
                if comb(middle, index + 1) <= rank:
                    low = middle
                else:
                    high = middle - 1
            rank -= comb(low, index + 1)
            c[low] = -1 if signs >> index & 1 else 1
            upper = low
        return tuple(c)

    def encode_signature(self, sig):
        self._challenge(sig.c)
        self._vector(sig.z, self.response_polynomials)
        if self.optimized:
            self._vector(sig.h, self.p.rows, self.q2)
            vectors = (sig.z[:-1], (sig.z[-1],), sig.h)
        else:
            if sig.h is not None:
                raise ValueError("base signatures do not have hints")
            vectors = (sig.z,)
        writer = BitWriter()
        self._encode_challenge(writer, sig.c)
        for vector, (_, mod, limit, k, bits) in zip(vectors, self._signature_blocks()):
            end = writer.length + bits
            for x in _flatten(vector):
                x = centered(x, mod)
                if abs(x) > limit:
                    raise ValueError("signature exceeds the verification bounds")
                if k is None:
                    # Shift centered coefficients from [-limit, limit] to [0, 2*limit].
                    writer.write(x + limit, (2 * limit).bit_length())
                else:
                    rice_write(writer, x, k)
            # An oversized Rice block means the Euclidean bound is violated.
            try:
                writer.pad_to(end)
            except ValueError:
                raise ValueError("signature exceeds the verification bounds") from None
        return self._header(b"S") + writer.getvalue()

    def decode_signature(self, data):
        reader = BitReader(self._body(data, b"S"))
        c = self._decode_challenge(reader)
        blocks = []
        for polys, mod, limit, k, bits in self._signature_blocks():
            end = reader.position + bits
            values = []
            for _ in range(polys * self.p.degree):
                if k is None:
                    x = reader.read((2 * limit).bit_length())
                    if x > 2 * limit:
                        raise ValueError("coefficient exceeds its bound")
                    x -= limit
                else:
                    x = rice_read(reader, k, limit)
                # Restore canonical ring residues.
                values.append(x % mod)
            reader.skip_zeros_to(end)
            blocks.append(_reshape(tuple(values), self.p.degree))
        reader.finish()
        if self.optimized:
            return Signature(c, blocks[0] + blocks[1], blocks[2])
        return Signature(c, blocks[0])


class Signer:
    """A party with local eid -> execution bookkeeping and retained nonces.

    In-memory single-use enforcement is not crash-safe persistent storage. Do
    not copy/rollback a live signer or restore old execution records.
    """

    def __init__(self, scheme, pk, share, rng=None):
        scheme._public_key(pk)
        if not isinstance(share, SecretShare) or share.parameter_id != scheme.parameter_id:
            raise ValueError("secret share belongs to a different parameter set")
        if share.key_id != hashlib.sha256(scheme.encode_public_key(pk)).digest():
            raise ValueError("secret share belongs to another public key")
        if type(share.party) is not int or not 1 <= share.party <= scheme.p.parties:
            raise ValueError("invalid share index")
        scheme._vector(share.s, scheme.p.rows + scheme.p.cols)
        peers = tuple(i for i in range(1, scheme.p.parties + 1) if i != share.party)
        for seeds in (share.outgoing, share.incoming):
            if tuple(i for i, _ in seeds) != peers:
                raise ValueError("invalid pairwise-seed indices")
            if any(not isinstance(seed, bytes) or len(seed) != scheme.p.seed_bytes for _, seed in seeds):
                raise ValueError("invalid pairwise seed")
        self.scheme, self.pk, self.share = scheme, pk, share
        self.rng = SystemRandomSource() if rng is None else rng
        self.executions = {}
        # State checks and consumption must be atomic within this Signer.
        self._lock = threading.Lock()

    def sign1(self, eid: bytes, message: bytes):
        # The signer set is chosen later, by the mapping passed to sign2.
        s, p, r = self.scheme, self.scheme.p, self.scheme.ring
        s._message(message)
        if not isinstance(eid, bytes):
            raise ProtocolError("execution identifiers must be bytes")
        with self._lock:
            if eid in self.executions:
                raise ProtocolError("execution identifier already exists for this party")
            # Nonce layout: (r0, r1, r2), containing rows, cols, and 1
            # polynomials. Only optimized r2 uses the separate nonce2 width.
            nonce = s._sample_vector(s._nonce_sampler, p.rows + p.cols, self.rng)
            nonce += s._sample_vector(s._nonce2_sampler, 1, self.rng)
            # w_i = r0_i + A*r1_i + H_b(message)*r2_i in the ring.
            commitment = r.vec_add(nonce[:p.rows], r.matvec(self.pk.A, nonce[p.rows:-1]))
            commitment = r.vec_add(commitment, tuple(r.mul(b, nonce[-1]) for b in s.hash_message(message)))
            if s.optimized:
                commitment = tuple(round_poly(x, p.modulus, p.nu1) for x in commitment)
            self.executions[eid] = Execution(message, nonce, commitment)
            return commitment

    def sign2(self, eid: bytes, commitments):
        s, p, r = self.scheme, self.scheme.p, self.scheme.ring
        with self._lock:
            # Rejection by these outer checks does not change execution state.
            ids = s._ids(commitments)
            if self.share.party not in ids:
                raise ProtocolError("signer is absent from the request")
            if not isinstance(eid, bytes) or eid not in self.executions:
                raise ProtocolError("unknown execution identifier")
            state = self.executions[eid]
            if state.used:
                raise ProtocolError("execution has already been consumed")
            # TSUF-4 consumes an invocation even when Sign2 rejects the transcript.
            # Retain the nonce: the manuscript's adaptive proof assumes no erasure.
            state.used = True
            try:
                s._commitments(commitments)
                if commitments[self.share.party] != state.commitment:
                    raise ProtocolError("own commitment differs from stored round one")
                c = s.hash_challenge(s.aggregate_commitment(commitments), state.message)
                coefficient = lagrange_coefficients(ids, p.modulus)[self.share.party]
                # Drop the first secret/nonce block in the optimized response.
                # Append a zero secret block because r2 has no secret term.
                secret = self.share.s[p.rows:] if s.optimized else self.share.s
                secret = secret + (r.zero,)
                nonce = state.nonce[p.rows:] if s.optimized else state.nonce
                shift = tuple(r.scale(r.mul(c, x), coefficient) for x in secret)
                # z_i = nonce_i + c*lambda_i*(share_i, 0) + mask_i.
                return r.vec_add(r.vec_add(nonce, shift),
                                 s.mask(self.pk, self.share, state.message, commitments))
            except ValueError as exc:
                raise ProtocolError(str(exc)) from exc
