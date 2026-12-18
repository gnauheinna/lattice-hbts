"""Protocol tests against independent coefficient-domain algebra.

The small fixture parameters exercise the protocol; they do not claim security.
"""

from dataclasses import replace
from itertools import combinations
from math import isqrt
import unittest

from lhbts.parameters import exploratory_parameters, toy_parameters
from lhbts.sampling import DeterministicRandomSource
from lhbts.scheme import ProtocolError, Scheme, Signature


def rng(label):
    return DeterministicRandomSource(label.encode("ascii"))


def poly_mul(a, b, q):
    """Independent, deliberately elementary multiplication modulo X^n + 1."""
    n = len(a)
    out = [0] * n
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            out[(i + j) % n] += (-1 if i + j >= n else 1) * x * y
    return tuple(x % q for x in out)


def vec_sum(vectors, q):
    vectors = tuple(vectors)
    return tuple(
        tuple(sum(v[row][col] for v in vectors) % q for col in range(len(vectors[0][0])))
        for row in range(len(vectors[0]))
    )


def mat_vec(matrix, vector, q):
    return tuple(vec_sum(((poly_mul(a, x, q),) for a, x in zip(row, vector)), q)[0]
                 for row in matrix)


def reconstructed_secret(shares, selected, q):
    weighted = []
    for i in selected:
        coefficient = 1
        for j in selected:
            if i != j:
                coefficient = coefficient * (-j) * pow(i - j, -1, q) % q
        weighted.append(tuple(tuple(coefficient * x % q for x in p) for p in shares[i - 1].s))
    return vec_sum(weighted, q)


def change_coefficient(vector, row, column, value):
    result = [list(poly) for poly in vector]
    result[row][column] = value
    return tuple(tuple(poly) for poly in result)


def replace_wire_bits(data, bit_offset, width, value):
    """Mutate a wire field independently of the implementation's packer."""
    number = int.from_bytes(data, "little")
    mask = ((1 << width) - 1) << bit_offset
    return ((number & ~mask) | (value << bit_offset)).to_bytes(len(data), "little")


class SchemeTests(unittest.TestCase):
    def fixture(self, optimized=True, parties=5, threshold=3, backend="auto", label="fixture"):
        scheme = Scheme(toy_parameters(parties=parties, threshold=threshold),
                        optimized=optimized, backend=backend)
        public_key, shares = scheme.keygen(rng(label + "-key"))
        signers = {share.party: scheme.signer(public_key, share, rng(label + "-party-" + str(share.party)))
                   for share in shares}
        return scheme, public_key, shares, signers

    def sign(self, scheme, public_key, signers, selected, eid=b"execution", message=b"test message"):
        commitments = {i: signers[i].sign1(eid, message) for i in selected}
        responses = {i: signers[i].sign2(eid, commitments) for i in selected}
        signature = scheme.combine(public_key, message, commitments, responses)
        return commitments, responses, signature

    def test_all_authorized_subsets_and_larger_sets(self):
        for optimized in (False, True):
            scheme, pk, shares, signers = self.fixture(optimized)
            selected_sets = list(combinations(range(1, 6), 3)) + [(1, 2, 3, 4), (1, 2, 3, 4, 5)]
            for index, selected in enumerate(selected_sets):
                with self.subTest(optimized=optimized, selected=selected):
                    _, _, signature = self.sign(scheme, pk, signers, selected,
                                                eid=str(index).encode())
                    self.assertTrue(scheme.verify(pk, b"test message", signature))

    def test_singleton_threshold_and_all_party_threshold(self):
        for optimized in (False, True):
            for parties, threshold, selected in ((1, 1, (1,)), (5, 1, (4,)), (4, 4, (1, 2, 3, 4))):
                with self.subTest(optimized=optimized, parties=parties, threshold=threshold):
                    scheme, pk, _, signers = self.fixture(optimized, parties, threshold)
                    _, _, signature = self.sign(scheme, pk, signers, selected)
                    self.assertTrue(scheme.verify(pk, b"test message", signature))

    def test_independent_shamir_reconstruction_matches_public_key(self):
        scheme, pk, shares, _ = self.fixture()
        p = toy_parameters()
        for selected in combinations(range(1, 6), 3):
            secret = reconstructed_secret(shares, selected, p.modulus)
            expected = vec_sum((secret[:p.rows], mat_vec(pk.A, secret[p.rows:], p.modulus)), p.modulus)
            self.assertEqual(pk.t, expected)

    def test_mask_cancellation_and_transcript_order(self):
        for optimized in (False, True):
            scheme, pk, shares, signers = self.fixture(optimized)
            selected = (1, 3, 5)
            commitments = {i: signers[i].sign1(b"mask", b"message") for i in selected}
            reverse = dict(reversed(list(commitments.items())))
            masks = [scheme.mask(pk, shares[i - 1], b"message", commitments) for i in selected]
            q = toy_parameters().modulus
            self.assertTrue(all(x == 0 for poly in vec_sum(masks, q) for x in poly))
            for i in selected:
                self.assertEqual(scheme.mask(pk, shares[i - 1], b"message", commitments),
                                 scheme.mask(pk, shares[i - 1], b"message", reverse))
            responses = {i: signers[i].sign2(b"mask", reverse if i == 3 else commitments)
                         for i in selected}
            signature = scheme.combine(pk, b"message", commitments, responses)
            self.assertTrue(scheme.verify(pk, b"message", signature))
            self.assertEqual(signature, scheme.combine(pk, b"message", reverse,
                                                      dict(reversed(list(responses.items())))))

    def test_aggregate_response_equations_and_retained_nonce(self):
        for optimized in (False, True):
            scheme, pk, shares, signers = self.fixture(optimized)
            p = toy_parameters()
            selected = (2, 3, 5)
            commitments = {i: signers[i].sign1(b"algebra", b"message") for i in selected}
            nonces = {i: signers[i].executions[b"algebra"].nonce for i in selected}
            responses = {i: signers[i].sign2(b"algebra", commitments) for i in selected}
            signature = scheme.combine(pk, b"message", commitments, responses)
            secret = reconstructed_secret(shares, selected, p.modulus)
            noise = vec_sum(nonces.values(), p.modulus)
            secret_product = tuple(poly_mul(signature.c, poly, p.modulus) for poly in secret)
            secret_product += ((0,) * p.degree,)
            expected = vec_sum((noise, secret_product), p.modulus)
            if optimized:
                expected = expected[p.rows:]
            self.assertEqual(signature.z, expected)
            self.assertEqual(signature.z, vec_sum(responses.values(), p.modulus))
            self.assertTrue(scheme.verify(pk, b"message", signature))
            for i in selected:
                self.assertTrue(signers[i].executions[b"algebra"].used)
                self.assertEqual(signers[i].executions[b"algebra"].nonce, nonces[i])

    def test_exact_optimized_rounding_and_hint_equations(self):
        scheme, pk, _, signers = self.fixture()
        p = toy_parameters()
        commitments, _, sig = self.sign(scheme, pk, signers, (1, 2, 5))
        b1, b2 = 1 << p.nu1, 1 << p.nu2
        q2 = (p.modulus + b2 // 2) // b2
        summed = vec_sum(commitments.values(), p.modulus)
        reconstructed = tuple(tuple(b1 * x % p.modulus for x in poly) for poly in summed)
        expected_high = tuple(tuple(((x + b2 // 2) // b2) % q2 for x in poly)
                              for poly in reconstructed)
        self.assertEqual(scheme.aggregate_commitment(commitments), expected_high)
        y = vec_sum((mat_vec(pk.A, sig.z[:p.cols], p.modulus),
                     tuple(poly_mul(poly, sig.z[-1], p.modulus)
                           for poly in scheme.hash_message(b"test message")),
                     tuple(tuple(-x % p.modulus for x in poly_mul(sig.c, t, p.modulus))
                           for t in pk.t)), p.modulus)
        recovered_high = tuple(tuple((((x + b2 // 2) // b2) + hint) % q2
                                     for x, hint in zip(poly, hp))
                               for poly, hp in zip(y, sig.h))
        self.assertEqual(recovered_high, expected_high)
        self.assertEqual(sig.c, scheme.hash_challenge(expected_high, b"test message"))

    def test_zero_bit_dropping(self):
        p = replace(toy_parameters(), nu1=0, nu2=0)
        scheme = Scheme(p, optimized=True)
        pk, shares = scheme.keygen(rng("zero-bits"))
        signers = {s.party: scheme.signer(pk, s, rng("zero-bits-" + str(s.party))) for s in shares}
        _, _, sig = self.sign(scheme, pk, signers, (1, 2, 3))
        self.assertTrue(scheme.verify(pk, b"test message", sig))

    def test_rounded_aggregate_wraps_to_zero(self):
        p = replace(toy_parameters(parties=1, threshold=1), modulus=97,
                    rows=1, cols=1, challenge_weight=1, secret_variance="1",
                    nonce_variance="1", nonce2_variance="1", nu1=2, nu2=3,
                    # Nothing is signed; a short correctness tail keeps beta_h = 4,
                    # so q_2 = 12 meets q_2 >= 2 beta_h + 3.
                    correctness_bits=1)
        scheme = Scheme(p, optimized=True)
        # q_1=24, q_2=12. High part 23 reconstructs 92; rounding 92/8
        # yields 12, which must reduce to zero, rather than remain 12.
        commitment = ((23,) * p.degree,)
        self.assertEqual(scheme.aggregate_commitment({1: commitment}),
                         ((0,) * p.degree,))
        self.assertEqual(scheme.decode_commitment(scheme.encode_commitment(commitment)), commitment)
        # q_1 is not a power of two: 24 fits in five bits but is noncanonical.
        encoded = scheme.encode_commitment(commitment)
        malformed = replace_wire_bits(encoded, 21 * 8, 5, 24)
        with self.assertRaises(ValueError):
            scheme.decode_commitment(malformed)

    def test_degree256_end_to_end_both_variants(self):
        p = exploratory_parameters(parties=5, threshold=3)
        for optimized in (False, True):
            with self.subTest(optimized=optimized):
                scheme = Scheme(p, optimized=optimized)
                pk, shares = scheme.keygen(rng("degree256-key"))
                signers = {s.party: scheme.signer(pk, s, rng("degree256-" + str(s.party)))
                           for s in shares}
                _, _, signature = self.sign(scheme, pk, signers, (1, 3, 5))
                self.assertTrue(scheme.verify(pk, b"test message", signature))
                encoded = scheme.encode_signature(signature)
                self.assertEqual(scheme.decode_signature(encoded), signature)
                self.assertTrue(scheme.verify(pk, b"test message", encoded))

    def test_duplicate_execution_and_response_reuse_are_rejected(self):
        for optimized in (False, True):
            scheme, pk, _, signers = self.fixture(optimized)
            commitments = {i: signers[i].sign1(b"same eid", b"message") for i in (1, 2, 3)}
            with self.assertRaises(ProtocolError):
                signers[1].sign1(b"same eid", b"another message")
            signers[1].sign2(b"same eid", commitments)
            with self.assertRaises(ProtocolError):
                signers[1].sign2(b"same eid", commitments)
            with self.assertRaises(ProtocolError):
                signers[1].sign2(b"nonexistent", commitments)

    def test_outer_rejection_preserves_state_but_own_commitment_mismatch_consumes_it(self):
        for optimized in (False, True):
            scheme, _, _, signers = self.fixture(optimized)
            commitments = {i: signers[i].sign1(b"consume", b"message") for i in (1, 2, 3, 4)}
            for invalid in ({1: commitments[1]}, {i: commitments[i] for i in (2, 3, 4)}):
                with self.assertRaises(ProtocolError):
                    signers[1].sign2(b"consume", invalid)
                self.assertFalse(signers[1].executions[b"consume"].used)
            wrong = {i: commitments[i] for i in (1, 2, 3)}
            p = toy_parameters()
            modulus = ((p.modulus + (1 << p.nu1) // 2) // (1 << p.nu1)
                       if optimized else p.modulus)
            wrong[1] = change_coefficient(wrong[1], 0, 0, (wrong[1][0][0] + 1) % modulus)
            with self.assertRaises(ProtocolError):
                signers[1].sign2(b"consume", wrong)
            self.assertTrue(signers[1].executions[b"consume"].used)
            with self.assertRaises(ProtocolError):
                signers[1].sign2(b"consume", {i: commitments[i] for i in (1, 2, 3)})

    def test_signature_norms_are_what_verify_bounds(self):
        for optimized in (False, True):
            scheme, pk, _, signers = self.fixture(optimized)
            _, _, sig = self.sign(scheme, pk, signers, (1, 3, 4))
            norms, bounds = scheme.signature_norms(pk, b"test message", sig), scheme.bounds
            self.assertLessEqual(norms["response"], bounds.response**2)
            if not optimized:
                self.assertEqual((norms["nonce2"], norms["hint"]), (None, None))
                continue
            self.assertLessEqual(norms["nonce2"], bounds.nonce2**2)
            self.assertLessEqual(norms["hint"], bounds.hint)
            # Shrinking a bound to just below the measured norm makes Ver reject.
            for field, value in (("response", norms["response"]), ("nonce2", norms["nonce2"]),
                                 ("hint", norms["hint"])):
                with self.subTest(field=field):
                    tight = replace(bounds, **{field: value - 1 if field == "hint"
                                               else isqrt(value - 1)})
                    exact = replace(bounds, **{field: value if field == "hint" else isqrt(value)
                                               + (isqrt(value)**2 < value)})
                    for limit, expected in ((tight, False), (exact, True)):
                        scheme.bounds = limit
                        self.assertEqual(scheme.verify(pk, b"test message", sig), expected)
                    scheme.bounds = bounds

    def test_invalid_signature_shapes_challenge_and_norms(self):
        for optimized in (False, True):
            scheme, pk, _, signers = self.fixture(optimized)
            _, _, sig = self.sign(scheme, pk, signers, (1, 3, 4))
            p = toy_parameters()
            bound = p.bounds(optimized)
            malformed = [replace(sig, c=(2,) + sig.c[1:]),
                         replace(sig, c=(0,) * p.degree),
                         replace(sig, c=sig.c[:-1]),
                         replace(sig, z=sig.z[:-1]),
                         replace(sig, z=change_coefficient(sig.z, 0, 0, p.modulus)),
                         replace(sig, z=change_coefficient(sig.z, 0, 0, -1)),
                         replace(sig, z=change_coefficient(sig.z, 0, 0, bound.response + 1))]
            if optimized:
                malformed.extend([replace(sig, h=None), replace(sig, h=sig.h[:-1]),
                                  replace(sig, h=change_coefficient(sig.h, 0, 0, bound.hint + 1)),
                                  replace(sig, z=change_coefficient(sig.z, p.cols, 0, bound.nonce2 + 1))])
            else:
                malformed.append(replace(sig, h=((0,) * p.degree,) * p.rows))
            for invalid in malformed:
                with self.subTest(optimized=optimized, signature=invalid):
                    self.assertFalse(scheme.verify(pk, b"test message", invalid))

    def test_wrong_message_and_wrong_public_key(self):
        for optimized in (False, True):
            scheme, pk, _, signers = self.fixture(optimized)
            _, _, sig = self.sign(scheme, pk, signers, (1, 2, 3))
            other_pk, _ = scheme.keygen(rng("other-key"))
            self.assertFalse(scheme.verify(other_pk, b"test message", sig))
            self.assertFalse(scheme.verify(pk, b"different message", sig))

    def test_combine_rejects_missing_and_extra_participants(self):
        scheme, pk, _, signers = self.fixture()
        commitments, responses, _ = self.sign(scheme, pk, signers, (1, 2, 3))
        with self.assertRaises((ProtocolError, ValueError)):
            scheme.combine(pk, b"test message", commitments, {1: responses[1], 2: responses[2]})
        with self.assertRaises((ProtocolError, ValueError)):
            scheme.combine(pk, b"test message", commitments, {**responses, 4: responses[1]})
        for alias in (True, 1.0):
            with self.subTest(response_key=alias):
                malformed = {alias: responses[1], 2: responses[2], 3: responses[3]}
                with self.assertRaises((ProtocolError, ValueError)):
                    scheme.combine(pk, b"test message", commitments, malformed)

    def test_wire_roundtrips_and_noncanonical_encodings(self):
        for optimized in (False, True):
            scheme, pk, _, signers = self.fixture(optimized)
            commitments, responses, sig = self.sign(scheme, pk, signers, (1, 2, 3))
            cases = [(pk, scheme.encode_public_key, scheme.decode_public_key),
                     (sig, scheme.encode_signature, scheme.decode_signature),
                     (commitments[1], scheme.encode_commitment, scheme.decode_commitment),
                     (responses[1], scheme.encode_response, scheme.decode_response)]
            for value, encode, decode in cases:
                encoded = encode(value)
                self.assertEqual(value, decode(encoded))
                for corrupt in (b"", encoded[:-1], encoded + b"\x00"):
                    with self.assertRaises(ValueError):
                        decode(corrupt)
            self.assertTrue(scheme.verify(scheme.decode_public_key(scheme.encode_public_key(pk)),
                                          b"test message", scheme.decode_signature(scheme.encode_signature(sig))))
            with self.assertRaises(ValueError):
                scheme.encode_signature(replace(sig, z=change_coefficient(sig.z, 0, 0, toy_parameters().modulus)))
            with self.assertRaises(ValueError):
                scheme.encode_response(change_coefficient(responses[1], 0, 0, -1))

    def test_wire_decoders_reject_invalid_challenge_range_and_padding(self):
        p = toy_parameters()
        # Wire header is four-byte magic, one-byte kind, sixteen-byte parameter ID.
        header_bits = 21 * 8
        for optimized in (False, True):
            scheme, pk, _, signers = self.fixture(optimized)
            _, responses, sig = self.sign(scheme, pk, signers, (1, 2, 3))
            encoded = scheme.encode_signature(sig)
            blocks = scheme._signature_blocks()
            cbits = scheme.challenge_bits
            # The challenge is a rank below |ChalSet| = 2**w * binomial(n, w).
            self.assertLess(scheme.challenge_space, 1 << cbits)
            invalid = [replace_wire_bits(encoded, header_bits, cbits, (1 << cbits) - 1)]
            # Rice blocks are zero-padded to their worst case; the honest first
            # block of this fixture ends inside that padding.
            self.assertIsNotNone(blocks[0][3])
            first_end = header_bits + cbits + blocks[0][-1]
            invalid.append(replace_wire_bits(encoded, first_end - 1, 1, 1))
            # Unused bits of the final byte must be zero.
            total = header_bits + scheme.signature_bits()
            self.assertNotEqual(total % 8, 0)
            invalid.append(replace_wire_bits(encoded, total, 1, 1))
            if optimized:
                # The hint block is fixed width; all-ones exceeds 2*hint_bound.
                self.assertIsNone(blocks[2][3])
                width = (2 * blocks[2][2]).bit_length()
                self.assertGreater((1 << width) - 1, 2 * blocks[2][2])
                offset = header_bits + cbits + blocks[0][-1] + blocks[1][-1]
                invalid.append(replace_wire_bits(encoded, offset, width, (1 << width) - 1))
            for data in invalid:
                with self.assertRaises(ValueError):
                    scheme.decode_signature(data)
                self.assertFalse(scheme.verify(pk, b"test message", data))
            q_width = (p.modulus - 1).bit_length()
            # q itself is representable at this bit width, but is not a residue.
            # The public key's t follows the matrix seed.
            for original, decoder, offset in (
                    (scheme.encode_public_key(pk), scheme.decode_public_key,
                     header_bits + 8 * p.seed_bytes),
                    (scheme.encode_response(responses[1]), scheme.decode_response, header_bits)):
                data = replace_wire_bits(original, offset, q_width, p.modulus)
                with self.assertRaises(ValueError):
                    decoder(data)

    def test_signature_lengths_are_fixed_and_match_layout(self):
        for optimized in (False, True):
            scheme, pk, _, signers = self.fixture(optimized)
            lengths = scheme.encoded_lengths()
            for index, selected in enumerate(((1, 2, 3), (1, 2, 3, 4, 5))):
                commitments, responses, sig = self.sign(scheme, pk, signers, selected,
                                                        eid=b"length" + bytes((index,)))
                self.assertEqual(len(scheme.encode_signature(sig)), lengths["signature"])
                self.assertEqual(len(scheme.encode_public_key(pk)), lengths["public_key"])
                self.assertEqual(len(scheme.encode_commitment(commitments[1])), lengths["commitment"])
                self.assertEqual(len(scheme.encode_response(responses[1])), lengths["response"])

    def test_encoder_refuses_signatures_beyond_the_bounds(self):
        for optimized in (False, True):
            scheme, pk, _, signers = self.fixture(optimized)
            _, _, sig = self.sign(scheme, pk, signers, (1, 2, 3))
            limit = scheme._signature_blocks()[0][2]
            with self.assertRaises(ValueError):
                scheme.encode_signature(replace(sig, z=change_coefficient(sig.z, 0, 0, limit + 1)))
            # Many coefficients at the per-coefficient limit violate the l2 bound.
            heavy = tuple(tuple(limit for _ in poly) for poly in sig.z)
            self.assertFalse(scheme.verify(pk, b"test message", replace(sig, z=heavy)))
            with self.assertRaises(ValueError):
                scheme.encode_signature(replace(sig, z=heavy))

    def test_public_key_rounding_nu_pk(self):
        p = replace(toy_parameters(), nu_pk=3)
        q_pk = (p.modulus + 4) // 8
        scheme = Scheme(p, optimized=True)
        pk, shares = scheme.keygen(rng("nu-pk"))
        self.assertEqual(scheme.qpk, q_pk)
        self.assertTrue(all(0 <= x < q_pk for poly in pk.t for x in poly))
        # t_hat = round(t, 3), with t recomputed independently from the shares.
        secret = reconstructed_secret(shares, (1, 2, 3), p.modulus)
        full_t = vec_sum((secret[:p.rows], mat_vec(pk.A, secret[p.rows:], p.modulus)), p.modulus)
        self.assertEqual(pk.t, tuple(tuple(((x + 4) // 8) % q_pk for x in poly) for poly in full_t))
        signers = {s.party: scheme.signer(pk, s, rng("nu-pk-" + str(s.party))) for s in shares}
        for selected in ((1, 2, 3), (1, 2, 3, 4, 5)):
            _, _, sig = self.sign(scheme, pk, signers, selected, eid=bytes(selected))
            self.assertTrue(scheme.verify(pk, b"test message", sig))
            self.assertTrue(scheme.verify(pk, b"test message", scheme.encode_signature(sig)))
            self.assertEqual(scheme.decode_public_key(scheme.encode_public_key(pk)), pk)
        # The base construction has no key rounding and ignores nu_pk.
        base = Scheme(p, optimized=False)
        self.assertEqual(base.qpk, p.modulus)

    def test_public_matrix_must_match_seed(self):
        scheme, pk, shares, signers = self.fixture()
        # Change one coefficient of A while keeping the seed.
        row = change_coefficient(pk.A[0], 0, 0, (pk.A[0][0][0] + 1) % toy_parameters().modulus)
        forged = replace(pk, A=(row,) + pk.A[1:])
        _, _, sig = self.sign(scheme, pk, signers, (1, 2, 3))
        self.assertTrue(scheme.verify(pk, b"test message", sig))
        self.assertFalse(scheme.verify(forged, b"test message", sig))
        with self.assertRaises(ValueError):
            scheme.signer(forged, shares[0])
        with self.assertRaises(ValueError):
            scheme.encode_public_key(replace(pk, seed=pk.seed[:-1]))

    def test_ntt_and_schoolbook_protocols_agree(self):
        for optimized in (False, True):
            runs = []
            for backend in ("schoolbook", "ntt"):
                scheme, pk, _, signers = self.fixture(optimized, backend=backend, label="backend")
                commitments, responses, signature = self.sign(scheme, pk, signers, (1, 3, 5))
                self.assertTrue(scheme.verify(pk, b"test message", signature))
                runs.append((pk, commitments, responses, signature, scheme.encode_signature(signature)))
            self.assertEqual(runs[0], runs[1])


if __name__ == "__main__":
    unittest.main()
