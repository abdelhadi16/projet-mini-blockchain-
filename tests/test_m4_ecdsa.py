"""
test_m4_ecdsa.py -- tests for Layer M ECDSA (m4_ecdsa.py, attacks, benchmark).

Run with:  python -m unittest tests.test_m4_ecdsa -v
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import unittest
from unittest.mock import patch

from crypto import m4_ecdsa
from benchmarks import m4_ecdsa_benchmark
from attacks import ecdsa_attacks
from crypto.m3_curves import (
    F_N_SECP256K1,
    F_P_SECP256K1,
    G_SECP256K1,
    N_SECP256K1,
    P_SECP256K1,
    SECP256K1,
    PointDecodingError,
)
from crypto.m4_ecdsa import (
    InvalidNonceError,
    InvalidPrivateKeyError,
    InvalidSignatureError,
    N,
    P,
    PRIVATE_KEY_SIZE,
    PUBLIC_KEY_SIZE,
    SIGNATURE_SIZE,
    decode_public_key,
    encode_signature,
    generate_keypair,
    generate_private_key,
    generate_public_key,
    hash_message,
    hash_to_scalar,
    int2octets,
    bits2int,
    bits2octets,
    is_valid_public_key,
    malleate_signature,
    private_key_from_bytes,
    private_key_to_bytes,
    public_key_from_private,
    rfc6979_nonces,
    sign,
    sign_message,
    sign_with_nonce,
    split_signature,
    validate_private_key,
    verify,
    verify_signature,
    verify_without_low_s,
)
from crypto.math_utils import sha256

_FN = F_N_SECP256K1
_LOW_S_MAX = N // 2

# RFC 6979 / secp256k1 / SHA-256 published test vectors (bitcointalk
# topic=581411).  The expected signatures are low-s canonical forms; the
# raw signatures computed from the same published k have s > n/2.
RFC6979_VECTORS = [
    (
        "01",
        "Satoshi Nakamoto",
        "8F8A276C19F4149656B280621E358CCE24F5F52542772691EE69063B74F15D15",
        "934b1ea10a4b3c1757e2b0c017d0b6143ce3c9a7e6a4a49860d7a6ab210ee3d8"
        "2442ce9d2b916064108014783e923ec36b49743e2ffa1c4496f01a512aafd9e5",
    ),
    (
        "01",
        "All those moments will be lost in time, like tears in rain. "
        "Time to die...",
        "38AA22D72376B4DBC472E06C3BA403EE0A394DA63FC58D88686C611ABA98D6B3",
        "8600dbd41e348fe5c9465ab92d23e3db8b98b873beecd930736488696438cb6b"
        "547fe64427496db33bf66019dacbf0039c04199abb0122918601db38a72cfc21",
    ),
    (
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364140",
        "Satoshi Nakamoto",
        "33A19B60E25FB6F4435AF53A3D42D493644827367E6453928554F43E49AA6F90",
        "FD567D121DB66E382991534ADA77A6BD3106F0A1098C231E47993447CD6AF2D0"
        "6B39CD0EB1BC8603E159EF5C20A5C8AD685A45B06CE9BEBED3F153D10D93BED5",
    ),
    (
        "f8b8af8ce3c7cca5e300d33939540c10d45ce001b8f252bfbc57ba0342904181",
        "Alan Turing",
        "525A82B70E67874398067543FD84C83D30C175FDC45FDEEE082FE13B1D7CFDF1",
        "7063ae83e7f62bbb171798131b4a0564b956930092b33b07b395615d9ec7e15c"
        "58dfcc1e00a35e1572f366ffe34ba0fc47db1e7189759b9fb233c5b05ab388ea",
    ),
    (
        "0000000000000000000000000000000000000000000000000000000000000001",
        "Everything should be made as simple as possible, but not simpler.",
        "EC633BD56A5774A0940CB97E27A9E4E51DC94AF737596A0C5CBB3D30332D92A5",
        "33a69cd2065432a30f3d1ce4eb0d59b8ab58c74f27c41a7fdb5696ad4e6108c9"
        "6f807982866f785d3f6418d24163ddae117b7db4d5fdf0071de069fa54342262",
    ),
]

# A fixed private key used across tests (well inside [1, n-1]).
FIXED_D = int(
    "2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f70819", 16
)
FIXED_MSG = b"m4 ecdsa test message"


def _raw_signature(r: int, s: int) -> bytes:
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


class TestRFC6979(unittest.TestCase):
    def test_published_nonces(self):
        for d_hex, message, k_hex, _ in RFC6979_VECTORS:
            with self.subTest(message=message[:24]):
                d = int(d_hex, 16)
                k = next(rfc6979_nonces(d, message.encode()))
                self.assertEqual(k, int(k_hex, 16))

    def test_published_signatures_are_low_s_canonical(self):
        for d_hex, message, _, sig_hex in RFC6979_VECTORS:
            with self.subTest(message=message[:24]):
                d = int(d_hex, 16)
                raw_message = message.encode()
                signature = sign(raw_message, d)
                self.assertEqual(signature.hex(), sig_hex.lower())
                self.assertEqual(len(signature), 64)
                r, s = split_signature(signature)
                self.assertLessEqual(s, _LOW_S_MAX)
                self.assertTrue(verify(raw_message, signature, generate_public_key(d)))

    def test_low_s_normalization_changes_published_raw_signature(self):
        # First published vector: raw s is high, published s is n - raw_s.
        d_hex, message, k_hex, sig_hex = RFC6979_VECTORS[0]
        d = int(d_hex, 16)
        k = int(k_hex, 16)
        raw_message = message.encode()
        raw_signature = sign_with_nonce(raw_message, d, k, low_s=False)
        low_signature = sign_with_nonce(raw_message, d, k, low_s=True)
        self.assertEqual(low_signature.hex(), sig_hex.lower())
        self.assertNotEqual(raw_signature, low_signature)
        r_raw, s_raw = split_signature(raw_signature)
        r_low, s_low = split_signature(low_signature)
        self.assertEqual(r_raw, r_low)
        self.assertGreater(s_raw, _LOW_S_MAX)
        self.assertEqual(s_raw, N - s_low)
        pub = generate_public_key(d)
        self.assertTrue(verify_without_low_s(raw_message, raw_signature, pub))
        self.assertFalse(verify(raw_message, raw_signature, pub))

    def test_rfc6979_nonce_generator_is_deterministic_and_resumable(self):
        message = b"resumable nonce test"
        first = rfc6979_nonces(FIXED_D, message)
        k1 = next(first)
        k2 = next(first)
        k3 = next(first)
        self.assertTrue(1 <= k1 < N)
        self.assertTrue(1 <= k2 < N)
        self.assertTrue(1 <= k3 < N)
        fresh = rfc6979_nonces(FIXED_D, message)
        self.assertEqual([k1, k2, k3], [next(fresh), next(fresh), next(fresh)])
        self.assertEqual(len({k1, k2, k3}), 3)

    def test_rfc6979_helpers(self):
        self.assertEqual(bits2int(bytes.fromhex("1234"), 12), 0x123)
        self.assertEqual(bits2int(bytes.fromhex("1234"), 16), 0x1234)
        self.assertEqual(bits2int(b"\x00" * 32), 0)
        self.assertEqual(bits2int(b"\xff" * 32), 2**256 - 1)
        self.assertEqual(int2octets(1), b"\x00" * 31 + b"\x01")
        self.assertEqual(len(int2octets(N - 1)), 32)
        with self.assertRaises(ValueError):
            int2octets(-1)
        with self.assertRaises(ValueError):
            int2octets(1 << 256)
        self.assertEqual(
            bits2octets(b"\xff" * 32),
            ((2**256 - 1) % N).to_bytes(32, "big"),
        )
        self.assertEqual(bits2octets(sha256(b"abc")), int2octets(hash_to_scalar(b"abc")))

    def test_same_key_and_message_always_same_signature(self):
        sig1 = sign(FIXED_MSG, FIXED_D)
        sig2 = sign(bytearray(FIXED_MSG), FIXED_D)
        self.assertEqual(sig1, sig2)
        self.assertNotEqual(sig1, sign(b"another message", FIXED_D))
        self.assertNotEqual(sig1, sign(FIXED_MSG, FIXED_D + 1))


class TestKeyGeneration(unittest.TestCase):
    def test_private_keys_are_in_range_and_random(self):
        keys = [generate_private_key() for _ in range(6)]
        for d in keys:
            self.assertIsInstance(d, int)
            self.assertNotIsInstance(d, bool)
            self.assertTrue(1 <= d < N)
            self.assertEqual(validate_private_key(d), d)
        self.assertGreater(len(set(keys)), 1)

    def test_public_key_derivation_is_compressed_and_matches_curve(self):
        for d in (1, 2, 7, FIXED_D, N - 1):
            with self.subTest(d=d):
                pub = public_key_from_private(d)
                self.assertEqual(len(pub), 33)
                self.assertIn(pub[0], (0x02, 0x03))
                point = SECP256K1.mul(d, G_SECP256K1)
                self.assertEqual(pub, SECP256K1.encode_point(point))
                self.assertEqual(decode_public_key(pub), point)
                self.assertTrue(is_valid_public_key(pub))
                self.assertEqual(generate_public_key(d), pub)
        # Compressed encoding of G has even y (prefix 02).
        self.assertEqual(
            public_key_from_private(1).hex(),
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        )
        # (n-1)G = -G has odd y (prefix 03), same x.
        self.assertEqual(
            decode_public_key(generate_public_key(N - 1)),
            SECP256K1.neg(G_SECP256K1),
        )

    def test_keypair_consistency(self):
        for _ in range(3):
            d, pub = generate_keypair()
            self.assertTrue(1 <= d < N)
            self.assertEqual(len(pub), 33)
            self.assertEqual(pub, public_key_from_private(d))
            self.assertEqual(len(private_key_to_bytes(d)), 32)
            self.assertEqual(private_key_from_bytes(private_key_to_bytes(d)), d)

    def test_invalid_private_keys(self):
        for bad in (0, -1, N, N + 1, True, False, "1", 1.0, None):
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(InvalidPrivateKeyError):
                    validate_private_key(bad)  # type: ignore[arg-type]
                with self.assertRaises(InvalidPrivateKeyError):
                    public_key_from_private(bad)  # type: ignore[arg-type]
        for data in (b"", b"\x00" * 31, b"\x00" * 33):
            with self.assertRaises(InvalidPrivateKeyError):
                private_key_from_bytes(data)
        with self.assertRaises(InvalidPrivateKeyError):
            private_key_from_bytes(b"\x00" * 32)
        with self.assertRaises(InvalidPrivateKeyError):
            private_key_from_bytes(N.to_bytes(32, "big"))

    def test_public_key_validation_is_strict(self):
        valid = generate_public_key(FIXED_D)
        self.assertTrue(is_valid_public_key(valid))
        bad_keys = [
            b"",
            b"\x00",
            b"\x02" * 32,
            b"\x02" * 34,
            b"\x04" + valid[1:] + b"\x00" * 32,  # uncompressed is not allowed
            b"\x04" + valid[1:],  # bad prefix, 33 bytes
            b"\x02" + P.to_bytes(32, "big"),  # x == p
            b"\x02" + (P + 1).to_bytes(32, "big"),  # x > p
            b"\x02" + (5).to_bytes(32, "big"),  # x^3+7 is a non-square
        ]
        for data in bad_keys:
            with self.subTest(data=data.hex()[:20], length=len(data)):
                with self.assertRaises(PointDecodingError):
                    decode_public_key(data)
                self.assertFalse(is_valid_public_key(data))
        # w2 = (x^3+7) is non-square for x = 5 (checks the fixture).
        self.assertEqual(F_P_SECP256K1.legendre((5**3 + 7) % P), -1)


class TestSigningAndVerification(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.public_key = public_key_from_private(FIXED_D)
        cls.signature = sign(FIXED_MSG, FIXED_D)

    def test_signature_format_size_and_low_s(self):
        sig = self.signature
        self.assertEqual(len(sig), 64)
        r, s = split_signature(sig)
        self.assertTrue(1 <= r < N)
        self.assertTrue(1 <= s <= _LOW_S_MAX)
        self.assertTrue(verify(FIXED_MSG, sig, self.public_key))
        # bytes-like inputs are accepted
        self.assertTrue(
            verify(
                bytearray(FIXED_MSG),
                bytearray(sig),
                bytearray(self.public_key),
            )
        )
        self.assertTrue(verify(memoryview(FIXED_MSG), memoryview(sig), memoryview(self.public_key)))

    def test_wrong_message_key_and_tampered_signature_are_rejected(self):
        other_d = FIXED_D + 1
        other_pub = public_key_from_private(other_d)
        self.assertFalse(verify(b"wrong message", self.signature, self.public_key))
        self.assertFalse(verify(FIXED_MSG, self.signature, other_pub))
        r, s = split_signature(self.signature)
        tampered_r = bytes([self.signature[0] ^ 1]) + self.signature[1:]
        tampered_s = self.signature[:-1] + bytes([self.signature[-1] ^ 1])
        self.assertFalse(verify(FIXED_MSG, tampered_r, self.public_key))
        self.assertFalse(verify(FIXED_MSG, tampered_s, self.public_key))
        self.assertFalse(verify(FIXED_MSG, _raw_signature(r, s + 1), self.public_key))

    def test_malformed_signature_and_public_key_return_false(self):
        for bad_sig in (
            b"",
            b"\x00" * 63,
            b"\x00" * 65,
            None,
            123,
            "signature",
        ):
            with self.subTest(sig=repr(bad_sig)):
                self.assertFalse(verify(FIXED_MSG, bad_sig, self.public_key))  # type: ignore[arg-type]
        r, s = split_signature(self.signature)
        bad_keys = [
            b"",
            b"\x00",
            b"\x02" * 32,
            b"\x04" + self.public_key[1:],
            b"\x02" + (P).to_bytes(32, "big"),
            b"\x02" + (5).to_bytes(32, "big"),
            None,
            123,
        ]
        for bad_pub in bad_keys:
            with self.subTest(pub=repr(bad_pub)):
                self.assertFalse(verify(FIXED_MSG, _raw_signature(r, s), bad_pub))  # type: ignore[arg-type]

    def test_out_of_range_r_and_s_are_rejected(self):
        _, s = split_signature(self.signature)
        r, _ = split_signature(self.signature)
        for bad_r, bad_s in (
            (0, s),
            (N, s),
            (2**256 - 1, s),
            (r, 0),
            (r, N),
            (r, 2**256 - 1),
            (0, 0),
            (N, N),
        ):
            sig = _raw_signature(bad_r, bad_s)
            with self.subTest(r=bad_r, s=bad_s):
                self.assertFalse(verify(FIXED_MSG, sig, self.public_key))
                self.assertFalse(verify_without_low_s(FIXED_MSG, sig, self.public_key))

    def test_malleability_and_low_s_rule(self):
        alternate = malleate_signature(self.signature)
        self.assertNotEqual(alternate, self.signature)
        r, s = split_signature(self.signature)
        r_alt, s_alt = split_signature(alternate)
        self.assertEqual(r_alt, r)
        self.assertEqual(s_alt, N - s)
        self.assertGreater(s_alt, _LOW_S_MAX)
        # Mathematically valid plain ECDSA, but rejected by the low-s verifier.
        self.assertTrue(verify_without_low_s(FIXED_MSG, self.signature, self.public_key))
        self.assertTrue(verify_without_low_s(FIXED_MSG, alternate, self.public_key))
        self.assertTrue(verify(FIXED_MSG, self.signature, self.public_key))
        self.assertFalse(verify(FIXED_MSG, alternate, self.public_key))
        # Applying the transformation twice returns the canonical signature.
        self.assertEqual(malleate_signature(alternate), self.signature)
        with self.assertRaises(InvalidSignatureError):
            malleate_signature(b"\x00" * 63)

    def test_verify_rejects_point_at_infinity_result(self):
        # Pick d_bad = -e/r mod n so that u1*G + u2*Q_bad = O for this
        # signature: the verifier must reject instead of comparing x(R).
        r, _ = split_signature(self.signature)
        e = hash_to_scalar(FIXED_MSG)
        d_bad = _FN.mul(_FN.neg(e), _FN.inv(r))
        self.assertTrue(1 <= d_bad < N)
        q_bad = public_key_from_private(d_bad)
        self.assertFalse(verify(FIXED_MSG, self.signature, q_bad))

    def test_sign_with_nonce_requires_valid_nonce(self):
        for bad in (0, -1, N, N + 1, True, 1.5, None):
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(InvalidNonceError):
                    sign_with_nonce(FIXED_MSG, FIXED_D, bad)  # type: ignore[arg-type]

    def test_message_must_be_bytes_like(self):
        for bad in ("text", 123, None, [1, 2]):
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(TypeError):
                    sign(bad, FIXED_D)  # type: ignore[arg-type]
                with self.assertRaises(TypeError):
                    verify(bad, self.signature, self.public_key)  # type: ignore[arg-type]
        # Empty message is valid bytes.
        empty_sig = sign(b"", FIXED_D)
        self.assertEqual(len(empty_sig), 64)
        self.assertTrue(verify(b"", empty_sig, self.public_key))

    def test_hash_to_scalar_and_scalar_field_use_modulo_n(self):
        self.assertEqual(
            hash_to_scalar(FIXED_MSG),
            int.from_bytes(hashlib.sha256(FIXED_MSG).digest(), "big") % N,
        )
        self.assertIs(hash_message, hash_to_scalar)
        # Force a digest above n: the result must be reduced modulo n.
        with patch("crypto.m4_ecdsa.sha256", return_value=b"\xff" * 32):
            reduced = hash_to_scalar(b"any message")
        self.assertEqual(reduced, (2**256 - 1) % N)
        self.assertLess(reduced, N)
        self.assertNotEqual(reduced, 2**256 - 1)
        # Scalar field is F_n, not the base field F_p.
        self.assertEqual(_FN.p, N)
        self.assertNotEqual(_FN.p, P)
        self.assertEqual(F_P_SECP256K1.p, P)

    def test_signature_formula_uses_scalar_arithmetic_mod_n(self):
        # Recompute the first RFC vector independently in F_n.
        d_hex, message, k_hex, _ = RFC6979_VECTORS[0]
        d = int(d_hex, 16)
        k = int(k_hex, 16)
        raw_message = message.encode()
        R = SECP256K1.mul(k, G_SECP256K1)
        r = R.x % N
        e = int.from_bytes(sha256(raw_message), "big") % N
        expected_s = _FN.mul(
            _FN.inv(k), _FN.add(e, _FN.mul(r, d))
        )
        if expected_s > _LOW_S_MAX:
            expected_s = N - expected_s
        self.assertEqual(
            split_signature(sign(raw_message, d)), (r, expected_s)
        )

    def test_legacy_aliases(self):
        self.assertIs(sign_message, sign)
        self.assertIs(verify_signature, verify)
        self.assertEqual(len(generate_public_key(FIXED_D)), 33)
        self.assertEqual(sign_message(FIXED_MSG, FIXED_D), self.signature)
        self.assertTrue(verify_signature(FIXED_MSG, self.signature, self.public_key))


class TestReferenceLibraryCrossCheck(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import ec, utils
            from cryptography.hazmat.primitives.serialization import (
                Encoding,
                PublicFormat,
            )
        except ImportError:  # pragma: no cover
            raise unittest.SkipTest("cryptography is not installed")
        cls.hashes = hashes
        cls.ec = ec
        cls.utils = utils
        cls.Encoding = Encoding
        cls.PublicFormat = PublicFormat

    def _reference_private(self, d: int):
        return self.ec.derive_private_key(d, self.ec.SECP256K1())

    def _reference_compressed(self, private_key) -> bytes:
        return private_key.public_key().public_bytes(
            self.Encoding.X962, self.PublicFormat.CompressedPoint
        )

    def test_public_keys_match_reference(self):
        for d in (1, 2, 3, 7, 0xDEADBEEF, FIXED_D, N - 1):
            with self.subTest(d=d):
                private_key = self._reference_private(d)
                numbers = private_key.public_key().public_numbers()
                ours = SECP256K1.mul(d, G_SECP256K1)
                self.assertEqual((numbers.x, numbers.y), (ours.x, ours.y))
                reference_pub = self._reference_compressed(private_key)
                self.assertEqual(public_key_from_private(d), reference_pub)
                self.assertEqual(decode_public_key(reference_pub), ours)

    def test_our_signature_verifies_with_reference_library(self):
        for index, message in enumerate(
            (b"", b"hello", FIXED_MSG, b"x" * 1024)
        ):
            with self.subTest(index=index, size=len(message)):
                private_key = self._reference_private(FIXED_D + index)
                public_key = self._reference_compressed(private_key)
                signature = sign(message, FIXED_D + index)
                r, s = split_signature(signature)
                self.assertLessEqual(s, _LOW_S_MAX)
                der = self.utils.encode_dss_signature(r, s)
                # Raises InvalidSignature if cryptography rejects it.
                private_key.public_key().verify(
                    der, message, self.ec.ECDSA(self.hashes.SHA256())
                )
                # The same public key bytes work in our verifier.
                self.assertTrue(verify(message, signature, public_key))

    def test_reference_signatures_verify_with_our_module(self):
        for index, message in enumerate(
            (b"", b"from cryptography", FIXED_MSG, b"y" * 512)
        ):
            with self.subTest(index=index, size=len(message)):
                d = FIXED_D + 100 + index
                private_key = self._reference_private(d)
                public_key = self._reference_compressed(private_key)
                der = private_key.sign(
                    message, self.ec.ECDSA(self.hashes.SHA256())
                )
                r, s = self.utils.decode_dss_signature(der)
                self.assertTrue(1 <= r < N and 1 <= s < N)
                raw_signature = _raw_signature(r, s)
                # Plain ECDSA from the reference is always valid before the
                # protocol's low-s normalization.
                self.assertTrue(
                    verify_without_low_s(message, raw_signature, public_key)
                )
                normalized = _raw_signature(
                    r, s if s <= _LOW_S_MAX else N - s
                )
                self.assertTrue(verify(message, normalized, public_key))
                # Strict verifier accepts the reference output iff it is low-s.
                self.assertEqual(
                    verify(message, raw_signature, public_key),
                    s <= _LOW_S_MAX,
                )
                # Malleability is symmetric with the reference plain signature.
                self.assertTrue(
                    verify_without_low_s(
                        message, malleate_signature(normalized), public_key
                    )
                )


class TestAttacks(unittest.TestCase):
    PRIVATE_KEY = int(
        "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef", 16
    )
    NONCE = int(
        "0f1e2d3c4b5a69788796a5b4c3d2e1f00112233445566778899aabbccddeeff0", 16
    )
    MSG1 = b"attack test message one"
    MSG2 = b"attack test message two"

    def _sign(self, message, nonce, *, low_s=True):
        return sign_with_nonce(message, self.PRIVATE_KEY, nonce, low_s=low_s)

    def test_reused_nonce_recovery_with_canonical_low_s(self):
        sig1 = self._sign(self.MSG1, self.NONCE)
        sig2 = self._sign(self.MSG2, self.NONCE)
        recovered = ecdsa_attacks.recover_private_key_reused_nonce(
            self.MSG1, sig1, self.MSG2, sig2
        )
        self.assertEqual(recovered, self.PRIVATE_KEY)

    def test_reused_nonce_recovery_handles_raw_and_mixed_sign_forms(self):
        raw1 = self._sign(self.MSG1, self.NONCE, low_s=False)
        raw2 = self._sign(self.MSG2, self.NONCE, low_s=False)
        canonical1 = self._sign(self.MSG1, self.NONCE, low_s=True)
        canonical2 = self._sign(self.MSG2, self.NONCE, low_s=True)
        cases = [
            ("raw", raw1, raw2),
            ("low-s vs raw", canonical1, raw2),
            ("raw vs low-s", raw1, canonical2),
        ]
        for name, sig1, sig2 in cases:
            with self.subTest(case=name):
                recovered = ecdsa_attacks.recover_private_key_reused_nonce(
                    self.MSG1, sig1, self.MSG2, sig2
                )
                self.assertEqual(recovered, self.PRIVATE_KEY)

    def test_reused_nonce_attack_rejects_bad_inputs(self):
        sig1 = self._sign(self.MSG1, self.NONCE)
        sig2 = self._sign(self.MSG2, self.NONCE + 1)
        with self.assertRaises(ecdsa_attacks.AttackError):
            ecdsa_attacks.recover_private_key_reused_nonce(
                self.MSG1, sig1, self.MSG2, sig2
            )
        # Same message, same nonce -> identical signatures, no new equation.
        same = self._sign(self.MSG1, self.NONCE)
        with self.assertRaises(ecdsa_attacks.AttackError):
            ecdsa_attacks.recover_private_key_reused_nonce(
                self.MSG1, sig1, self.MSG1, same
            )
        with self.assertRaises(ecdsa_attacks.AttackError):
            ecdsa_attacks.recover_private_key_reused_nonce(
                self.MSG1, sig1[:-1], self.MSG2, sig1
            )
        bad_r = _raw_signature(0, 1)
        with self.assertRaises(ecdsa_attacks.AttackError):
            ecdsa_attacks.recover_private_key_reused_nonce(
                self.MSG1, bad_r, self.MSG2, sig1
            )
        with self.assertRaises(TypeError):
            ecdsa_attacks.recover_private_key_reused_nonce(
                "not bytes", sig1, self.MSG2, sig1  # type: ignore[arg-type]
            )

    def test_related_nonce_recovery(self):
        for a, b in ((3, 5), (1, 7), (2, 0), (0, 9), (-2, 11)):
            with self.subTest(a=a, b=b):
                nonce2 = (a * self.NONCE + b) % N
                if nonce2 == 0:
                    nonce2 = 1
                sig1 = self._sign(self.MSG1, self.NONCE)
                sig2 = self._sign(self.MSG2, nonce2)
                recovered = (
                    ecdsa_attacks.recover_private_key_related_nonces(
                        self.MSG1, sig1, self.MSG2, sig2, a, b
                    )
                )
                self.assertEqual(recovered, self.PRIVATE_KEY)

    def test_related_nonce_recovery_handles_raw_and_sign_flips(self):
        a, b = 3, 5
        nonce2 = (a * self.NONCE + b) % N
        raw1 = self._sign(self.MSG1, self.NONCE, low_s=False)
        raw2 = self._sign(self.MSG2, nonce2, low_s=False)
        canonical1 = self._sign(self.MSG1, self.NONCE, low_s=True)
        canonical2 = self._sign(self.MSG2, nonce2, low_s=True)
        for name, sig1, sig2 in (
            ("raw", raw1, raw2),
            ("canonical vs raw", canonical1, raw2),
            ("raw vs canonical", raw1, canonical2),
        ):
            with self.subTest(case=name):
                recovered = (
                    ecdsa_attacks.recover_private_key_related_nonces(
                        self.MSG1, sig1, self.MSG2, sig2, a, b
                    )
                )
                self.assertEqual(recovered, self.PRIVATE_KEY)

    def test_related_nonce_attack_rejects_wrong_relation(self):
        sig1 = self._sign(self.MSG1, self.NONCE)
        nonce2 = (3 * self.NONCE + 5) % N
        sig2 = self._sign(self.MSG2, nonce2)
        with self.assertRaises(ecdsa_attacks.AttackError):
            ecdsa_attacks.recover_private_key_related_nonces(
                self.MSG1, sig1, self.MSG2, sig2, 3, 6
            )
        with self.assertRaises(TypeError):
            ecdsa_attacks.recover_private_key_related_nonces(
                self.MSG1, sig1, self.MSG2, sig2, "3", 5  # type: ignore[arg-type]
            )

    def test_demo_runner(self):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            results = ecdsa_attacks.run_demos(save_path=None)
        self.assertTrue(results["reused_nonce"]["match"])
        self.assertTrue(results["reused_nonce"]["both_signatures_verify"])
        self.assertTrue(results["related_nonces"]["match"])
        self.assertTrue(results["related_nonces"]["relation_check"])
        self.assertTrue(results["malleability"]["demo_ok"])
        self.assertTrue(results["malleability"]["canonical_verifies_low_s"])
        self.assertTrue(
            results["malleability"]["alternate_verifies_plain_ecdsa"]
        )
        self.assertTrue(
            results["malleability"]["alternate_rejected_by_low_s_verifier"]
        )
        self.assertIn("Reused nonce", buffer.getvalue())


class TestBenchmarkAndCompatibility(unittest.TestCase):
    def test_benchmark_records_sizes_timings_and_checks(self):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            results = m4_ecdsa_benchmark.run_benchmark(
                repetitions=2, warmup=1, save_path=None
            )
        self.assertEqual(results["algorithm"], "ECDSA")
        self.assertEqual(results["curve"], "secp256k1")
        self.assertEqual(results["sizes"]["private_key_bytes"], 32)
        self.assertEqual(results["sizes"]["public_key_bytes"], 33)
        self.assertEqual(results["sizes"]["signature_bytes"], 64)
        self.assertEqual(PRIVATE_KEY_SIZE, 32)
        self.assertEqual(PUBLIC_KEY_SIZE, 33)
        self.assertEqual(SIGNATURE_SIZE, 64)
        self.assertTrue(all(results["checks"].values()))
        for operation in ("keygen", "sign", "verify"):
            summary = results["timings_ms"][operation]
            self.assertEqual(len(summary["samples_ms"]), 2)
            self.assertGreater(summary["mean_ms"], 0)
            self.assertLessEqual(summary["min_ms"], summary["mean_ms"])
            self.assertGreaterEqual(summary["max_ms"], summary["mean_ms"])
            self.assertGreaterEqual(summary["stdev_ms"], 0)
        self.assertIn("ECDSA secp256k1", buffer.getvalue())

    def test_benchmark_rejects_bad_arguments(self):
        with self.assertRaises(ValueError):
            m4_ecdsa_benchmark.run_benchmark(repetitions=0, warmup=0)
        with self.assertRaises(ValueError):
            m4_ecdsa_benchmark.run_benchmark(repetitions=1, warmup=-1)

    def test_ecdsa_shim_reexports_canonical_module(self):
        from crypto import ecdsa

        for name in (
            "generate_private_key",
            "generate_public_key",
            "generate_keypair",
            "sign",
            "sign_message",
            "verify",
            "verify_signature",
            "sign_with_nonce",
            "verify_without_low_s",
            "hash_message",
            "hash_to_scalar",
            "malleate_signature",
            "split_signature",
            "encode_signature",
        ):
            with self.subTest(name=name):
                self.assertIs(getattr(ecdsa, name), getattr(m4_ecdsa, name))
        signature = ecdsa.sign_message(FIXED_MSG, FIXED_D)
        self.assertEqual(signature, sign(FIXED_MSG, FIXED_D))
        self.assertTrue(
            ecdsa.verify_signature(
                FIXED_MSG, signature, public_key_from_private(FIXED_D)
            )
        )

    def test_secp256k1_shim_delegates_to_m3_curve(self):
        from crypto import secp256k1 as legacy

        self.assertIs(legacy.CURVE, SECP256K1)
        self.assertEqual(legacy.P, P_SECP256K1)
        self.assertEqual(legacy.N, N_SECP256K1)
        self.assertEqual(legacy.G, (G_SECP256K1.x, G_SECP256K1.y))
        self.assertTrue(legacy.is_on_curve(legacy.G))
        self.assertTrue(legacy.is_on_curve(None))
        self.assertFalse(legacy.is_on_curve((legacy.Gx, legacy.Gy + 1)))
        self.assertEqual(legacy.point_neg(None), None)
        self.assertEqual(legacy.point_add(legacy.G, None), legacy.G)
        self.assertIsNone(legacy.point_add(legacy.G, legacy.point_neg(legacy.G)))
        for k in (1, 2, 7, FIXED_D):
            with self.subTest(k=k):
                point = SECP256K1.mul(k, G_SECP256K1)
                self.assertEqual(legacy.scalar_mult(k, legacy.G), (point.x, point.y))
        self.assertEqual(legacy.point_add(legacy.G, legacy.G), legacy.scalar_mult(2, legacy.G))


if __name__ == "__main__":
    unittest.main(verbosity=2)
