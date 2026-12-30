"""
test_m3.py -- tests for Member 2's Layer M task (m3_curves.py, m3_ecdlp.py).

Run with:  python -m unittest tests.test_m3 -v
"""

from __future__ import annotations

import hashlib
import random
import unittest

from benchmarks import m3_ecdlp
from crypto.m3_curves import (
    B_ED25519,
    COFACTOR_ED25519,
    COFACTOR_SECP256K1,
    D_ED25519,
    ED25519,
    F_L_ED25519,
    F_N_SECP256K1,
    F_P_ED25519,
    F_P_SECP256K1,
    G_SECP256K1,
    L_ED25519,
    N_SECP256K1,
    P_ED25519,
    P_SECP256K1,
    SECP256K1,
    CoordinateOutOfRangeError,
    EdwardsPoint,
    IdentityPointError,
    InvalidLengthError,
    InvalidPrefixError,
    InvalidSignBitError,
    NotOnCurveError,
    NotSquareError,
    PointDecodingError,
    SmallOrderPointError,
    WeierstrassPoint,
)

# Published secp256k1 scalar multiples (k*G) used as fixed vectors.
SECP_VECTORS = {
    1: (
        0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
        0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
    ),
    2: (
        0xC6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5,
        0x1AE168FEA63DC339A3C58419466CEAEEF7F632653266D0E1236431A950CFE52A,
    ),
    3: (
        0xF9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9,
        0x388F7B0F632DE8140FE337E62A37F3566500A99934C2231B6CB9FD7584B8E672,
    ),
    7: (
        0x5CBDF0646E5DB4EAA398F365F2EA7A0E3D419B7E0330E39CE92BDDEDCAC4F9BC,
        0x6AEBCA40BA255960A3178D6D861A54DBA813D0B813FDE7B5A5082628087264DA,
    ),
    0xDEADBEEF: (
        0x76D2FDF1302D1FA9556F4DF94EC84CEFBA6D482E54F47C6C2A238C1BAA560F0E,
        0xB754AC7E7A3E09C44184CB451A4F5FB557F32053EB015DFFEBB655B5CFD54D8A,
    ),
    0x1234567890ABCDEF: (
        0xF973A0B87062C389D125D8199E803B832B6AC6BF7867A4F6CD87506060FC4C58,
        0x4B4A0A3F26C988C54C236B224C48BB605B265949E65C098ECD87A581CA10E25D,
    ),
}

# RFC 8032 section 7.1 test vectors (seed -> encoded public key A = a*B).
RFC8032_VECTORS = [
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    ),
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
    ),
]

# The 8 torsion points of Ed25519 (encodings produced by multiplying random
# points by ell; independently these are the well-known small-order keys).
ED25519_SMALL_ORDER_ENCODINGS = [
    "0100000000000000000000000000000000000000000000000000000000000000",  # identity
    "0000000000000000000000000000000000000000000000000000000000000000",  # order 4
    "0000000000000000000000000000000000000000000000000000000000000080",  # order 4
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",  # order 2
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",  # order 8
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",  # order 8
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",  # order 8
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",  # order 8
]


def _clamped_eddsa_scalar(seed: bytes) -> int:
    """RFC 8032 key derivation: clamp the first half of SHA512(seed)."""
    h = hashlib.sha512(seed).digest()
    a = bytearray(h[:32])
    a[0] &= 0xF8
    a[31] &= 0x7F
    a[31] |= 0x40
    return int.from_bytes(a, "little")


def _ed_point_from_y(y: int) -> EdwardsPoint | None:
    """Rebuild a curve point from y (used only to craft test fixtures)."""
    y2 = y * y % P_ED25519
    denominator = (D_ED25519 * y2 + 1) % P_ED25519
    x2 = (y2 - 1) * F_P_ED25519.inv(denominator) % P_ED25519
    if x2 == 0:
        return EdwardsPoint(0, y)
    x = F_P_ED25519.sqrt(x2)
    if x is None:
        return None
    return EdwardsPoint(x, y)


class TestDomainParameters(unittest.TestCase):
    def test_secp256k1_parameters(self):
        self.assertEqual(P_SECP256K1, 2**256 - 2**32 - 977)
        self.assertEqual(COFACTOR_SECP256K1, 1)
        self.assertTrue(SECP256K1.is_on_curve(G_SECP256K1))
        self.assertTrue(SECP256K1.field is F_P_SECP256K1)
        self.assertTrue(SECP256K1.scalar_field is F_N_SECP256K1)
        self.assertIsNot(F_P_SECP256K1, F_N_SECP256K1)
        self.assertEqual(F_P_SECP256K1.p, P_SECP256K1)
        self.assertEqual(F_N_SECP256K1.p, N_SECP256K1)

    def test_ed25519_parameters(self):
        self.assertEqual(P_ED25519, 2**255 - 19)
        self.assertEqual(
            D_ED25519, (-121665 * F_P_ED25519.inv(121666)) % P_ED25519
        )
        self.assertEqual(COFACTOR_ED25519, 8)
        self.assertTrue(ED25519.is_on_curve(B_ED25519))
        self.assertEqual(ED25519.identity, EdwardsPoint(0, 1))
        self.assertTrue(ED25519.field is F_P_ED25519)
        self.assertTrue(ED25519.scalar_field is F_L_ED25519)
        self.assertIsNot(F_P_ED25519, F_L_ED25519)
        # Completeness argument: -1 is a square and d is a non-square mod p.
        self.assertEqual(P_ED25519 % 4, 1)
        self.assertEqual(F_P_ED25519.legendre(D_ED25519), -1)


class TestSecp256k1Group(unittest.TestCase):
    def test_generator_order(self):
        self.assertTrue(SECP256K1.mul(N_SECP256K1, G_SECP256K1).is_infinity)
        self.assertEqual(
            SECP256K1.mul(N_SECP256K1 - 1, G_SECP256K1),
            SECP256K1.neg(G_SECP256K1),
        )
        self.assertFalse(G_SECP256K1.is_infinity)

    def test_published_scalar_multiples(self):
        for k, (x, y) in SECP_VECTORS.items():
            with self.subTest(k=k):
                self.assertEqual(
                    SECP256K1.mul(k, G_SECP256K1), WeierstrassPoint(x, y)
                )

    def test_group_law_random_points(self):
        rng = random.Random(0xC0FFEE)
        a, b, c = (rng.randrange(1, N_SECP256K1) for _ in range(3))
        A = SECP256K1.mul(a, G_SECP256K1)
        B = SECP256K1.mul(b, G_SECP256K1)
        C = SECP256K1.mul(c, G_SECP256K1)

        # identity and inverse
        self.assertEqual(SECP256K1.add(A, SECP256K1.infinity), A)
        self.assertEqual(SECP256K1.add(SECP256K1.infinity, A), A)
        self.assertEqual(
            SECP256K1.add(A, SECP256K1.neg(A)), SECP256K1.infinity
        )
        # commutativity, associativity
        self.assertEqual(SECP256K1.add(A, B), SECP256K1.add(B, A))
        self.assertEqual(
            SECP256K1.add(SECP256K1.add(A, B), C),
            SECP256K1.add(A, SECP256K1.add(B, C)),
        )
        # doubling is self-addition
        self.assertEqual(SECP256K1.double(A), SECP256K1.add(A, A))
        # scalar distributivity: (a + b)G = aG + bG
        self.assertEqual(
            SECP256K1.mul((a + b) % N_SECP256K1, G_SECP256K1),
            SECP256K1.add(A, B),
        )
        # negative and zero scalars
        self.assertEqual(
            SECP256K1.mul(-a, G_SECP256K1), SECP256K1.neg(A)
        )
        self.assertTrue(SECP256K1.mul(0, G_SECP256K1).is_infinity)

    def test_off_curve_point_is_reported(self):
        bad = WeierstrassPoint(G_SECP256K1.x, (G_SECP256K1.y + 1) % P_SECP256K1)
        self.assertFalse(SECP256K1.is_on_curve(bad))
        with self.assertRaises(NotOnCurveError):
            SECP256K1.validate_point(bad)


class TestSecp256k1Encoding(unittest.TestCase):
    def test_roundtrip_and_prefix(self):
        rng = random.Random(11)
        for k in (1, 2, 3, 0xDEADBEEF, rng.randrange(1, N_SECP256K1)):
            point = SECP256K1.mul(k, G_SECP256K1)
            encoded = SECP256K1.encode_point(point)
            self.assertEqual(len(encoded), 33)
            self.assertIn(encoded[0], (0x02, 0x03))
            self.assertEqual(encoded[0] & 1, point.y & 1)
            self.assertEqual(SECP256K1.decode_point(encoded), point)

    def test_infinity_encoding(self):
        self.assertEqual(SECP256K1.encode_point(SECP256K1.infinity), b"\x00")
        with self.assertRaises(IdentityPointError):
            SECP256K1.decode_point(b"\x00")
        self.assertEqual(
            SECP256K1.decode_point(b"\x00", reject_identity=False),
            SECP256K1.infinity,
        )

    def test_invalid_length(self):
        for data in (b"", b"\x02", b"\x02" * 32, b"\x02" * 34, b"\x02" + b"\x00" * 33):
            with self.subTest(length=len(data)):
                with self.assertRaises(InvalidLengthError):
                    SECP256K1.decode_point(data)

    def test_invalid_prefix(self):
        for prefix in (0x00, 0x01, 0x04, 0x05, 0xFF):
            data = bytes([prefix]) + G_SECP256K1.x.to_bytes(32, "big")
            with self.subTest(prefix=hex(prefix)):
                with self.assertRaises(InvalidPrefixError):
                    SECP256K1.decode_point(data)

    def test_coordinate_out_of_range(self):
        for x in (P_SECP256K1, P_SECP256K1 + 1, 2**256 - 1):
            data = b"\x02" + x.to_bytes(32, "big")
            with self.subTest(x=x):
                with self.assertRaises(CoordinateOutOfRangeError):
                    SECP256K1.decode_point(data)

    def test_x_without_square_root(self):
        x = 5  # x^3 + 7 is a quadratic non-residue for x = 5
        self.assertEqual(F_P_SECP256K1.legendre((x**3 + 7) % P_SECP256K1), -1)
        data = b"\x02" + x.to_bytes(32, "big")
        with self.assertRaises(NotSquareError):
            SECP256K1.decode_point(data)

    def test_errors_are_distinct(self):
        classes = [
            InvalidLengthError,
            InvalidPrefixError,
            InvalidSignBitError,
            CoordinateOutOfRangeError,
            NotOnCurveError,
            NotSquareError,
            IdentityPointError,
            SmallOrderPointError,
        ]
        self.assertEqual(len(set(classes)), len(classes))
        for cls in classes:
            self.assertTrue(issubclass(cls, PointDecodingError))

    def test_cross_check_with_cryptography(self):
        try:
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.hazmat.primitives.serialization import (
                Encoding,
                PublicFormat,
            )
        except ImportError:  # pragma: no cover
            self.skipTest("cryptography is not installed")

        for k in (1, 2, 3, 7, 0xDEADBEEF, 0x1234567890ABCDEF):
            with self.subTest(k=k):
                private = ec.derive_private_key(k, ec.SECP256K1())
                nums = private.public_key().public_numbers()
                ours = SECP256K1.mul(k, G_SECP256K1)
                self.assertEqual((nums.x, nums.y), (ours.x, ours.y))
                compressed = private.public_key().public_bytes(
                    Encoding.X962, PublicFormat.CompressedPoint
                )
                self.assertEqual(compressed, SECP256K1.encode_point(ours))
                self.assertEqual(
                    SECP256K1.decode_point(compressed), ours
                )


class TestEd25519Group(unittest.TestCase):
    def test_base_point_order(self):
        self.assertTrue(ED25519.is_on_curve(B_ED25519))
        self.assertEqual(
            ED25519.mul(L_ED25519, B_ED25519), ED25519.identity
        )
        self.assertNotEqual(B_ED25519, ED25519.identity)
        self.assertEqual(ED25519.mul(-1, B_ED25519), ED25519.neg(B_ED25519))

    def test_rfc8032_scalar_vectors(self):
        for seed_hex, expected_pub_hex in RFC8032_VECTORS:
            with self.subTest(seed=seed_hex[:8]):
                a = _clamped_eddsa_scalar(bytes.fromhex(seed_hex))
                pub = ED25519.mul(a, B_ED25519)
                self.assertEqual(ED25519.encode_point(pub).hex(), expected_pub_hex)
                # the RFC public key also decodes and is accepted as a key
                self.assertEqual(ED25519.decode_point(bytes.fromhex(expected_pub_hex)), pub)

    def test_group_law_random_points(self):
        rng = random.Random(0xED25519)
        a, b, c = (rng.randrange(1, L_ED25519) for _ in range(3))
        A = ED25519.mul(a, B_ED25519)
        B = ED25519.mul(b, B_ED25519)
        C = ED25519.mul(c, B_ED25519)

        self.assertEqual(ED25519.add(A, ED25519.identity), A)
        self.assertEqual(ED25519.add(ED25519.identity, A), A)
        self.assertEqual(ED25519.add(A, ED25519.neg(A)), ED25519.identity)
        self.assertEqual(ED25519.add(A, B), ED25519.add(B, A))
        self.assertEqual(
            ED25519.add(ED25519.add(A, B), C),
            ED25519.add(A, ED25519.add(B, C)),
        )
        self.assertEqual(ED25519.double(A), ED25519.add(A, A))

        # unified/complete addition: denominators never vanish
        p = P_ED25519
        products = A.x * B.x % p * A.y % p * B.y % p
        t = D_ED25519 * products % p
        self.assertNotEqual((1 + t) % p, 0)
        self.assertNotEqual((1 - t) % p, 0)

        # scalar distributivity and scalar reduction modulo ell
        self.assertEqual(
            ED25519.mul((a + b) % L_ED25519, B_ED25519),
            ED25519.add(A, B),
        )
        self.assertEqual(ED25519.mul(0, B_ED25519), ED25519.identity)

    def test_cofactor_and_small_order(self):
        self.assertEqual(
            ED25519.cofactor_mul(B_ED25519),
            ED25519.mul(COFACTOR_ED25519, B_ED25519),
        )
        self.assertTrue(ED25519.is_small_order(ED25519.identity))

        # Find a point that is not in the prime-order subgroup: ell*P has a
        # non-trivial small-order component.
        P = None
        for y in range(2, 60):
            candidate = _ed_point_from_y(y)
            if candidate is None or ED25519.is_small_order(candidate):
                continue
            if ED25519.mul(L_ED25519, candidate) != ED25519.identity:
                P = candidate
                break
        self.assertIsNotNone(P, "no mixed-order point found")

        cleared = ED25519.cofactor_mul(P)
        self.assertNotEqual(cleared, ED25519.identity)
        self.assertEqual(ED25519.mul(L_ED25519, cleared), ED25519.identity)
        self.assertFalse(ED25519.is_small_order(cleared))

    def test_off_curve_point_is_reported(self):
        bad = EdwardsPoint(B_ED25519.x, (B_ED25519.y + 1) % P_ED25519)
        self.assertFalse(ED25519.is_on_curve(bad))
        with self.assertRaises(NotOnCurveError):
            ED25519.validate_point(bad)


class TestEd25519Encoding(unittest.TestCase):
    def test_roundtrip(self):
        rng = random.Random(25519)
        for k in (1, 2, 3, rng.randrange(1, L_ED25519)):
            point = ED25519.mul(k, B_ED25519)
            encoded = ED25519.encode_point(point)
            self.assertEqual(len(encoded), 32)
            value = int.from_bytes(encoded, "little")
            self.assertEqual(value & ((1 << 255) - 1), point.y)
            self.assertEqual(value >> 255, point.x & 1)
            self.assertEqual(ED25519.decode_point(encoded), point)

    def test_invalid_length(self):
        for data in (b"", b"\x00" * 31, b"\x00" * 33):
            with self.subTest(length=len(data)):
                with self.assertRaises(InvalidLengthError):
                    ED25519.decode_point(data)

    def test_y_not_below_p(self):
        for y in (P_ED25519, P_ED25519 + 1, (1 << 255) - 1):
            with self.subTest(y=y):
                with self.assertRaises(CoordinateOutOfRangeError):
                    ED25519.decode_point(y.to_bytes(32, "little"))

    def test_non_square_x2(self):
        y = 2  # (y^2 - 1)/(d*y^2 + 1) is a non-square for y = 2
        y2 = y * y % P_ED25519
        x2 = (y2 - 1) * F_P_ED25519.inv((D_ED25519 * y2 + 1) % P_ED25519) % P_ED25519
        self.assertEqual(F_P_ED25519.legendre(x2), -1)
        with self.assertRaises(NotSquareError):
            ED25519.decode_point(y.to_bytes(32, "little"))

    def test_non_canonical_sign_bit(self):
        # y = 1 gives x^2 = 0, so x = 0 and the sign bit must be 0.
        data = (1 | (1 << 255)).to_bytes(32, "little")
        with self.assertRaises(InvalidSignBitError):
            ED25519.decode_point(data)

    def test_identity_rejected(self):
        with self.assertRaises(IdentityPointError):
            ED25519.decode_point(ED25519.encode_point(ED25519.identity))
        self.assertEqual(
            ED25519.decode_point(
                ED25519.encode_point(ED25519.identity),
                reject_identity=False,
                reject_small_order=False,
            ),
            ED25519.identity,
        )

    def test_every_small_order_point_is_refused(self):
        self.assertEqual(len(ED25519_SMALL_ORDER_ENCODINGS), 8)
        for enc_hex in ED25519_SMALL_ORDER_ENCODINGS:
            data = bytes.fromhex(enc_hex)
            with self.subTest(enc=enc_hex[:16]):
                if data == ED25519.encode_point(ED25519.identity):
                    with self.assertRaises(IdentityPointError):
                        ED25519.decode_point(data)
                else:
                    with self.assertRaises(SmallOrderPointError):
                        ED25519.decode_point(data)
                # even with identity allowed, small-order keys stay refused
                if data != ED25519.encode_point(ED25519.identity):
                    with self.assertRaises(SmallOrderPointError):
                        ED25519.decode_point(data, reject_identity=False)


class TestECDLP(unittest.TestCase):
    def test_small_toy_curve_parameters(self):
        self.assertTrue(
            m3_ecdlp.SMALL_CURVE.is_on_curve(m3_ecdlp.SMALL_GENERATOR)
        )
        self.assertTrue(
            m3_ecdlp.SMALL_CURVE.mul(
                m3_ecdlp.SMALL_ORDER, m3_ecdlp.SMALL_GENERATOR
            ).is_infinity
        )

    def test_40_bit_toy_curve_parameters(self):
        self.assertTrue(
            m3_ecdlp.TOY_CURVE.is_on_curve(m3_ecdlp.TOY_GENERATOR)
        )
        self.assertEqual(m3_ecdlp.TOY_ORDER.bit_length(), 40)
        self.assertTrue(
            m3_ecdlp.TOY_CURVE.mul(
                m3_ecdlp.TOY_ORDER, m3_ecdlp.TOY_GENERATOR
            ).is_infinity
        )

    def test_bsgs_and_pollard_rho_on_small_curve(self):
        curve = m3_ecdlp.SMALL_CURVE
        generator = m3_ecdlp.SMALL_GENERATOR
        order = m3_ecdlp.SMALL_ORDER
        rng = random.Random(42)
        for secret in (1, 2, 99, 1000, rng.randrange(2, order - 1)):
            with self.subTest(secret=secret):
                target = curve.mul(secret, generator)
                bsgs = m3_ecdlp.baby_step_giant_step_with_stats(
                    curve, generator, target, order
                )
                self.assertEqual(bsgs.value, secret)
                self.assertEqual(bsgs.baby_steps, 100)  # ceil(sqrt(9851))
                self.assertGreaterEqual(bsgs.giant_steps, 1)
                self.assertLessEqual(bsgs.total_steps, 201)

                rho = m3_ecdlp.pollard_rho_with_stats(
                    curve, generator, target, order, seed=secret
                )
                self.assertEqual(rho.value, secret)
                self.assertGreater(rho.steps, 0)
                self.assertEqual(
                    m3_ecdlp.pollard_rho(curve, generator, target, order, seed=secret),
                    secret,
                )

    def test_ecdlp_rejects_bad_inputs(self):
        curve = m3_ecdlp.SMALL_CURVE
        generator = m3_ecdlp.SMALL_GENERATOR
        off_curve = WeierstrassPoint(generator.x, generator.y + 1)
        with self.assertRaises(ValueError):
            m3_ecdlp.baby_step_giant_step(
                curve, curve.infinity, generator, m3_ecdlp.SMALL_ORDER
            )
        with self.assertRaises(ValueError):
            m3_ecdlp.baby_step_giant_step(
                curve, generator, off_curve, m3_ecdlp.SMALL_ORDER
            )
        with self.assertRaises(ValueError):
            m3_ecdlp.pollard_rho(
                curve, generator, off_curve, m3_ecdlp.SMALL_ORDER
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
