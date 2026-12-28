import unittest

from crypto.ed25519 import (
    BASE,
    D,
    ELL,
    FIELD,
    IDENTITY,
    P,
    InvalidPointError,
    decode_point,
    encode_point,
    int_from_le_bytes,
    int_to_le_bytes,
)

ORDER_8 = decode_point(
    bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05")
)


def on_curve(point) -> bool:
    x, y = point.to_affine()
    return (y * y - x * x - 1 - D * x * x * y * y) % P == 0


class TestBytes(unittest.TestCase):
    def test_against_python(self):
        for value in (0, 1, 255, 256, 0x0102030405, 2**256 - 1):
            data = int_to_le_bytes(value, 32)
            self.assertEqual(data, value.to_bytes(32, "little"))
            self.assertEqual(int_from_le_bytes(data), value)

    def test_value_that_does_not_fit(self):
        for value in (-1, 256):
            with self.assertRaises(ValueError):
                int_to_le_bytes(value, 1)


class TestConstants(unittest.TestCase):
    def test_match_rfc_8032(self):
        self.assertEqual(
            D, 37095705934669439343138083508754565189542113879843219016388785533085940283555
        )
        self.assertEqual(
            BASE.to_affine(),
            (
                15112221349535400772501151409588531511454012693041857206046113283949847762202,
                46316835694926478169428394003475163141307993866256225615783033603165251855960,
            ),
        )

    def test_d_is_not_a_square(self):
        self.assertIsNone(FIELD.sqrt(D))

    def test_order_of_base_point(self):
        self.assertEqual(ELL * BASE, IDENTITY)
        self.assertNotEqual(BASE, IDENTITY)


class TestGroup(unittest.TestCase):
    def setUp(self):
        self.p, self.q, self.r = 5 * BASE, 123456789 * BASE, 2**200 * BASE + ORDER_8

    def test_group_laws(self):
        p, q, r = self.p, self.q, self.r
        self.assertEqual(p + q, q + p)
        self.assertEqual((p + q) + r, p + (q + r))
        self.assertEqual(p + IDENTITY, p)
        self.assertEqual(p + -p, IDENTITY)
        self.assertTrue(on_curve(p + r))

    def test_double_is_addition_with_itself(self):
        for point in (IDENTITY, self.p, self.r, ORDER_8):
            self.assertEqual(point.double(), point + point)

    def test_scalar_multiplication(self):
        total = IDENTITY
        for n in range(20):
            self.assertEqual(n * BASE, total)
            total = total + BASE
        self.assertEqual(7 * BASE + (ELL - 7) * BASE, IDENTITY)
        with self.assertRaises(ValueError):
            -1 * BASE

    def test_small_order(self):
        for n in range(8):
            self.assertTrue((n * ORDER_8).is_small_order())
        self.assertNotEqual(4 * ORDER_8, IDENTITY)
        self.assertFalse(BASE.is_small_order())
        self.assertFalse((BASE + ORDER_8).is_small_order())


class TestEncoding(unittest.TestCase):
    def test_round_trip(self):
        for point in [n * BASE for n in range(1, 10)] + [n * ORDER_8 for n in range(8)]:
            self.assertEqual(decode_point(encode_point(point)), point)

    def test_wrong_length(self):
        for size in (0, 31, 33):
            with self.assertRaises(InvalidPointError):
                decode_point(bytes(size))

    def test_y_not_below_p(self):
        for y in range(P, 2**255):
            for sign in (0, 1):
                with self.assertRaises(InvalidPointError):
                    decode_point(int_to_le_bytes(y | sign << 255, 32))

    def test_sign_bit_with_x_zero(self):
        for y in (1, P - 1):
            with self.assertRaises(InvalidPointError):
                decode_point(int_to_le_bytes(y | 1 << 255, 32))

    def test_y_without_point(self):
        with self.assertRaises(InvalidPointError):
            decode_point(int_to_le_bytes(2, 32))


if __name__ == "__main__":
    unittest.main()
