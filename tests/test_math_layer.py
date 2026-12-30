import hashlib
import unittest

from crypto.math_operations import Field
from crypto.math_utils import sha256, sha512

LENGTHS = (0, 1, 55, 56, 57, 63, 64, 65, 111, 112, 113, 127, 128, 129, 239, 240, 1000)


class TestHashes(unittest.TestCase):
    def test_published_abc_digests(self):
        self.assertEqual(
            sha256(b"abc").hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
        self.assertEqual(
            sha512(b"abc").hex(),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
            "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        )

    def test_match_reference_around_block_limits(self):
        for length in LENGTHS:
            data = bytes(i % 251 for i in range(length))
            with self.subTest(length=length):
                self.assertEqual(sha256(data), hashlib.sha256(data).digest())
                self.assertEqual(sha512(data), hashlib.sha512(data).digest())


class TestField(unittest.TestCase):
    def test_small_field_exhaustively(self):
        p = 13
        field = Field(p)
        squares = {x * x % p for x in range(p)}
        for a in range(p):
            for b in range(p):
                self.assertEqual(field.add(a, b), (a + b) % p)
                self.assertEqual(field.sub(a, b), (a - b) % p)
                self.assertEqual(field.mul(a, b), a * b % p)
            self.assertEqual(field.neg(a), -a % p)
            if a:
                self.assertEqual(a * field.inv(a) % p, 1)
            root = field.sqrt(a)
            if a in squares:
                self.assertEqual(root * root % p, a)
            else:
                self.assertIsNone(root)

    def test_inverse_of_zero_raises(self):
        with self.assertRaises(ZeroDivisionError):
            Field(13).inv(0)


if __name__ == "__main__":
    unittest.main()
