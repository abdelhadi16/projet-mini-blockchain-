import unittest

import m3_curves
from crypto import ed25519


class TestBothEd25519Agree(unittest.TestCase):
    def test_multiples_of_the_base_point(self):
        curve = m3_curves.ED25519
        for n in (0, 1, 2, 7, 2**200 + 12345, ed25519.ELL - 1, ed25519.ELL):
            with self.subTest(n=n):
                self.assertEqual(
                    ed25519.encode_point(n * ed25519.BASE),
                    curve.encode_point(curve.mul(n, m3_curves.B_ED25519)),
                )


if __name__ == "__main__":
    unittest.main()
