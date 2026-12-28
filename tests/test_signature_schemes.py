import unittest

from crypto.signature_schemes import ECDSA, EDDSA, UnsupportedSchemeError, get_scheme


class TestSchemes(unittest.TestCase):
    def test_sign_and_verify(self):
        for number in (ECDSA, EDDSA):
            scheme = get_scheme(number)
            with self.subTest(scheme.name):
                secret = scheme.generate_secret()
                public = scheme.public_key(secret)
                signature = scheme.sign(secret, b"hello")
                self.assertEqual(len(public), scheme.public_key_size)
                self.assertEqual(len(signature), scheme.signature_size)
                self.assertTrue(scheme.verify(public, b"hello", signature))
                self.assertFalse(scheme.verify(public, b"bye", signature))

    def test_unknown_scheme(self):
        with self.assertRaises(UnsupportedSchemeError):
            get_scheme(99)


if __name__ == "__main__":
    unittest.main()
