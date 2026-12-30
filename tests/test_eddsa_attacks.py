"""Tests for attacks/eddsa_attacks.py (S + L malleability and small-order key)."""

from __future__ import annotations

import contextlib
import io
import unittest

from attacks import eddsa_attacks as attack
from crypto import eddsa
from crypto.m3_curves import ED25519, L_ED25519

SEED = bytes(range(32))
MESSAGE = b"eddsa attack unit test"
PUBLIC_KEY = eddsa.public_key(SEED)


class TestEddsaAttacks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            cls.results = attack.run_demo(save_path=None)
        cls.output = buffer.getvalue()

    def test_demo_expectations(self):
        results = self.results
        self.assertTrue(results["all_expectations_met"])
        malleability = results["s_plus_l_malleability"]
        self.assertTrue(malleability["demo_ok"])
        self.assertTrue(malleability["original_s_below_L"])
        self.assertTrue(malleability["malleated_s_at_least_L"])
        self.assertTrue(malleability["strict_verify_original"])
        self.assertFalse(malleability["strict_verify_malleated"])
        self.assertTrue(malleability["naive_verify_without_s_range_original"])
        self.assertTrue(malleability["naive_verify_without_s_range_malleated"])
        self.assertEqual(
            malleability["original_signature_hex"][:64],
            malleability["malleated_signature_hex"][:64],
        )

        small_order = results["small_order_public_key_forgery"]
        self.assertTrue(small_order["demo_ok"])
        self.assertEqual(small_order["point_order"], 8)
        self.assertEqual(
            small_order["strict_decode_error"], "SmallOrderPointError"
        )
        self.assertFalse(small_order["strict_verify_forged_signature"])
        self.assertTrue(
            small_order["naive_cofactored_verify_forged_signature"]
        )
        self.assertTrue(
            small_order["naive_cofactored_verify_other_message"]
        )
        self.assertEqual(small_order["forged_s"], 1)
        self.assertIn("all expectations met: True", self.output)

    def test_strict_verifier_rejects_both_forgeries(self):
        malleability = self.results["s_plus_l_malleability"]
        public = bytes.fromhex(malleability["public_key_hex"])
        original = bytes.fromhex(malleability["original_signature_hex"])
        malleated = bytes.fromhex(malleability["malleated_signature_hex"])
        self.assertTrue(eddsa.verify(public, attack.DEMO_MESSAGE, original))
        self.assertFalse(eddsa.verify(public, attack.DEMO_MESSAGE, malleated))

        small_order = self.results["small_order_public_key_forgery"]
        forged_public = bytes.fromhex(small_order["public_key_hex"])
        forged_signature = bytes.fromhex(small_order["forged_signature_hex"])
        self.assertFalse(
            eddsa.verify(forged_public, attack.DEMO_MESSAGE, forged_signature)
        )

    def test_identity_key_is_rejected(self):
        identity_key = ED25519.encode_point(ED25519.identity)
        self.assertEqual(
            attack._strict_decode_rejection(identity_key), "IdentityPointError"
        )
        signature = ED25519.encode_point(ED25519.identity) + (1).to_bytes(
            32, "little"
        )
        self.assertFalse(eddsa.verify(identity_key, MESSAGE, signature))

    def test_naive_verifiers_reject_malformed_signatures(self):
        for verifier in (
            attack.naive_verify_missing_s_range,
            attack.naive_verify_cofactored_lenient,
        ):
            with self.subTest(verifier=verifier.__name__):
                self.assertFalse(verifier(PUBLIC_KEY, MESSAGE, b""))
                self.assertFalse(verifier(PUBLIC_KEY, MESSAGE, b"\x00" * 63))
                self.assertFalse(verifier(b"bad key", MESSAGE, b"\x00" * 64))
                self.assertFalse(verifier(PUBLIC_KEY, MESSAGE, "not bytes"))

    def test_malleated_s_equals_s_plus_ell(self):
        malleability = self.results["s_plus_l_malleability"]
        original_s = int(malleability["original_s_hex"], 16)
        malleated_s = int(malleability["malleated_s_hex"], 16)
        self.assertLess(original_s, L_ED25519)
        self.assertEqual(malleated_s, original_s + L_ED25519)
        self.assertGreaterEqual(malleated_s, L_ED25519)
        self.assertLess(malleated_s, 2**256)


if __name__ == "__main__":
    unittest.main()
