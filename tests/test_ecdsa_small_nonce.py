"""Tests for attacks/ecdsa_small_nonce.py (small/biased ECDSA nonce recovery)."""

from __future__ import annotations

import contextlib
import io
import unittest

from attacks import ecdsa_small_nonce as attack
from crypto.m3_curves import N_SECP256K1
from crypto.m4_ecdsa import (
    public_key_from_private,
    sign_with_nonce,
    split_signature,
)

PRIVATE_KEY = int.from_bytes(
    bytes.fromhex(
        "2a3b4c5d6e7f8091a2b3c4d5e6f70819"
        "2a3b4c5d6e7f8091a2b3c4d5e6f70819"
    ),
    "big",
)
MESSAGE = b"unit test: small nonce recovery"
PUBLIC_KEY = public_key_from_private(PRIVATE_KEY)


class TestSmallNonceRecovery(unittest.TestCase):
    def test_recovers_private_key_from_small_nonce(self):
        nonce = 777  # 10-bit nonce, fast to search
        signature = sign_with_nonce(MESSAGE, PRIVATE_KEY, nonce)
        scan = attack.scan_small_nonces(
            MESSAGE, signature, PUBLIC_KEY, max_nonce=1 << 10
        )
        self.assertTrue(scan["found"])
        self.assertEqual(scan["private_key"], PRIVATE_KEY)
        self.assertEqual(scan["small_nonce"], nonce)
        self.assertEqual(scan["point_additions"], nonce - 1)
        self.assertEqual(scan["x_matches"], 1)
        self.assertIn(scan["effective_nonce"], (nonce, N_SECP256K1 - nonce))

        recovered = attack.recover_private_key_small_nonce(
            MESSAGE, signature, PUBLIC_KEY, max_nonce=1 << 10
        )
        self.assertEqual(recovered, PRIVATE_KEY)

    def test_low_s_flip_is_absorbed(self):
        # Find a small nonce whose raw s > n/2, so the stored signature has
        # s = n - s_raw and corresponds to the negated nonce -k.
        nonce = None
        for candidate in range(1, 50):
            raw = sign_with_nonce(
                MESSAGE, PRIVATE_KEY, candidate, low_s=False
            )
            _, raw_s = split_signature(raw)
            if raw_s > N_SECP256K1 // 2:
                nonce = candidate
                break
        self.assertIsNotNone(nonce)

        signature = sign_with_nonce(MESSAGE, PRIVATE_KEY, nonce)
        _, stored_s = split_signature(signature)
        self.assertLessEqual(stored_s, N_SECP256K1 // 2)

        scan = attack.scan_small_nonces(
            MESSAGE, signature, PUBLIC_KEY, max_nonce=64
        )
        self.assertTrue(scan["found"])
        self.assertEqual(scan["private_key"], PRIVATE_KEY)
        self.assertEqual(scan["small_nonce"], nonce)
        self.assertEqual(scan["effective_nonce"], N_SECP256K1 - nonce)
        self.assertGreater(scan["effective_nonce"], N_SECP256K1 // 2)

    def test_searches_complete_range_when_nonce_is_not_small(self):
        signature = sign_with_nonce(MESSAGE, PRIVATE_KEY, 1000)
        scan = attack.scan_small_nonces(
            MESSAGE, signature, PUBLIC_KEY, max_nonce=100
        )
        self.assertFalse(scan["found"])
        self.assertIsNone(scan["private_key"])
        self.assertEqual(scan["scanned_nonces"], 100)
        self.assertEqual(scan["point_additions"], 99)
        with self.assertRaises(attack.AttackError):
            attack.recover_private_key_small_nonce(
                MESSAGE, signature, PUBLIC_KEY, max_nonce=100
            )

    def test_wrong_public_key_rejects_candidate(self):
        signature = sign_with_nonce(MESSAGE, PRIVATE_KEY, 100)
        other_public_key = public_key_from_private(PRIVATE_KEY + 1)
        scan = attack.scan_small_nonces(
            MESSAGE, signature, other_public_key, max_nonce=128
        )
        self.assertFalse(scan["found"])
        self.assertEqual(scan["x_matches"], 1)  # r matched, public key did not

    def test_rejects_malformed_inputs(self):
        signature = sign_with_nonce(MESSAGE, PRIVATE_KEY, 100)
        with self.assertRaises(attack.AttackError):
            attack.scan_small_nonces(MESSAGE, b"short", PUBLIC_KEY)
        with self.assertRaises(attack.AttackError):
            attack.scan_small_nonces(
                MESSAGE, (0).to_bytes(32, "big") + (1).to_bytes(32, "big"), PUBLIC_KEY
            )
        with self.assertRaises(attack.AttackError):
            attack.scan_small_nonces(
                MESSAGE, (1).to_bytes(32, "big") + (0).to_bytes(32, "big"), PUBLIC_KEY
            )
        bad_public_key = b"\x05" + b"\x00" * 32
        with self.assertRaises(attack.AttackError):
            attack.scan_small_nonces(MESSAGE, signature, bad_public_key)
        with self.assertRaises(TypeError):
            attack.scan_small_nonces(b"x", "not bytes", PUBLIC_KEY)
        with self.assertRaises(ValueError):
            attack.scan_small_nonces(
                MESSAGE, signature, PUBLIC_KEY, max_nonce=0
            )
        with self.assertRaises(TypeError):
            attack.scan_small_nonces(
                MESSAGE, signature, PUBLIC_KEY, max_nonce=True
            )

    def test_demo_results(self):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            results = attack.run_demo(save_path=None)
        self.assertTrue(results["demo_ok"])
        self.assertTrue(results["match"])
        self.assertTrue(results["signature_verifies"])
        self.assertTrue(results["recovered_signature_verifies"])
        self.assertEqual(
            results["recovered_private_key_hex"], results["private_key_hex"]
        )
        self.assertEqual(results["small_nonce_found"], results["true_nonce"])
        self.assertTrue(results["low_s_flipped"])
        self.assertEqual(
            results["point_additions"], results["true_nonce"] - 1
        )
        self.assertLess(results["point_additions"], results["search_space"])
        self.assertIn("ECDSA small-nonce", buffer.getvalue())


if __name__ == "__main__":
    unittest.main()
