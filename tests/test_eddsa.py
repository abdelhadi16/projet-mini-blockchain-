import json
import unittest
from pathlib import Path

from crypto.eddsa import (
    _sign_with_nonce,
    challenge,
    clamp,
    derive_nonce,
    expand_seed,
    generate_seed,
    public_key,
    sign,
    verify,
)
from m3_curves import B_ED25519, ED25519, F_L_ED25519, L_ED25519, P_ED25519

VECTORS = json.loads(Path(__file__).with_name("rfc8032_vectors.json").read_text())

SEED = bytes(range(32))
MESSAGE = b"message"

ORDER_8 = ED25519.decode_point(
    bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
    reject_small_order=False,
)


class TestRfc8032Vectors(unittest.TestCase):
    def test_vectors(self):
        self.assertEqual(len(VECTORS), 5)
        for vector in VECTORS:
            with self.subTest(vector["name"]):
                seed, public, message, signature = (
                    bytes.fromhex(vector[key])
                    for key in ("seed", "public", "message", "signature")
                )
                self.assertEqual(public_key(seed), public)
                self.assertEqual(sign(seed, message), signature)
                self.assertTrue(verify(public, message, signature))


class TestKeys(unittest.TestCase):
    def test_clamp(self):
        for data in (bytes(32), b"\xff" * 32, SEED):
            scalar = clamp(data)
            self.assertEqual(scalar % 8, 0)
            self.assertEqual(scalar.bit_length(), 255)

    def test_seed_size(self):
        for size in (0, 31, 33):
            with self.assertRaises(ValueError):
                sign(bytes(size), MESSAGE)

    def test_generated_key_signs(self):
        seed = generate_seed()
        self.assertTrue(verify(public_key(seed), MESSAGE, sign(seed, MESSAGE)))


class TestStrictVerification(unittest.TestCase):
    def setUp(self):
        self.public = public_key(SEED)
        self.signature = sign(SEED, MESSAGE)

    def test_any_change_is_rejected(self):
        self.assertTrue(verify(self.public, MESSAGE, self.signature))
        self.assertFalse(verify(self.public, MESSAGE + b"!", self.signature))
        self.assertFalse(verify(public_key(bytes(32)), MESSAGE, self.signature))
        for i in range(0, 64, 7):
            changed = bytearray(self.signature)
            changed[i] ^= 1
            self.assertFalse(verify(self.public, MESSAGE, bytes(changed)))

    def test_wrong_lengths(self):
        self.assertFalse(verify(self.public, MESSAGE, self.signature[:-1]))
        self.assertFalse(verify(self.public, MESSAGE, self.signature + b"\0"))
        self.assertFalse(verify(self.public[:-1], MESSAGE, self.signature))

    def test_s_plus_ell_is_rejected(self):
        r_bytes, s = self.signature[:32], int.from_bytes(self.signature[32:], "little")
        self.assertEqual(ED25519.mul(s + L_ED25519, B_ED25519), ED25519.mul(s, B_ED25519))
        for bad in (s + L_ED25519, L_ED25519):
            self.assertFalse(verify(self.public, MESSAGE, r_bytes + bad.to_bytes(32, "little")))

    def test_public_key_with_y_not_below_p_is_rejected(self):
        for y in range(P_ED25519, 2**255):
            self.assertFalse(verify(y.to_bytes(32, "little"), MESSAGE, self.signature))

    def test_r_with_y_not_below_p_is_rejected(self):
        key = expand_seed(SEED)
        self.assertTrue(verify(self.public, MESSAGE, _sign_with_nonce(key, MESSAGE, 0)))
        r_bytes = (P_ED25519 + 1).to_bytes(32, "little")
        s = F_L_ED25519.mul(challenge(r_bytes, self.public, MESSAGE), key.scalar)
        self.assertFalse(verify(self.public, MESSAGE, r_bytes + s.to_bytes(32, "little")))

    def test_small_order_keys_are_rejected(self):
        forged = ED25519.encode_point(ED25519.mul(5, B_ED25519)) + (5).to_bytes(32, "little")
        for n in range(8):
            self.assertFalse(verify(ED25519.encode_point(ED25519.mul(n, ORDER_8)), MESSAGE, forged))

    def test_plain_equation_rejects_what_the_cofactored_one_accepts(self):
        key = expand_seed(SEED)
        r = derive_nonce(key.prefix, MESSAGE)
        r_bytes = ED25519.encode_point(ED25519.add(ED25519.mul(r, B_ED25519), ORDER_8))
        k = challenge(r_bytes, self.public, MESSAGE)
        s = F_L_ED25519.add(r, F_L_ED25519.mul(k, key.scalar))

        a = ED25519.decode_point(self.public)
        right = ED25519.add(ED25519.decode_point(r_bytes), ED25519.mul(k, a))
        self.assertEqual(ED25519.mul(8 * s, B_ED25519), ED25519.mul(8, right))
        self.assertFalse(verify(self.public, MESSAGE, r_bytes + s.to_bytes(32, "little")))


class TestNonces(unittest.TestCase):
    def test_deterministic_and_different_per_message(self):
        messages = [bytes([i]) for i in range(20)]
        signatures = [sign(SEED, m) for m in messages]
        self.assertEqual(signatures, [sign(SEED, m) for m in messages])
        self.assertEqual(len({s[:32] for s in signatures}), len(messages))

    def test_nonce_depends_on_the_key(self):
        other = expand_seed(bytes(32))
        self.assertNotEqual(
            derive_nonce(expand_seed(SEED).prefix, MESSAGE), derive_nonce(other.prefix, MESSAGE)
        )

    def test_reused_nonce_leaks_the_scalar(self):
        key = expand_seed(SEED)
        first, second = (_sign_with_nonce(key, m, 12345) for m in (b"a", b"b"))
        s1, s2 = (int.from_bytes(sig[32:], "little") for sig in (first, second))
        k1, k2 = (challenge(first[:32], key.public, m) for m in (b"a", b"b"))
        f = F_L_ED25519
        recovered = f.mul(f.sub(s1, s2), f.inv(f.sub(k1, k2)))
        self.assertEqual(recovered, key.scalar % L_ED25519)


if __name__ == "__main__":
    unittest.main()
