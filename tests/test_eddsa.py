import json
import unittest
from pathlib import Path

from crypto.ed25519 import (
    BASE,
    ELL,
    P,
    decode_point,
    encode_point,
    int_from_le_bytes,
    int_to_le_bytes,
)
from crypto.eddsa import (
    SCALARS,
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
from tests.test_ed25519 import ORDER_8

VECTORS = json.loads(Path(__file__).with_name("rfc8032_vectors.json").read_text())

SEED = bytes(range(32))
MESSAGE = b"message"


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
        r_bytes, s = self.signature[:32], int_from_le_bytes(self.signature[32:])
        self.assertEqual((s + ELL) * BASE, s * BASE)
        for bad in (s + ELL, ELL):
            self.assertFalse(verify(self.public, MESSAGE, r_bytes + int_to_le_bytes(bad, 32)))

    def test_public_key_with_y_not_below_p_is_rejected(self):
        for y in range(P, 2**255):
            self.assertFalse(verify(int_to_le_bytes(y, 32), MESSAGE, self.signature))

    def test_r_with_y_not_below_p_is_rejected(self):
        key = expand_seed(SEED)
        self.assertTrue(verify(self.public, MESSAGE, _sign_with_nonce(key, MESSAGE, 0)))
        r_bytes = int_to_le_bytes(P + 1, 32)
        s = SCALARS.mul(challenge(r_bytes, self.public, MESSAGE), key.scalar)
        self.assertFalse(verify(self.public, MESSAGE, r_bytes + int_to_le_bytes(s, 32)))

    def test_small_order_keys_are_rejected(self):
        forged = encode_point(5 * BASE) + int_to_le_bytes(5, 32)
        for n in range(8):
            self.assertFalse(verify(encode_point(n * ORDER_8), MESSAGE, forged))

    def test_plain_equation_rejects_what_the_cofactored_one_accepts(self):
        key = expand_seed(SEED)
        r = derive_nonce(key.prefix, MESSAGE)
        r_bytes = encode_point(r * BASE + ORDER_8)
        k = challenge(r_bytes, self.public, MESSAGE)
        s = SCALARS.add(r, SCALARS.mul(k, key.scalar))

        right = decode_point(r_bytes) + k * decode_point(self.public)
        self.assertEqual(8 * (s * BASE), 8 * right)
        self.assertFalse(verify(self.public, MESSAGE, r_bytes + int_to_le_bytes(s, 32)))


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
        s1, s2 = (int_from_le_bytes(sig[32:]) for sig in (first, second))
        k1, k2 = (challenge(first[:32], key.public, m) for m in (b"a", b"b"))
        recovered = SCALARS.mul(SCALARS.sub(s1, s2), SCALARS.inv(SCALARS.sub(k1, k2)))
        self.assertEqual(recovered, key.scalar % ELL)


if __name__ == "__main__":
    unittest.main()
