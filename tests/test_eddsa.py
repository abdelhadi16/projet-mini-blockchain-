import contextlib
import io
import json
import unittest
from pathlib import Path

from benchmarks import eddsa_benchmark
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
from attacks.eddsa_nonce_reuse import recover_scalar
from crypto.m3_curves import B_ED25519, ED25519, F_L_ED25519, L_ED25519, P_ED25519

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
        recovered = recover_scalar(key.public, b"a", first, b"b", second)
        self.assertEqual(recovered, key.scalar % L_ED25519)


class TestReferenceLibraryCrossCheck(unittest.TestCase):
    """Cross-check our Ed25519 implementation against ``cryptography``."""

    @classmethod
    def setUpClass(cls):
        try:
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric import ed25519
        except ImportError:  # pragma: no cover
            raise unittest.SkipTest("cryptography is not installed")
        cls.InvalidSignature = InvalidSignature
        cls.serialization = serialization
        cls.ed25519 = ed25519
        cls.seeds = (SEED, bytes(32))
        cls.artifacts = []
        for seed in cls.seeds:
            our_public = public_key(seed)
            our_signature = sign(seed, MESSAGE)
            ref_private = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
            ref_public_key = ref_private.public_key()
            ref_public = ref_public_key.public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            ref_signature = ref_private.sign(MESSAGE)
            cls.artifacts.append(
                {
                    "seed": seed,
                    "our_public": our_public,
                    "our_signature": our_signature,
                    "ref_public_key": ref_public_key,
                    "ref_public": ref_public,
                    "ref_signature": ref_signature,
                }
            )

    def test_public_keys_match_reference_library(self):
        for item in self.artifacts:
            with self.subTest(seed=item["seed"].hex()):
                self.assertEqual(item["our_public"], item["ref_public"])
                ref_from_ours = self.ed25519.Ed25519PublicKey.from_public_bytes(
                    item["our_public"]
                )
                self.assertEqual(
                    ref_from_ours.public_bytes(
                        self.serialization.Encoding.Raw,
                        self.serialization.PublicFormat.Raw,
                    ),
                    item["ref_public"],
                )

    def test_our_signatures_are_byte_identical_and_verify_in_library(self):
        for item in self.artifacts:
            with self.subTest(seed=item["seed"].hex()):
                # Ed25519 is deterministic: same seed + message = same bytes.
                self.assertEqual(item["our_signature"], item["ref_signature"])
                # Raises InvalidSignature if the library rejects it.
                item["ref_public_key"].verify(item["our_signature"], MESSAGE)

    def test_reference_signatures_verify_with_our_code(self):
        for item in self.artifacts:
            with self.subTest(seed=item["seed"].hex()):
                self.assertTrue(
                    verify(item["our_public"], MESSAGE, item["ref_signature"])
                )
                self.assertFalse(
                    verify(item["our_public"], MESSAGE + b"!", item["ref_signature"])
                )

    def test_s_plus_ell_is_rejected_by_our_code_and_library(self):
        item = self.artifacts[0]
        r_bytes, s = (
            item["our_signature"][:32],
            int.from_bytes(item["our_signature"][32:], "little"),
        )
        malleated = r_bytes + (s + L_ED25519).to_bytes(32, "little")
        self.assertFalse(verify(item["our_public"], MESSAGE, malleated))
        with self.assertRaises(self.InvalidSignature):
            item["ref_public_key"].verify(malleated, MESSAGE)


class TestEddsaBenchmark(unittest.TestCase):
    def test_benchmark_matches_ecdsa_rules_and_schema(self):
        from benchmarks import m4_ecdsa_benchmark

        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            results = eddsa_benchmark.run_benchmark(
                repetitions=1, warmup=0, save_path=None
            )
        self.assertEqual(results["algorithm"], "EdDSA")
        self.assertEqual(results["curve"], "Ed25519")
        # Same message and rules as the ECDSA benchmark.
        self.assertEqual(
            results["message_hex"],
            m4_ecdsa_benchmark.BENCHMARK_MESSAGE.hex(),
        )
        self.assertEqual(
            results["message_size_bytes"],
            len(m4_ecdsa_benchmark.BENCHMARK_MESSAGE),
        )
        self.assertEqual(results["warmup_runs"], 0)
        self.assertEqual(results["repetitions"], 1)
        self.assertEqual(
            results["sizes"],
            {"private_key_bytes": 32, "public_key_bytes": 32, "signature_bytes": 64},
        )
        for operation in ("keygen", "sign", "verify"):
            summary = results["timings_ms"][operation]
            for key in (
                "mean_ms",
                "median_ms",
                "stdev_ms",
                "min_ms",
                "max_ms",
                "samples_ms",
            ):
                self.assertIn(key, summary)
            self.assertEqual(len(summary["samples_ms"]), 1)
            self.assertGreater(summary["mean_ms"], 0)
        self.assertTrue(all(results["checks"].values()))
        self.assertEqual(results["environment"]["python"].count(".") >= 1, True)

    def test_benchmark_parameter_validation(self):
        with self.assertRaises(ValueError):
            eddsa_benchmark.run_benchmark(repetitions=0, warmup=0)
        with self.assertRaises(ValueError):
            eddsa_benchmark.run_benchmark(repetitions=1, warmup=-1)


if __name__ == "__main__":
    unittest.main()
