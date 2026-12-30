"""Tests for attacks/cross_scheme_replay.py (cross-chain and cross-scheme replay)."""

from __future__ import annotations

import contextlib
import io
import unittest

from attacks import cross_scheme_replay as attack


class TestCrossSchemeReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            cls.results = attack.run_demo(save_path=None)
        cls.output = buffer.getvalue()

    def test_demo_expectations(self):
        self.assertTrue(self.results["all_expectations_met"])
        self.assertTrue(self.results["cross_chain_replay"]["all_cases_ok"])
        self.assertTrue(self.results["cross_scheme_relabel"]["all_cases_ok"])
        self.assertTrue(
            self.results["raw_signature_cross_verification"]["demo_ok"]
        )
        self.assertIn("Cross-chain / cross-scheme", self.output)

    def test_cross_chain_replay_cases(self):
        block = self.results["cross_chain_replay"]
        self.assertEqual(block["signed_chain_id"], 1)
        self.assertEqual(block["target_chain_id"], 2)
        for scheme in ("ECDSA", "EdDSA"):
            with self.subTest(scheme=scheme):
                case = block["cases"][scheme]
                self.assertTrue(case["valid_on_signed_chain"])
                self.assertTrue(case["rejected_on_chain_2"])
                self.assertIn("chain_id 1, expected 2", case["chain_2_error"])
                self.assertTrue(
                    case["naive_verifier_ignoring_chain_id_accepts"]
                )
                self.assertTrue(case["relabelled_chain_id_2_rejected"])
                self.assertIn(
                    "invalid signature",
                    case["relabelled_chain_id_2_error"],
                )
                self.assertFalse(case["relabelled_signature_valid"])
                self.assertTrue(case["relabelling_changes_tx_id"])

    def test_cross_scheme_relabel_cases(self):
        cases = self.results["cross_scheme_relabel"]["cases"]
        self.assertEqual(len(cases), 2)
        pairs = {(case["original_scheme"], case["new_scheme"]) for case in cases}
        self.assertEqual(pairs, {("ECDSA", "EdDSA"), ("EdDSA", "ECDSA")})
        for case in cases:
            with self.subTest(case=case):
                self.assertEqual(case["fields_error"], "wrong public key size")
                self.assertFalse(
                    case["signature_valid_under_new_scheme"]
                )
                self.assertFalse(case["accepted"])
                self.assertTrue(case["payload_changed"])
                self.assertTrue(case["tx_id_changed"])

    def test_raw_cross_verification(self):
        raw = self.results["raw_signature_cross_verification"]
        self.assertTrue(raw["ecdsa_signature_verifies_as_ecdsa"])
        self.assertTrue(raw["eddsa_signature_verifies_as_eddsa"])
        self.assertFalse(raw["ecdsa_signature_verifies_as_eddsa"])
        self.assertFalse(raw["eddsa_signature_verifies_as_ecdsa"])
        # Both schemes use 64-byte signatures; the scheme tag separates them.
        self.assertEqual(len(raw["ecdsa_signature_hex"]), 128)
        self.assertEqual(len(raw["eddsa_signature_hex"]), 128)


if __name__ == "__main__":
    unittest.main()
