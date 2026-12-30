"""Tests for attacks/double_spend.py (same-nonce double spend and overspend)."""

from __future__ import annotations

import contextlib
import io
import unittest

from attacks import double_spend as attack
from blockchain.b2_block import TOTAL_GENESIS_SUPPLY


class TestDoubleSpend(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            cls.results = attack.run_demo(save_path=None)
        cls.output = buffer.getvalue()

    def test_demo_expectations(self):
        self.assertTrue(self.results["all_expectations_met"])
        self.assertTrue(self.results["same_nonce_double_spend"]["demo_ok"])
        self.assertTrue(self.results["sequential_overspend"]["demo_ok"])
        self.assertTrue(self.results["honest_baseline"]["demo_ok"])
        self.assertIn("Block double-spend", self.output)

    def test_same_nonce_double_spend_is_rejected_with_nonce(self):
        case = self.results["same_nonce_double_spend"]
        self.assertEqual(case["transaction_nonces"], [1, 1])
        self.assertTrue(case["each_individually_stateless_valid"])
        self.assertTrue(case["each_individually_valid_from_start_state"])
        self.assertTrue(case["rejected"])
        self.assertEqual(case["error_code"], "NONCE")
        self.assertIn("expected 2, got 1", case["error"])
        self.assertEqual(case["rejected_transaction_position"], 1)
        self.assertTrue(case["state_unchanged"])
        self.assertEqual(
            case["alice_balance_after_rejected_block"],
            case["alice_balance_before"],
        )
        self.assertTrue(case["total_supply_constant"])
        self.assertEqual(case["total_supply_after"], TOTAL_GENESIS_SUPPLY)

    def test_sequential_overspend_is_rejected_with_funds(self):
        case = self.results["sequential_overspend"]
        self.assertEqual(case["transaction_nonces"], [1, 2])
        self.assertTrue(case["both_stateless_checks_passed"])
        self.assertTrue(
            case["second_payment_rejected_with_funds_when_applied_after_first"]
        )
        self.assertEqual(case["second_payment_shortfall"], 200_000)
        self.assertTrue(case["rejected"])
        self.assertEqual(case["error_code"], "FUNDS")
        self.assertIn("cannot spend 600000", case["error"])
        self.assertTrue(case["state_unchanged"])
        self.assertEqual(
            case["alice_balance_after_rejected_block"],
            case["alice_balance_before"],
        )
        self.assertTrue(case["total_supply_constant"])
        self.assertEqual(case["total_supply_after"], TOTAL_GENESIS_SUPPLY)

    def test_honest_baseline_block_conserves_supply(self):
        case = self.results["honest_baseline"]
        self.assertTrue(case["accepted"])
        self.assertIsNone(case["error_code"])
        self.assertIsNone(case["error"])
        self.assertTrue(case["input_state_unchanged"])
        self.assertEqual(case["alice_balance_before"], 1_000_000)
        self.assertEqual(case["alice_balance_after"], 400_000)
        self.assertEqual(case["bob_balance_after"], 1_600_000)
        self.assertEqual(case["alice_nonce_after"], 1)
        self.assertTrue(case["total_supply_constant"])
        self.assertEqual(case["total_supply_after"], TOTAL_GENESIS_SUPPLY)


if __name__ == "__main__":
    unittest.main()
