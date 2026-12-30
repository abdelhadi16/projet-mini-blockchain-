"""
test_b5.py -- tests for Member 2's Layer B task: account state and replay
protection (b5_state.py, attacks/replay_demo.py).

Run with:  python -m unittest tests.test_b5 -v
"""

from __future__ import annotations

import unittest
from dataclasses import replace

from attacks import replay_demo
from blockchain.b1_transaction import (
    CHAIN_ID,
    Transaction,
    Wallet,
    check_stateless,
)
from blockchain.b2_block import (
    GENESIS_ALLOCATION,
    GENESIS_DEMO_ECDSA_SECRETS,
    GENESIS_DEMO_EDDSA_SEEDS,
    TOTAL_GENESIS_SUPPLY,
)
from blockchain.b5_state import (
    InsufficientFundsError,
    InvalidNonceError,
    State,
    StateError,
    genesis_state,
)
from crypto.signature_schemes import ECDSA, EDDSA

# Deterministic funded wallets.
CAROL = Wallet(ECDSA, GENESIS_DEMO_ECDSA_SECRETS[0].to_bytes(32, "big"))
DAVE = Wallet(ECDSA, GENESIS_DEMO_ECDSA_SECRETS[1].to_bytes(32, "big"))
ALICE = Wallet(EDDSA, GENESIS_DEMO_EDDSA_SEEDS[0])
BOB = Wallet(EDDSA, GENESIS_DEMO_EDDSA_SEEDS[1])

OTHER = bytes.fromhex("ab" * 20)


def unsigned_tx(public_key: bytes, recipient: bytes, amount: int, nonce: int) -> Transaction:
    """A structurally valid transaction whose signature is never checked here.

    State only needs sender, recipient, amount and nonce; the signature is
    verified by b1/b4.  Avoiding signing keeps the state unit tests fast.
    """
    return Transaction(CHAIN_ID, ECDSA, nonce, public_key, recipient, amount)


class TestStateSeeding(unittest.TestCase):
    def test_genesis_state_uses_genesis_allocation(self):
        state = genesis_state()
        for address, amount in GENESIS_ALLOCATION.items():
            self.assertEqual(state.balance(address), amount)
            self.assertEqual(state.balances[address], amount)
            self.assertEqual(state.nonce(address), 0)
            self.assertEqual(state.next_nonce(address), 1)
        self.assertEqual(state.total_supply(), TOTAL_GENESIS_SUPPLY)

    def test_from_genesis_is_equivalent(self):
        self.assertEqual(State.from_genesis(), genesis_state())

    def test_missing_keys_read_as_zero(self):
        state = State()
        self.assertEqual(state.balance(OTHER), 0)
        self.assertEqual(state.nonce(OTHER), 0)
        self.assertEqual(state.next_nonce(OTHER), 1)
        self.assertEqual(state.balances, {})
        self.assertEqual(state.account_nonce, {})
        self.assertEqual(state.total_supply(), 0)
        # Direct map access also reads missing keys as zero.
        self.assertEqual(state.balances[OTHER], 0)
        self.assertEqual(state.account_nonce[OTHER], 0)

    def test_allocation_is_copied_and_validated(self):
        allocation = {OTHER: 50}
        state = State(allocation)
        allocation[OTHER] = 999
        self.assertEqual(state.balance(OTHER), 50)
        for bad in (b"\x00" * 19, b"\x00" * 21, "not-bytes"):
            with self.subTest(address=bad):
                with self.assertRaises((TypeError, ValueError)):
                    State({bad: 1})
        for bad_amount in (-1, 1.5, True):
            with self.subTest(amount=bad_amount):
                with self.assertRaises(ValueError):
                    State({OTHER: bad_amount})


class TestCheckAndApply(unittest.TestCase):
    def setUp(self):
        self.state = State({CAROL.address: 100, DAVE.address: 10})

    def test_check_and_apply_debit_credit_and_store_nonce(self):
        tx = unsigned_tx(CAROL.public_key, DAVE.address, 40, 1)
        self.state.check(tx)
        # check is read-only
        self.assertEqual(self.state.balance(CAROL.address), 100)
        self.assertEqual(self.state.nonce(CAROL.address), 0)
        self.state.apply(tx)
        self.assertEqual(self.state.balance(CAROL.address), 60)
        self.assertEqual(self.state.balance(DAVE.address), 50)
        self.assertEqual(self.state.account_nonce[CAROL.address], 1)
        self.assertEqual(self.state.nonce(CAROL.address), 1)
        self.assertEqual(self.state.next_nonce(CAROL.address), 2)
        self.assertEqual(self.state.total_supply(), 110)

    def test_credits_a_fresh_recipient(self):
        tx = unsigned_tx(CAROL.public_key, OTHER, 25, 1)
        self.state.apply(tx)
        self.assertEqual(self.state.balance(OTHER), 25)
        self.assertEqual(self.state.balance(CAROL.address), 75)
        self.assertEqual(self.state.total_supply(), 110)

    def test_self_transfer_keeps_balance_and_advances_nonce(self):
        tx = unsigned_tx(CAROL.public_key, CAROL.address, 40, 1)
        self.state.apply(tx)
        self.assertEqual(self.state.balance(CAROL.address), 100)
        self.assertEqual(self.state.nonce(CAROL.address), 1)
        self.assertEqual(self.state.total_supply(), 110)

    def test_exact_balance_can_be_spent(self):
        tx = unsigned_tx(CAROL.public_key, DAVE.address, 100, 1)
        self.state.apply(tx)
        self.assertEqual(self.state.balance(CAROL.address), 0)
        self.assertEqual(self.state.balance(DAVE.address), 110)

    def test_copy_is_independent(self):
        clone = self.state.copy()
        self.assertEqual(clone, self.state)
        clone.apply(unsigned_tx(CAROL.public_key, DAVE.address, 40, 1))
        clone.balances[OTHER] = 7
        # original untouched
        self.assertEqual(self.state.balance(CAROL.address), 100)
        self.assertEqual(self.state.balance(DAVE.address), 10)
        self.assertEqual(self.state.nonce(CAROL.address), 0)
        self.assertEqual(self.state.balance(OTHER), 0)
        self.assertNotEqual(clone, self.state)

    def test_copy_rollback_after_later_transaction_fails(self):
        committed = self.state.copy()
        working = self.state.copy()
        first = unsigned_tx(CAROL.public_key, DAVE.address, 30, 1)
        second = unsigned_tx(CAROL.public_key, DAVE.address, 500, 2)
        working.apply(first)
        with self.assertRaises(InsufficientFundsError):
            working.apply(second)
        # The committed state is untouched by all the working-copy work.
        self.assertEqual(self.state, committed)
        self.assertEqual(self.state.total_supply(), 110)
        # Keeping only the successful prefix would be the validator's job;
        # here the working copy reflects the first transaction only.
        self.assertEqual(working.nonce(CAROL.address), 1)
        self.assertEqual(working.total_supply(), 110)


class TestFundsErrors(unittest.TestCase):
    def setUp(self):
        self.state = State({CAROL.address: 100})

    def test_insufficient_funds_is_typed_with_code_FUNDS(self):
        error = InsufficientFundsError("x")
        self.assertIsInstance(error, StateError)
        self.assertIsInstance(error, ValueError)
        self.assertEqual(error.code, "FUNDS")

    def test_overspend_rejected_before_anything_changes(self):
        tx = unsigned_tx(CAROL.public_key, DAVE.address, 101, 1)
        before = self.state.copy()
        with self.assertRaises(InsufficientFundsError) as context:
            self.state.apply(tx)
        self.assertEqual(context.exception.code, "FUNDS")
        self.assertIn("cannot spend", str(context.exception))
        self.assertEqual(self.state, before)
        self.assertEqual(self.state.balance(CAROL.address), 100)
        self.assertEqual(self.state.balance(DAVE.address), 0)
        self.assertEqual(self.state.nonce(CAROL.address), 0)
        self.assertEqual(self.state.total_supply(), 100)

    def test_funds_are_checked_before_nonce(self):
        # Both the amount and the nonce are invalid: FUNDS must win.
        tx = unsigned_tx(CAROL.public_key, DAVE.address, 500, 99)
        with self.assertRaises(InsufficientFundsError):
            self.state.check(tx)
        # With enough funds the nonce error surfaces instead.
        tx = unsigned_tx(CAROL.public_key, DAVE.address, 50, 99)
        with self.assertRaises(InvalidNonceError):
            self.state.check(tx)

    def test_zero_and_negative_amounts_are_rejected(self):
        for bad in (0, -5):
            with self.subTest(amount=bad):
                # Transaction fields are unsigned, so only 0 can be built;
                # a negative value is rejected by check/apply directly.
                tx = unsigned_tx(CAROL.public_key, DAVE.address, 0, 1)
                if bad < 0:
                    object.__setattr__(tx, "amount", bad)
                before = self.state.copy()
                with self.assertRaises(InsufficientFundsError):
                    self.state.apply(tx)
                self.assertEqual(self.state, before)


class TestNonceErrors(unittest.TestCase):
    def setUp(self):
        self.state = State({CAROL.address: 1000})

    def test_invalid_nonce_is_typed_with_code_NONCE(self):
        error = InvalidNonceError("x")
        self.assertIsInstance(error, StateError)
        self.assertEqual(error.code, "NONCE")

    def test_first_valid_nonce_is_one(self):
        with self.assertRaises(InvalidNonceError) as context:
            self.state.apply(unsigned_tx(CAROL.public_key, DAVE.address, 1, 0))
        self.assertEqual(context.exception.code, "NONCE")
        self.assertEqual(self.state.nonce(CAROL.address), 0)
        self.state.apply(unsigned_tx(CAROL.public_key, DAVE.address, 1, 1))
        self.assertEqual(self.state.nonce(CAROL.address), 1)

    def test_sequence_5_6_7_passes(self):
        self.state.account_nonce[CAROL.address] = 4
        for nonce, amount in ((5, 10), (6, 20), (7, 30)):
            self.state.apply(unsigned_tx(CAROL.public_key, DAVE.address, amount, nonce))
        self.assertEqual(self.state.nonce(CAROL.address), 7)
        self.assertEqual(self.state.balance(CAROL.address), 1000 - 60)
        self.assertEqual(self.state.balance(DAVE.address), 60)
        self.assertEqual(self.state.total_supply(), 1000)

    def test_gap_is_rejected(self):
        self.state.account_nonce[CAROL.address] = 4
        self.state.apply(unsigned_tx(CAROL.public_key, DAVE.address, 10, 5))
        with self.assertRaises(InvalidNonceError):
            self.state.apply(unsigned_tx(CAROL.public_key, DAVE.address, 10, 7))
        self.assertEqual(self.state.nonce(CAROL.address), 5)
        self.assertEqual(self.state.balance(CAROL.address), 990)

    def test_duplicate_nonce_is_rejected(self):
        tx = unsigned_tx(CAROL.public_key, DAVE.address, 10, 1)
        self.state.apply(tx)
        after_first = self.state.copy()
        with self.assertRaises(InvalidNonceError):
            self.state.apply(tx)
        self.assertEqual(self.state, after_first)
        self.assertEqual(self.state.balance(CAROL.address), 990)
        self.assertEqual(self.state.balance(DAVE.address), 10)

    def test_old_nonce_is_rejected(self):
        for nonce in (1, 2, 3):
            self.state.apply(unsigned_tx(CAROL.public_key, DAVE.address, 10, nonce))
        before = self.state.copy()
        with self.assertRaises(InvalidNonceError) as context:
            self.state.apply(unsigned_tx(CAROL.public_key, DAVE.address, 10, 2))
        self.assertEqual(context.exception.code, "NONCE")
        self.assertIn("expected 4", str(context.exception))
        self.assertEqual(self.state, before)

    def test_nonce_is_per_account(self):
        self.state.apply(unsigned_tx(CAROL.public_key, DAVE.address, 10, 1))
        # DAVE has not sent anything yet: its first nonce is 1, independent
        # of CAROL's nonce.
        self.state.apply(unsigned_tx(DAVE.public_key, OTHER, 5, 1))
        self.assertEqual(self.state.nonce(CAROL.address), 1)
        self.assertEqual(self.state.nonce(DAVE.address), 1)


class TestTotalSupplyProperty(unittest.TestCase):
    def test_total_supply_stays_constant_after_every_apply(self):
        state = State({CAROL.address: 1000, DAVE.address: 500})
        initial = state.total_supply()
        operations = (
            (CAROL, DAVE, 100),
            (DAVE, CAROL, 250),
            (CAROL, CAROL, 75),   # self transfer
            (DAVE, OTHER, 50),    # fresh recipient
            (CAROL, DAVE, 650),
        )
        next_nonce = {CAROL.address: 1, DAVE.address: 1}
        for sender, recipient, amount in operations:
            tx = unsigned_tx(
                sender.public_key,
                recipient.address if isinstance(recipient, Wallet) else recipient,
                amount,
                next_nonce[sender.address],
            )
            state.apply(tx)
            next_nonce[sender.address] += 1
            self.assertEqual(state.total_supply(), initial)
        self.assertTrue(all(balance >= 0 for balance in state.balances.values()))
        self.assertEqual(state.balance(OTHER), 50)


class TestReplay(unittest.TestCase):
    def test_signed_transaction_accepted_at_most_once(self):
        state = genesis_state()
        tx = CAROL.transfer(DAVE.address, 1000, 1)
        check_stateless(tx)
        state.apply(tx)
        after_first = state.copy()
        # Rebroadcasting the exact same signed bytes passes the stateless
        # check (the signature is still valid) but fails the nonce rule.
        check_stateless(tx)
        with self.assertRaises(InvalidNonceError) as context:
            state.apply(tx)
        self.assertEqual(context.exception.code, "NONCE")
        self.assertEqual(state, after_first)
        self.assertEqual(state.total_supply(), TOTAL_GENESIS_SUPPLY)

    def test_replay_demo_scenarios(self):
        results = replay_demo.run_demo()
        self.assertTrue(results["all_expectations_met"])

        toy = results["scenario_1_toy_ledger_without_nonces"]
        self.assertTrue(toy["rebroadcast_after_first_was_accepted"])
        self.assertGreater(toy["accepted_applications"], 1)
        self.assertTrue(toy["alice_drained"])
        self.assertEqual(toy["alice_final_balance"], 0)

        real = results["scenario_2_real_ledger_rejects_replay"]
        self.assertTrue(real["accepted_first_submission"])
        self.assertTrue(real["rebroadcast_rejected"])
        self.assertEqual(real["rebroadcast_error_code"], "NONCE")
        self.assertTrue(real["balances_unchanged_by_replay"])
        self.assertTrue(real["total_supply_constant"])
        self.assertEqual(real["alice_final_nonce"], 1)

        edited = results["scenario_3_attacker_edits_nonce"]
        self.assertTrue(edited["edited_transaction_rejected"])
        self.assertIn("invalid signature", edited["edited_transaction_error"])
        self.assertFalse(edited["signature_still_valid"])

    def test_nonce_is_signed_so_editing_it_breaks_the_signature(self):
        tx = ALICE.transfer(BOB.address, 10, 1)
        check_stateless(tx)
        for nonce in (0, 2, 99):
            with self.subTest(nonce=nonce):
                edited = replace(tx, nonce=nonce)
                with self.assertRaisesRegex(Exception, "invalid signature"):
                    check_stateless(edited)


if __name__ == "__main__":
    unittest.main(verbosity=2)
