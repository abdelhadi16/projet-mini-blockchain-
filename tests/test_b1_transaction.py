import unittest
from dataclasses import replace

from blockchain.b1_transaction import (
    CHAIN_ID,
    PAYLOAD_SIZE,
    InvalidTransactionError,
    Wallet,
    check_stateless,
    sign_transaction,
    verify_transaction,
)
from crypto.signature_schemes import ECDSA, EDDSA
from crypto.m3_curves import L_ED25519
from crypto.m4_ecdsa import malleate_signature

ALICE = Wallet(EDDSA, b"\x33" * 32)
BOB = Wallet(EDDSA, b"\x44" * 32)
CAROL = Wallet(ECDSA, b"\x11" * 32)


class TestWallet(unittest.TestCase):
    def test_create(self):
        wallet = Wallet.create(EDDSA)
        self.assertNotEqual(wallet, Wallet.create(EDDSA))
        check_stateless(wallet.transfer(BOB.address, 1, 0))

    def test_repr_hides_the_secret(self):
        self.assertNotIn("3333", repr(ALICE))
        self.assertNotIn("secret", repr(ALICE))


class TestTransaction(unittest.TestCase):
    def setUp(self):
        self.tx = ALICE.transfer(BOB.address, 1000, 7)

    def test_payload_layout(self):
        tx = replace(self.tx, chain_id=0x01020304, nonce=0x1112131415161718, amount=0x21)
        payload = tx.payload()
        self.assertEqual(len(payload), PAYLOAD_SIZE)
        self.assertEqual(PAYLOAD_SIZE, 61)
        self.assertEqual(payload[0:4].hex(), "01020304")
        self.assertEqual(payload[4], EDDSA)
        self.assertEqual(payload[5:13].hex(), "1112131415161718")
        self.assertEqual(payload[13:33], ALICE.address)
        self.assertEqual(payload[33:53], BOB.address)
        self.assertEqual(payload[53:61].hex(), "0000000000000021")

    def test_field_limits(self):
        for change in (
            {"chain_id": 2**32},
            {"scheme": 256},
            {"nonce": -1},
            {"nonce": 2**64},
            {"amount": -1},
            {"amount": 2**64},
            {"amount": 1.0},
            {"amount": True},
            {"recipient": bytes(19)},
        ):
            with self.subTest(change), self.assertRaises(ValueError):
                replace(self.tx, **change)
        with self.assertRaises(TypeError):
            replace(self.tx, signature="00")

    def test_tx_id(self):
        self.assertEqual(len(self.tx.tx_id), 32)
        self.assertEqual(self.tx.tx_id, ALICE.transfer(BOB.address, 1000, 7).tx_id)
        self.assertNotEqual(self.tx.tx_id, ALICE.transfer(BOB.address, 1000, 8).tx_id)
        self.assertNotEqual(self.tx.tx_id, replace(self.tx, signature=bytes(64)).tx_id)
        with self.assertRaises(ValueError):
            replace(self.tx, signature=b"").tx_id

    def test_signing_with_another_key_is_refused(self):
        with self.assertRaises(ValueError):
            sign_transaction(self.tx, BOB.secret)


class TestCheckStateless(unittest.TestCase):
    def setUp(self):
        self.tx = ALICE.transfer(BOB.address, 1000, 7)

    def assert_invalid(self, tx, reason):
        with self.assertRaisesRegex(InvalidTransactionError, reason):
            check_stateless(tx)

    def test_valid(self):
        check_stateless(self.tx)

    def test_changing_any_signed_field(self):
        for change in (
            {"nonce": 8},
            {"public_key": BOB.public_key},
            {"recipient": ALICE.address},
            {"amount": 1001},
        ):
            with self.subTest(change):
                self.assert_invalid(replace(self.tx, **change), "invalid signature")

    def test_replay_on_another_chain(self):
        other = CHAIN_ID + 1
        with self.assertRaisesRegex(InvalidTransactionError, "chain_id"):
            check_stateless(self.tx, other)
        with self.assertRaisesRegex(InvalidTransactionError, "invalid signature"):
            check_stateless(replace(self.tx, chain_id=other), other)

    def test_malformed(self):
        self.assert_invalid(replace(self.tx, signature=b""), "signature size")
        self.assert_invalid(replace(self.tx, signature=bytes(63)), "signature size")
        self.assert_invalid(replace(self.tx, public_key=bytes(33)), "public key size")
        self.assert_invalid(ALICE.transfer(BOB.address, 0, 7), "amount")
        self.assert_invalid(replace(self.tx, scheme=99), "unsupported")

    def test_malleated_signature(self):
        s = int.from_bytes(self.tx.signature[32:], "little")
        malleated = self.tx.signature[:32] + (s + L_ED25519).to_bytes(32, "little")
        self.assert_invalid(replace(self.tx, signature=malleated), "invalid signature")


class TestEcdsa(unittest.TestCase):
    def setUp(self):
        self.tx = CAROL.transfer(ALICE.address, 5, 0)

    def test_both_schemes_can_pay_each_other(self):
        check_stateless(self.tx)
        check_stateless(ALICE.transfer(CAROL.address, 5, 0))

    def test_high_s_is_rejected(self):
        tx = replace(self.tx, signature=malleate_signature(self.tx.signature))
        with self.assertRaisesRegex(InvalidTransactionError, "invalid signature"):
            check_stateless(tx)

    def test_scheme_cannot_be_swapped(self):
        self.assertFalse(verify_transaction(replace(ALICE.transfer(BOB.address, 1, 0), scheme=ECDSA)))
        self.assertFalse(verify_transaction(replace(self.tx, scheme=EDDSA)))


if __name__ == "__main__":
    unittest.main()
