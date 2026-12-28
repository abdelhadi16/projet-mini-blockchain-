import unittest
from dataclasses import replace

import m3_curves
from b1_transaction import Wallet, check_stateless
from b2_block import (
    GENESIS_ALLOCATION,
    GENESIS_BLOCK,
    GENESIS_DEMO_ECDSA_SECRETS,
    GENESIS_DEMO_EDDSA_SEEDS,
    REFERENCE_DIFFICULTY,
    build_block,
)
from b3_pow import mine_block, verify_pow
from crypto import ed25519
from crypto.signature_schemes import ECDSA, EDDSA

ALICE, BOB = (Wallet(EDDSA, seed) for seed in GENESIS_DEMO_EDDSA_SEEDS)
CAROL, DAVE = (Wallet(ECDSA, secret.to_bytes(32, "big")) for secret in GENESIS_DEMO_ECDSA_SECRETS)


class TestTransactionsInBlocks(unittest.TestCase):
    def test_genesis_wallets_are_funded(self):
        for wallet in (ALICE, BOB, CAROL, DAVE):
            self.assertIn(wallet.address, GENESIS_ALLOCATION)

    def test_mined_block_commits_to_signed_transactions(self):
        txs = [ALICE.transfer(CAROL.address, 10, 0), CAROL.transfer(BOB.address, 3, 0)]
        block = mine_block(
            build_block(1, GENESIS_BLOCK.hash, GENESIS_BLOCK.timestamp + 1, REFERENCE_DIFFICULTY, txs)
        )
        self.assertTrue(verify_pow(block.header))
        self.assertEqual(block.compute_merkle_root(), block.merkle_root)
        for tx in block.transactions:
            check_stateless(tx)

        for changed in (replace(txs[0], amount=11), replace(txs[0], signature=bytes(64))):
            block.transactions = [changed, txs[1]]
            self.assertNotEqual(block.compute_merkle_root(), block.merkle_root)


class TestBothEd25519Agree(unittest.TestCase):
    def test_multiples_of_the_base_point(self):
        curve = m3_curves.ED25519
        for n in (0, 1, 2, 7, 2**200 + 12345, ed25519.ELL - 1, ed25519.ELL):
            with self.subTest(n=n):
                self.assertEqual(
                    ed25519.encode_point(n * ed25519.BASE),
                    curve.encode_point(curve.mul(n, m3_curves.B_ED25519)),
                )


if __name__ == "__main__":
    unittest.main()
