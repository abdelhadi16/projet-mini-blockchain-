import unittest
from dataclasses import replace

from blockchain.b1_transaction import Wallet, check_stateless
from blockchain.b2_block import (
    GENESIS_ALLOCATION,
    GENESIS_BLOCK,
    GENESIS_DEMO_ECDSA_SECRETS,
    GENESIS_DEMO_EDDSA_SEEDS,
    REFERENCE_DIFFICULTY,
    build_block,
)
from blockchain.b3_pow import mine_block, verify_pow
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


if __name__ == "__main__":
    unittest.main()
