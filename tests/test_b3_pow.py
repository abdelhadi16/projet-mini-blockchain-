"""
test_b3_pow.py -- tests for Member 1's Layer B task: proof of work (b3_pow.py).

Run with:  python -m unittest tests.test_b3_pow -v
"""

from __future__ import annotations

import hashlib
import unittest
from dataclasses import replace
from unittest.mock import patch

from blockchain import b2_block
from blockchain import b3_pow
from blockchain.b2_block import (
    GENESIS_BLOCK,
    GENESIS_HEADER,
    REFERENCE_DIFFICULTY,
    Block,
    BlockHeader,
    build_block,
    header_hash,
)
from blockchain.b3_pow import (
    DifficultyMismatchError,
    InvalidDifficultyError,
    PowError,
    block_work,
    choose_best_chain,
    cumulative_work,
    expected_difficulty,
    is_valid_difficulty,
    mine,
    mine_block,
    pow_target,
    require_expected_difficulty,
    validate_difficulty,
    verify_pow,
)


def _id(seed: int) -> bytes:
    return hashlib.sha256(f"pow-test-{seed}".encode()).digest()


def _header(index: int = 1, difficulty: int = REFERENCE_DIFFICULTY, prev: bytes | None = None, nonce: int = 0, timestamp: int = 1_700_000_100) -> BlockHeader:
    return BlockHeader(
        index=index,
        prev_hash=prev if prev is not None else _id(1),
        merkle_root=_id(2),
        timestamp=timestamp,
        difficulty=difficulty,
        pow_nonce=nonce,
    )


class TestDifficultyRules(unittest.TestCase):
    def test_valid_range_is_1_to_255(self):
        self.assertTrue(is_valid_difficulty(1))
        self.assertTrue(is_valid_difficulty(255))
        for bad in (0, -1, 256, 257, 1000):
            with self.subTest(difficulty=bad):
                self.assertFalse(is_valid_difficulty(bad))
                with self.assertRaises(InvalidDifficultyError):
                    validate_difficulty(bad)
        for bad_type in ("8", None, 1.5, True):
            with self.subTest(value=bad_type):
                with self.assertRaises(InvalidDifficultyError):
                    validate_difficulty(bad_type)  # type: ignore[arg-type]
        self.assertTrue(issubclass(InvalidDifficultyError, PowError))
        self.assertTrue(issubclass(PowError, ValueError))

    def test_expected_difficulty_is_constant(self):
        for height in (0, 1, 100, 1_000_000):
            self.assertEqual(expected_difficulty(height), REFERENCE_DIFFICULTY)
        self.assertEqual(REFERENCE_DIFFICULTY, b2_block.GENESIS_DIFFICULTY)

    def test_pow_target(self):
        for difficulty in (1, 8, 255):
            with self.subTest(difficulty=difficulty):
                self.assertEqual(pow_target(difficulty), 1 << (256 - difficulty))
        with self.assertRaises(InvalidDifficultyError):
            pow_target(0)
        with self.assertRaises(InvalidDifficultyError):
            pow_target(256)


class TestProofOfWork(unittest.TestCase):
    def test_genesis_satisfies_its_own_proof_of_work(self):
        self.assertTrue(verify_pow(GENESIS_HEADER))
        digest = header_hash(GENESIS_HEADER)
        self.assertLess(
            int.from_bytes(digest, "big"), 1 << (256 - GENESIS_HEADER.difficulty)
        )

    def test_mine_finds_a_valid_nonce_and_is_deterministic(self):
        header = _header(index=1, difficulty=REFERENCE_DIFFICULTY)
        mined = mine(header)
        self.assertTrue(verify_pow(mined))
        self.assertEqual(mined.index, header.index)
        self.assertEqual(mined.prev_hash, header.prev_hash)
        self.assertEqual(mined.merkle_root, header.merkle_root)
        self.assertEqual(mined.difficulty, header.difficulty)
        self.assertEqual(mined.timestamp, header.timestamp)
        self.assertLess(
            int.from_bytes(header_hash(mined), "big"),
            pow_target(header.difficulty),
        )
        self.assertEqual(mine(header), mined)  # deterministic

    def test_mine_block_preserves_transactions(self):
        txs = [_id(10), _id(11)]
        block = build_block(
            1, GENESIS_BLOCK.hash, 1_700_000_100, REFERENCE_DIFFICULTY, txs
        )
        mined = mine_block(block)
        self.assertTrue(verify_pow(mined.header))
        self.assertEqual(mined.transactions, txs)
        self.assertEqual(mined.merkle_root, block.merkle_root)
        self.assertEqual(mined.prev_hash, GENESIS_BLOCK.hash)

    def test_invalid_difficulty_rejected_by_mine_and_verify(self):
        for bad in (0, 256):
            with self.subTest(difficulty=bad):
                header = _header(difficulty=bad)
                # BlockHeader accepts the wire value; PoW rules reject it.
                with self.assertRaises(InvalidDifficultyError):
                    verify_pow(header)
                with self.assertRaises(InvalidDifficultyError):
                    mine(header)
                with self.assertRaises(InvalidDifficultyError):
                    require_expected_difficulty(header)

    def test_easy_self_declared_difficulty_is_rejected(self):
        # A miner mines at difficulty 1: valid PoW for its own declared
        # difficulty, but the protocol expects REFERENCE_DIFFICULTY.
        easy = mine(_header(index=1, difficulty=1))
        self.assertTrue(verify_pow(easy))
        self.assertNotEqual(easy.difficulty, expected_difficulty(easy.index))
        with self.assertRaises(DifficultyMismatchError):
            require_expected_difficulty(easy)

        # The same block at the protocol difficulty passes the difficulty rule.
        proper = mine(_header(index=1, difficulty=expected_difficulty(1)))
        require_expected_difficulty(proper)

    def test_nonce_exhaustion_raises_timestamp_and_restarts_nonce(self):
        # Patch the highest usable pow_nonce to 0 so each timestamp gets
        # exactly one try; pick a timestamp whose nonce 0 is not a solution.
        timestamp = 1_700_000_100
        header = _header(
            index=1, difficulty=REFERENCE_DIFFICULTY, nonce=0, timestamp=timestamp
        )
        while verify_pow(header):
            timestamp += 1
            header = _header(
                index=1, difficulty=REFERENCE_DIFFICULTY, nonce=0, timestamp=timestamp
            )
        self.assertFalse(verify_pow(header))

        with patch.object(b3_pow, "MAX_POW_NONCE", 0):
            mined = mine(header)
        self.assertGreater(mined.timestamp, timestamp)
        self.assertEqual(mined.pow_nonce, 0)
        self.assertTrue(verify_pow(mined))


class TestWorkAndForkChoice(unittest.TestCase):
    @staticmethod
    def _block(work_index: int, difficulty: int) -> Block:
        header = BlockHeader(
            index=work_index,
            prev_hash=_id(work_index),
            merkle_root=_id(work_index + 1000),
            timestamp=1_700_000_000 + work_index,
            difficulty=difficulty,
            pow_nonce=work_index,
        )
        return Block(header, [])

    def test_block_work_and_cumulative_work(self):
        chain = [self._block(i, d) for i, d in enumerate((1, 2, 3))]
        self.assertEqual([block_work(b) for b in chain], [2, 4, 8])
        self.assertEqual(cumulative_work(chain), 14)
        self.assertEqual(cumulative_work([]), 0)
        self.assertEqual(block_work(chain[0].header), 2)
        self.assertEqual(block_work(GENESIS_BLOCK), 1 << REFERENCE_DIFFICULTY)

    def test_most_work_wins_over_length(self):
        # Longer chain with total work 2 + 2 + 2 = 6.
        long_chain = [self._block(i, 1) for i in range(3)]
        # Shorter chain with total work 16 + 16 = 32.
        short_chain = [self._block(i, 4) for i in range(2)]
        self.assertLess(len(short_chain), len(long_chain))
        self.assertGreater(cumulative_work(short_chain), cumulative_work(long_chain))
        self.assertEqual(
            choose_best_chain([long_chain, short_chain]), short_chain
        )

    def test_invalid_chains_are_ignored(self):
        low = [self._block(0, 1), self._block(1, 1)]  # work 4
        high = [self._block(0, 5)]  # work 32, but "invalid"
        best = choose_best_chain(
            [low, high], is_valid=lambda chain: chain[0].difficulty != 5
        )
        self.assertEqual(best, low)
        with self.assertRaises(ValueError):
            choose_best_chain([])
        with self.assertRaises(ValueError):
            choose_best_chain([[], low], is_valid=lambda chain: False)

    def test_tie_keeps_first_candidate(self):
        first = [self._block(0, 2)]
        second = [self._block(0, 2)]
        self.assertEqual(choose_best_chain([first, second]), first)
        self.assertEqual(choose_best_chain([second, first]), second)


if __name__ == "__main__":
    unittest.main(verbosity=2)
