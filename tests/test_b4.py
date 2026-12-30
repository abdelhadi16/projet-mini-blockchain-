"""
test_b4.py -- tests for Member 4's Layer B task: chain validation, fork
choice and evaluation (b4_validation.py, b4_benchmark.py).

Run with:  python -m unittest tests.test_b4 -v
"""

from __future__ import annotations

import unittest
from dataclasses import replace

from blockchain.b1_transaction import (
    CHAIN_ID,
    Transaction,
    Wallet,
    address_from_public_key,
    sign_transaction,
)
from blockchain.b2_block import (
    GENESIS_BLOCK,
    GENESIS_DEMO_ECDSA_SECRETS,
    GENESIS_DEMO_EDDSA_SEEDS,
    GENESIS_TIMESTAMP,
    REFERENCE_DIFFICULTY,
    Block,
    BlockHeader,
    build_block,
)
from blockchain.b3_pow import mine_block, verify_pow
from blockchain.b4_validation import (
    ERROR_CLASSES,
    ERROR_CODES,
    DifficultyError,
    FundsError,
    GenesisError,
    HeightError,
    LinkError,
    MAX_FUTURE_DRIFT,
    MerkleRootError,
    NonceError,
    ProofOfWorkError,
    SignatureError,
    StatelessError,
    TimestampError,
    ValidationError,
    is_valid_chain,
    select_best_chain,
    validate_block,
    validate_chain,
    validate_chain_result,
)
from blockchain.b5_state import State, genesis_state
from crypto.signature_schemes import ECDSA, EDDSA
from crypto.math_utils import sha256

# Deterministic funded wallets; cache public keys/addresses so repeated
# scalar multiplications do not slow down the tests.
def _key(scheme: int, secret: bytes) -> tuple[Wallet, bytes, bytes]:
    wallet = Wallet(scheme, secret)
    public_key = wallet.public_key
    return wallet, public_key, address_from_public_key(public_key)


ALICE, ALICE_PK, ALICE_ADDR = _key(EDDSA, GENESIS_DEMO_EDDSA_SEEDS[0])
BOB, BOB_PK, BOB_ADDR = _key(EDDSA, GENESIS_DEMO_EDDSA_SEEDS[1])
CAROL, CAROL_PK, CAROL_ADDR = _key(
    ECDSA, GENESIS_DEMO_ECDSA_SECRETS[0].to_bytes(32, "big")
)
DAVE, DAVE_PK, DAVE_ADDR = _key(
    ECDSA, GENESIS_DEMO_ECDSA_SECRETS[1].to_bytes(32, "big")
)

# Fixed clock for deterministic timestamp checks.
NOW = GENESIS_TIMESTAMP + 10_000


def _signed(scheme: int, public_key: bytes, secret: bytes, recipient: bytes, amount: int, nonce: int) -> Transaction:
    tx = Transaction(CHAIN_ID, scheme, nonce, public_key, recipient, amount)
    return sign_transaction(tx, secret)


_FIXTURES: dict[str, Transaction] | None = None


def fixtures() -> dict[str, Transaction]:
    """Signed transactions shared by the tests (built once)."""
    global _FIXTURES
    if _FIXTURES is None:
        _FIXTURES = {
            "carol_n1": _signed(ECDSA, CAROL_PK, CAROL.secret, DAVE_ADDR, 10, 1),
            "carol_n2": _signed(ECDSA, CAROL_PK, CAROL.secret, DAVE_ADDR, 15, 2),
            "alice_n1": _signed(EDDSA, ALICE_PK, ALICE.secret, BOB_ADDR, 20, 1),
            "carol_overspend_n1": _signed(
                ECDSA, CAROL_PK, CAROL.secret, DAVE_ADDR, 2_000_000, 1
            ),
            "carol_overspend_n2": _signed(
                ECDSA, CAROL_PK, CAROL.secret, DAVE_ADDR, 2_000_000, 2
            ),
            "carol_n5": _signed(ECDSA, CAROL_PK, CAROL.secret, DAVE_ADDR, 10, 5),
            "carol_n6": _signed(ECDSA, CAROL_PK, CAROL.secret, DAVE_ADDR, 20, 6),
            "carol_n7": _signed(ECDSA, CAROL_PK, CAROL.secret, DAVE_ADDR, 30, 7),
        }
    return _FIXTURES


def _mined(
    index: int,
    prev: Block,
    transactions=(),
    *,
    timestamp: int | None = None,
    difficulty: int = REFERENCE_DIFFICULTY,
) -> Block:
    if timestamp is None:
        timestamp = prev.timestamp + 1
    return mine_block(
        build_block(index, prev.hash, timestamp, difficulty, list(transactions))
    )


def _bad_pow_block(index: int, prev: Block, timestamp: int, transactions=()) -> Block:
    block = build_block(
        index, prev.hash, timestamp, REFERENCE_DIFFICULTY, list(transactions)
    )
    for nonce in range(0, 1_000_000):
        candidate = replace(block.header, pow_nonce=nonce)
        if not verify_pow(candidate):
            return Block(candidate, block.transactions)
    raise AssertionError("could not find an invalid proof-of-work nonce")


def _single_block_chain(tx: Transaction, *, timestamp: int | None = None) -> list[Block]:
    return [
        GENESIS_BLOCK,
        _mined(
            1,
            GENESIS_BLOCK,
            [tx],
            timestamp=GENESIS_BLOCK.timestamp + 1 if timestamp is None else timestamp,
        ),
    ]


class TestErrorTypes(unittest.TestCase):
    def test_nine_protocol_codes_in_check_order(self):
        self.assertEqual(
            ERROR_CODES,
            (
                "HEIGHT",
                "LINK",
                "DIFFICULTY",
                "POW",
                "MERKLE",
                "TIME",
                "FUNDS",
                "NONCE",
                "SIGNATURE",
            ),
        )
        for code in ERROR_CODES:
            cls = ERROR_CLASSES[code]
            self.assertTrue(issubclass(cls, ValidationError))
            self.assertEqual(cls.code, code)
        # Every protocol error class is distinct.
        self.assertEqual(len({ERROR_CLASSES[c] for c in ERROR_CODES}), 9)


class TestEachErrorCodeHasItsOwnBadBlock(unittest.TestCase):
    def setUp(self):
        self.fx = fixtures()
        self.bad_blocks = self._build_bad_blocks()

    def _build_bad_blocks(self) -> dict[str, Block]:
        gen = GENESIS_BLOCK
        ts = gen.timestamp + 1
        fx = self.fx
        bad: dict[str, Block] = {}
        bad["HEIGHT"] = _mined(2, gen, timestamp=ts)
        bad["LINK"] = mine_block(
            build_block(1, b"\xaa" * 32, ts, REFERENCE_DIFFICULTY, [])
        )
        bad["DIFFICULTY"] = _mined(
            1, gen, timestamp=ts, difficulty=REFERENCE_DIFFICULTY - 1
        )
        bad["POW"] = _bad_pow_block(1, gen, ts)
        wrong_header = BlockHeader(
            1, gen.hash, sha256(b"wrong merkle root"), ts, REFERENCE_DIFFICULTY, 0
        )
        bad["MERKLE"] = mine_block(Block(wrong_header, ()))
        bad["TIME"] = _mined(1, gen, timestamp=gen.timestamp)
        bad["FUNDS"] = _mined(1, gen, [fx["carol_overspend_n1"]], timestamp=ts)
        bad["NONCE"] = _mined(1, gen, [fx["carol_n2"]], timestamp=ts)
        bad["SIGNATURE"] = _mined(
            1,
            gen,
            [replace(fx["carol_n1"], signature=bytes(64))],
            timestamp=ts,
        )
        return bad

    def test_every_error_code_is_triggered_and_leaves_state_untouched(self):
        state = genesis_state()
        before = state.copy()
        for code in ERROR_CODES:
            with self.subTest(code=code):
                block = self.bad_blocks[code]
                with self.assertRaises(ValidationError) as context:
                    validate_block(block, GENESIS_BLOCK, state, now=NOW)
                error = context.exception
                self.assertEqual(error.code, code)
                self.assertIsInstance(error, ERROR_CLASSES[code])
                # Committed state is unchanged after every failure.
                self.assertEqual(state, before)

    def test_valid_block_does_not_mutate_the_input_state(self):
        state = genesis_state()
        before = state.copy()
        block = _mined(
            1, GENESIS_BLOCK, [self.fx["carol_n1"]],
            timestamp=GENESIS_BLOCK.timestamp + 1,
        )
        after = validate_block(block, GENESIS_BLOCK, state, now=NOW)
        self.assertEqual(state, before)
        self.assertNotEqual(after, before)
        self.assertEqual(after.nonce(CAROL_ADDR), 1)
        self.assertEqual(after.balance(CAROL_ADDR), 1_000_000 - 10)
        self.assertEqual(after.balance(DAVE_ADDR), 1_000_000 + 10)
        self.assertEqual(after.total_supply(), before.total_supply())


class TestCheckOrdering(unittest.TestCase):
    def setUp(self):
        self.fx = fixtures()
        self.state = genesis_state()

    def _assert_code(self, block: Block, code: str, error_cls=ValidationError):
        with self.assertRaises(error_cls) as context:
            validate_block(block, GENESIS_BLOCK, self.state, now=NOW)
        self.assertEqual(context.exception.code, code)
        return context.exception

    def test_cheap_checks_run_in_order_before_expensive_ones(self):
        bad_tx = replace(self.fx["carol_n1"], signature=bytes(64))

        # Everything wrong at once -> HEIGHT wins.
        everything_bad = Block(
            BlockHeader(7, b"\x01" * 32, b"\x02" * 32, 0, 7, 0), [bad_tx]
        )
        self._assert_code(everything_bad, "HEIGHT", HeightError)

        # Fix height, keep bad link/difficulty/pow/merkle/time/tx -> LINK.
        bad_link = Block(
            BlockHeader(1, b"\x01" * 32, b"\x02" * 32, 0, 7, 0), [bad_tx]
        )
        self._assert_code(bad_link, "LINK", LinkError)

        # Fix link, keep bad difficulty -> DIFFICULTY before POW/MERKLE.
        bad_difficulty = mine_block(
            build_block(
                1,
                GENESIS_BLOCK.hash,
                GENESIS_BLOCK.timestamp + 1,
                REFERENCE_DIFFICULTY - 1,
                [bad_tx],
            )
        )
        self._assert_code(bad_difficulty, "DIFFICULTY", DifficultyError)

        # Fix difficulty, break PoW -> POW before MERKLE/time/state.
        bad_pow = _bad_pow_block(
            1, GENESIS_BLOCK, GENESIS_BLOCK.timestamp + 1, [bad_tx]
        )
        self._assert_code(bad_pow, "POW", ProofOfWorkError)

        # Fix PoW, break merkle root -> MERKLE before TIME/state.
        wrong_header = BlockHeader(
            1,
            GENESIS_BLOCK.hash,
            sha256(b"wrong"),
            GENESIS_BLOCK.timestamp + 1,
            REFERENCE_DIFFICULTY,
            0,
        )
        bad_merkle = mine_block(Block(wrong_header, [bad_tx]))
        self._assert_code(bad_merkle, "MERKLE", MerkleRootError)

    def test_timestamp_checked_before_transaction_rules(self):
        # Nonce is wrong and signature is bad, but the timestamp is bad too:
        # TIME must fire first (merkle root is valid for this tx).
        tx = replace(self.fx["carol_n2"], signature=bytes(64))
        block = mine_block(
            build_block(
                1,
                GENESIS_BLOCK.hash,
                0,
                REFERENCE_DIFFICULTY,
                [tx],
            )
        )
        self._assert_code(block, "TIME", TimestampError)

    def test_funds_checked_before_nonce(self):
        # Overspending tx with nonce 2 on a fresh account: both funds and
        # nonce are wrong, but FUNDS must be reported (check order in State).
        tx = self.fx["carol_overspend_n2"]
        block = _mined(
            1, GENESIS_BLOCK, [tx], timestamp=GENESIS_BLOCK.timestamp + 1
        )
        self._assert_code(block, "FUNDS", FundsError)

    def test_state_checks_run_before_signature_verification(self):
        # Bad signature on tx1 and a nonce violation on tx2: the cheap
        # state rules for the whole block run before any signature check.
        tx1_bad_sig = replace(self.fx["carol_n1"], signature=bytes(64))
        tx2_duplicate_nonce = self.fx["carol_n1"]
        block = _mined(
            1,
            GENESIS_BLOCK,
            [tx1_bad_sig, tx2_duplicate_nonce],
            timestamp=GENESIS_BLOCK.timestamp + 1,
        )
        self._assert_code(block, "NONCE", NonceError)

        # A block whose state rules all pass but one signature is bad
        # must fail with SIGNATURE, not earlier.
        bad_sig_only = _mined(
            1,
            GENESIS_BLOCK,
            [replace(self.fx["carol_n1"], signature=bytes(64))],
            timestamp=GENESIS_BLOCK.timestamp + 1,
        )
        self._assert_code(bad_sig_only, "SIGNATURE", SignatureError)

    def test_wrong_nonce_with_bad_signature_reports_nonce(self):
        tx = replace(self.fx["carol_n2"], signature=bytes(64))
        block = _mined(
            1, GENESIS_BLOCK, [tx], timestamp=GENESIS_BLOCK.timestamp + 1
        )
        self._assert_code(block, "NONCE", NonceError)

    def test_stateless_malformed_transaction_is_rejected(self):
        zero_amount = replace(self.fx["carol_n1"], amount=0)
        block = _mined(
            1, GENESIS_BLOCK, [zero_amount], timestamp=GENESIS_BLOCK.timestamp + 1
        )
        self._assert_code(block, "STATELESS", StatelessError)

        unknown_scheme = replace(self.fx["carol_n1"], scheme=99)
        block = _mined(
            1,
            GENESIS_BLOCK,
            [unknown_scheme],
            timestamp=GENESIS_BLOCK.timestamp + 1,
        )
        self._assert_code(block, "STATELESS", StatelessError)


class TestAtomicStateUpdate(unittest.TestCase):
    def setUp(self):
        self.fx = fixtures()
        self.state = genesis_state()

    def test_later_transaction_failure_rolls_back_whole_block(self):
        # tx1 is valid; tx2 has the right next nonce (2) but overspends.
        block = _mined(
            1,
            GENESIS_BLOCK,
            [self.fx["carol_n1"], self.fx["carol_overspend_n2"]],
            timestamp=GENESIS_BLOCK.timestamp + 1,
        )
        before = self.state.copy()
        with self.assertRaises(FundsError) as context:
            validate_block(block, GENESIS_BLOCK, self.state, now=NOW)
        self.assertEqual(context.exception.code, "FUNDS")
        # Neither tx1's debit/credit nor its nonce update may leak.
        self.assertEqual(self.state, before)
        self.assertEqual(self.state.balance(CAROL_ADDR), 1_000_000)
        self.assertEqual(self.state.balance(DAVE_ADDR), 1_000_000)
        self.assertEqual(self.state.nonce(CAROL_ADDR), 0)
        self.assertEqual(self.state.total_supply(), before.total_supply())

    def test_signature_failure_rolls_back_whole_block(self):
        # Both transactions are state-valid (nonces 1 and 2) but the first
        # carries a bad signature.
        bad_first = replace(self.fx["carol_n1"], signature=bytes(64))
        block = _mined(
            1,
            GENESIS_BLOCK,
            [bad_first, self.fx["carol_n2"]],
            timestamp=GENESIS_BLOCK.timestamp + 1,
        )
        before = self.state.copy()
        with self.assertRaises(SignatureError):
            validate_block(block, GENESIS_BLOCK, self.state, now=NOW)
        self.assertEqual(self.state, before)

    def test_chain_failure_leaves_initial_state_untouched(self):
        valid_block = _mined(
            1, GENESIS_BLOCK, [self.fx["carol_n1"]],
            timestamp=GENESIS_BLOCK.timestamp + 1,
        )
        tampered = _mined(
            2, valid_block, timestamp=GENESIS_BLOCK.timestamp + 2
        )
        # Break the link of the last block after mining it.
        tampered = Block(
            replace(tampered.header, prev_hash=b"\x00" * 32), tampered.transactions
        )
        initial = genesis_state()
        before = initial.copy()
        chain = [GENESIS_BLOCK, valid_block, tampered]
        with self.assertRaises(LinkError) as context:
            validate_chain(chain, initial_state=initial, now=NOW)
        self.assertEqual(context.exception.code, "LINK")
        self.assertEqual(initial, before)
        ok, error = validate_chain_result(chain, initial_state=initial, now=NOW)
        self.assertFalse(ok)
        self.assertEqual(error.code, "LINK")
        self.assertFalse(is_valid_chain(chain, now=NOW))


class TestNonceRulesInsideAndAcrossBlocks(unittest.TestCase):
    def setUp(self):
        self.fx = fixtures()

    def test_intra_block_nonce_sequence_5_6_7_passes(self):
        state = State({CAROL_ADDR: 1000})
        state.account_nonce[CAROL_ADDR] = 4
        block = _mined(
            1,
            GENESIS_BLOCK,
            [self.fx["carol_n5"], self.fx["carol_n6"], self.fx["carol_n7"]],
            timestamp=GENESIS_BLOCK.timestamp + 1,
        )
        after = validate_block(block, GENESIS_BLOCK, state, now=NOW)
        self.assertEqual(after.nonce(CAROL_ADDR), 7)
        self.assertEqual(after.balance(CAROL_ADDR), 1000 - 10 - 20 - 30)
        self.assertEqual(after.balance(DAVE_ADDR), 60)
        self.assertEqual(after.total_supply(), 1000)
        # Input state untouched.
        self.assertEqual(state.nonce(CAROL_ADDR), 4)
        self.assertEqual(state.balance(CAROL_ADDR), 1000)

    def test_intra_block_gap_is_rejected(self):
        state = State({CAROL_ADDR: 1000})
        state.account_nonce[CAROL_ADDR] = 4
        block = _mined(
            1,
            GENESIS_BLOCK,
            [self.fx["carol_n5"], self.fx["carol_n7"]],  # gap: missing 6
            timestamp=GENESIS_BLOCK.timestamp + 1,
        )
        with self.assertRaises(NonceError):
            validate_block(block, GENESIS_BLOCK, state, now=NOW)
        self.assertEqual(state.nonce(CAROL_ADDR), 4)

    def test_intra_block_duplicate_nonce_is_rejected(self):
        state = State({CAROL_ADDR: 1000})
        state.account_nonce[CAROL_ADDR] = 4
        block = _mined(
            1,
            GENESIS_BLOCK,
            [self.fx["carol_n5"], self.fx["carol_n5"]],
            timestamp=GENESIS_BLOCK.timestamp + 1,
        )
        with self.assertRaises(NonceError):
            validate_block(block, GENESIS_BLOCK, state, now=NOW)

    def test_old_nonce_is_rejected(self):
        state = State({CAROL_ADDR: 1000})
        state.account_nonce[CAROL_ADDR] = 5  # tx with nonce 5 is now old
        block = _mined(
            1,
            GENESIS_BLOCK,
            [self.fx["carol_n5"]],
            timestamp=GENESIS_BLOCK.timestamp + 1,
        )
        with self.assertRaises(NonceError):
            validate_block(block, GENESIS_BLOCK, state, now=NOW)

    def test_replayed_transaction_across_blocks_is_rejected(self):
        tx = self.fx["carol_n1"]
        first = _mined(
            1, GENESIS_BLOCK, [tx], timestamp=GENESIS_BLOCK.timestamp + 1
        )
        replay = _mined(
            2, first, [tx], timestamp=GENESIS_BLOCK.timestamp + 2
        )
        chain = [GENESIS_BLOCK, first, replay]
        initial = genesis_state()
        before = initial.copy()
        with self.assertRaises(NonceError) as context:
            validate_chain(chain, initial_state=initial, now=NOW)
        self.assertEqual(context.exception.code, "NONCE")
        self.assertEqual(initial, before)


class TestMixedNetworks(unittest.TestCase):
    def setUp(self):
        self.fx = fixtures()

    def test_mixed_ecdsa_and_eddsa_chain_is_accepted(self):
        block1 = _mined(
            1,
            GENESIS_BLOCK,
            [self.fx["alice_n1"], self.fx["carol_n1"]],
            timestamp=GENESIS_BLOCK.timestamp + 1,
        )
        block2 = _mined(2, block1, timestamp=GENESIS_BLOCK.timestamp + 2)
        chain = [GENESIS_BLOCK, block1, block2]
        initial = genesis_state()
        before = initial.copy()
        state = validate_chain(chain, initial_state=initial, now=NOW)
        self.assertEqual(initial, before)

        self.assertEqual(state.balance(ALICE_ADDR), 1_000_000 - 20)
        self.assertEqual(state.balance(BOB_ADDR), 1_000_000 + 20)
        self.assertEqual(state.balance(CAROL_ADDR), 1_000_000 - 10)
        self.assertEqual(state.balance(DAVE_ADDR), 1_000_000 + 10)
        self.assertEqual(state.nonce(ALICE_ADDR), 1)
        self.assertEqual(state.nonce(CAROL_ADDR), 1)
        self.assertEqual(state.total_supply(), before.total_supply())

        ok, error = validate_chain_result(chain, now=NOW)
        self.assertTrue(ok)
        self.assertIsNone(error)
        self.assertTrue(is_valid_chain(chain, now=NOW))

    def test_either_ordering_of_schemes_in_one_block_is_accepted(self):
        for order in (
            [self.fx["alice_n1"], self.fx["carol_n1"]],
            [self.fx["carol_n1"], self.fx["alice_n1"]],
        ):
            with self.subTest(order=[tx.scheme for tx in order]):
                block = _mined(
                    1,
                    GENESIS_BLOCK,
                    order,
                    timestamp=GENESIS_BLOCK.timestamp + 1,
                )
                after = validate_block(
                    block, GENESIS_BLOCK, genesis_state(), now=NOW
                )
                self.assertEqual(after.total_supply(), genesis_state().total_supply())
                self.assertEqual(after.nonce(ALICE_ADDR), 1)
                self.assertEqual(after.nonce(CAROL_ADDR), 1)


class TestTimestampSanity(unittest.TestCase):
    def setUp(self):
        self.fx = fixtures()

    def test_timestamp_must_be_strictly_after_parent(self):
        for timestamp in (GENESIS_TIMESTAMP, GENESIS_TIMESTAMP - 1):
            with self.subTest(timestamp=timestamp):
                block = _mined(1, GENESIS_BLOCK, timestamp=timestamp)
                with self.assertRaises(TimestampError):
                    validate_block(block, GENESIS_BLOCK, genesis_state(), now=NOW)

    def test_timestamp_too_far_in_the_future_is_rejected(self):
        block = _mined(
            1,
            GENESIS_BLOCK,
            timestamp=NOW + MAX_FUTURE_DRIFT + 1,
        )
        with self.assertRaises(TimestampError) as context:
            validate_block(block, GENESIS_BLOCK, genesis_state(), now=NOW)
        self.assertEqual(context.exception.code, "TIME")

    def test_timestamp_at_drift_boundary_is_accepted(self):
        block = _mined(
            1,
            GENESIS_BLOCK,
            timestamp=NOW + MAX_FUTURE_DRIFT,
        )
        after = validate_block(block, GENESIS_BLOCK, genesis_state(), now=NOW)
        self.assertEqual(after.total_supply(), genesis_state().total_supply())


class TestChainAndGenesis(unittest.TestCase):
    def setUp(self):
        self.fx = fixtures()

    def test_genesis_only_chain_returns_genesis_state(self):
        state = validate_chain([GENESIS_BLOCK], now=NOW)
        self.assertEqual(state, genesis_state())
        ok, error = validate_chain_result([GENESIS_BLOCK], now=NOW)
        self.assertTrue(ok)
        self.assertIsNone(error)

    def test_chain_must_start_with_protocol_genesis(self):
        empty_error = None
        with self.assertRaises(GenesisError) as context:
            validate_chain([], now=NOW)
        empty_error = context.exception
        self.assertEqual(empty_error.code, "GENESIS")

        block1 = _mined(1, GENESIS_BLOCK, timestamp=GENESIS_BLOCK.timestamp + 1)
        with self.assertRaises(GenesisError):
            validate_chain([block1], now=NOW)

        bad_genesis = Block(
            replace(GENESIS_BLOCK.header, pow_nonce=GENESIS_BLOCK.pow_nonce + 1),
            (),
        )
        with self.assertRaises(GenesisError):
            validate_chain([bad_genesis, block1], now=NOW)

        genesis_with_tx = Block(GENESIS_BLOCK.header, [self.fx["carol_n1"]])
        with self.assertRaises(GenesisError):
            validate_chain([genesis_with_tx], now=NOW)


# ---------------------------------------------------------------------------
# Fork choice by cumulative work                                              #
# ---------------------------------------------------------------------------


def _empty_chain(length: int, *, start_timestamp: int | None = None) -> list[Block]:
    chain = [GENESIS_BLOCK]
    prev = GENESIS_BLOCK
    timestamp = (
        GENESIS_TIMESTAMP + 1 if start_timestamp is None else start_timestamp
    )
    for index in range(1, length + 1):
        prev = _mined(index, prev, timestamp=timestamp + index - 1)
        chain.append(prev)
    return chain


class TestForkChoice(unittest.TestCase):
    def test_select_best_chain_picks_most_cumulative_work_among_valid(self):
        short = _empty_chain(1)
        long = _empty_chain(2, start_timestamp=GENESIS_TIMESTAMP + 100)
        # A longer but invalid fork must be discarded by validation.
        invalid_long = _empty_chain(3, start_timestamp=GENESIS_TIMESTAMP + 200)
        last = invalid_long[-1]
        invalid_long[-1] = Block(
            replace(last.header, prev_hash=b"\xff" * 32), last.transactions
        )
        best = select_best_chain([short, invalid_long, long], now=NOW)
        self.assertEqual([block.hash for block in best], [b.hash for b in long])

    def test_tie_is_resolved_in_favour_of_first_valid_chain(self):
        first = _empty_chain(1, start_timestamp=GENESIS_TIMESTAMP + 1)
        second = _empty_chain(1, start_timestamp=GENESIS_TIMESTAMP + 50)
        # Different block contents (timestamps) -> different hashes.
        self.assertNotEqual(first[-1].hash, second[-1].hash)
        best = select_best_chain([first, second], now=NOW)
        self.assertEqual(best[-1].hash, first[-1].hash)

    def test_no_valid_candidate_raises(self):
        invalid = _empty_chain(1)
        invalid[-1] = Block(
            replace(invalid[-1].header, pow_nonce=0, difficulty=0),
            invalid[-1].transactions,
        )
        with self.assertRaises(ValueError):
            select_best_chain([invalid], now=NOW)


class TestValidationBenchmarkSmoke(unittest.TestCase):
    def test_benchmark_runs_with_tiny_parameters(self):
        from benchmarks import b4_benchmark

        results = b4_benchmark.run_benchmark(
            sizes=(2,),
            mixes=("ecdsa",),
            repetitions=1,
            warmup=0,
            save_path=None,
            verbose=False,
        )
        self.assertEqual(results["block_sizes"], [2])
        self.assertEqual(results["mixes"], ["ecdsa"])
        row = results["blocks"][0]
        self.assertEqual(row["size"], 2)
        self.assertEqual(row["mix"], "ecdsa")
        self.assertGreater(row["validation_time_ms"]["mean_ms"], 0)
        self.assertGreater(row["throughput_tx_per_second"], 0)
        self.assertTrue(row["checks"]["valid_block_accepted"])
        self.assertEqual(len(row["validation_time_ms"]["samples_ms"]), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
