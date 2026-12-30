"""
test_b2_block.py -- tests for Member 1's Layer B task: blocks (b2_block.py).

Run with:  python -m unittest tests.test_b2_block -v
"""

from __future__ import annotations

import hashlib
import unittest
from dataclasses import dataclass

from blockchain import b2_block
from blockchain.b2_block import (
    EMPTY_ROOT,
    GENESIS_ALLOCATION,
    GENESIS_BLOCK,
    GENESIS_HEADER,
    GENESIS_TIMESTAMP,
    HEADER_SIZE,
    REFERENCE_DIFFICULTY,
    TOTAL_GENESIS_SUPPLY,
    Block,
    BlockHeader,
    build_block,
    compute_merkle_root,
    header_from_bytes,
    header_hash,
    serialize_header,
    transaction_id,
)
from crypto.math_utils import merkle_root


@dataclass
class StubTx:
    """Minimal transaction stand-in until Member 3's b1_transaction lands."""

    tx_id: bytes
    amount: int = 1


@dataclass
class MethodTx:
    """Transaction exposing tx_id as a method instead of a property."""

    raw_id: bytes

    def tx_id(self) -> bytes:
        return self.raw_id


def _id(seed: int) -> bytes:
    return hashlib.sha256(f"tx-{seed}".encode()).digest()


class TestHeaderSerialization(unittest.TestCase):
    def setUp(self):
        self.header = BlockHeader(
            index=0x0102030405060708,
            prev_hash=bytes(range(32)),
            merkle_root=bytes(range(32, 64)),
            timestamp=0x1122334455667788,
            difficulty=0x0A0B0C0D,
            pow_nonce=0x8877665544332211,
        )

    def test_header_is_exactly_92_bytes(self):
        raw = serialize_header(self.header)
        self.assertEqual(len(raw), HEADER_SIZE)
        self.assertEqual(HEADER_SIZE, 92)

    def test_serialize_layout_is_big_endian(self):
        raw = serialize_header(self.header)
        self.assertEqual(raw[0:8], bytes.fromhex("0102030405060708"))
        self.assertEqual(raw[8:40], bytes(range(32)))
        self.assertEqual(raw[40:72], bytes(range(32, 64)))
        self.assertEqual(raw[72:80], bytes.fromhex("1122334455667788"))
        self.assertEqual(raw[80:84], bytes.fromhex("0a0b0c0d"))
        self.assertEqual(raw[84:92], bytes.fromhex("8877665544332211"))

    def test_header_hash_is_sha256_of_serialized_header(self):
        raw = serialize_header(self.header)
        self.assertEqual(header_hash(self.header), hashlib.sha256(raw).digest())
        self.assertEqual(len(header_hash(self.header)), 32)

    def test_header_from_bytes_roundtrip(self):
        raw = serialize_header(self.header)
        self.assertEqual(header_from_bytes(raw), self.header)
        with self.assertRaises(ValueError):
            header_from_bytes(raw[:-1])
        with self.assertRaises(ValueError):
            header_from_bytes(raw + b"\x00")

    def test_wire_ranges_are_enforced(self):
        base = dict(
            index=0,
            prev_hash=b"\x00" * 32,
            merkle_root=b"\x00" * 32,
            timestamp=0,
            difficulty=0,
            pow_nonce=0,
        )
        for field_name, bad_value in [
            ("index", -1),
            ("index", 1 << 64),
            ("timestamp", -1),
            ("timestamp", 1 << 64),
            ("difficulty", -1),
            ("difficulty", 1 << 32),
            ("pow_nonce", -1),
            ("pow_nonce", 1 << 64),
            ("prev_hash", b"\x00" * 31),
            ("prev_hash", b"\x00" * 33),
            ("merkle_root", b"\x00" * 31),
            ("merkle_root", b"\x00" * 33),
        ]:
            with self.subTest(field=field_name, value=repr(bad_value)[:30]):
                kwargs = dict(base)
                kwargs[field_name] = bad_value
                with self.assertRaises((ValueError, TypeError)):
                    BlockHeader(**kwargs)

    def test_bytes_like_hashes_are_coerced(self):
        header = BlockHeader(0, bytearray(32), memoryview(bytes(32)), 0, 1, 0)
        self.assertIsInstance(header.prev_hash, bytes)
        self.assertIsInstance(header.merkle_root, bytes)


class TestBlockAndMerkle(unittest.TestCase):
    def test_transaction_id_forms(self):
        txid = _id(1)
        self.assertEqual(transaction_id(txid), txid)
        self.assertEqual(transaction_id(bytearray(txid)), txid)
        self.assertEqual(transaction_id(StubTx(txid)), txid)
        self.assertEqual(transaction_id(MethodTx(txid)), txid)
        self.assertEqual(transaction_id({"tx_id": txid}), txid)
        with self.assertRaises(TypeError):
            transaction_id(object())
        with self.assertRaises(ValueError):
            transaction_id(b"\x00" * 31)
        with self.assertRaises(TypeError):
            transaction_id(StubTx("not bytes"))  # type: ignore[arg-type]

    def test_merkle_root_uses_transaction_ids(self):
        ids = [_id(i) for i in range(5)]
        txs = [StubTx(i) for i in ids]
        self.assertEqual(compute_merkle_root(txs), merkle_root(ids))
        self.assertEqual(compute_merkle_root([]), EMPTY_ROOT)
        self.assertEqual(EMPTY_ROOT, hashlib.sha256(b"").digest())
        # order matters
        self.assertNotEqual(
            compute_merkle_root([StubTx(ids[0]), StubTx(ids[1])]),
            compute_merkle_root([StubTx(ids[1]), StubTx(ids[0])]),
        )

    def test_block_merkle_root_and_build_block(self):
        txs = [StubTx(_id(i)) for i in range(3)]
        block = build_block(
            index=5,
            prev_hash=_id(99),
            timestamp=1_700_000_123,
            difficulty=REFERENCE_DIFFICULTY,
            transactions=txs,
        )
        self.assertEqual(block.index, 5)
        self.assertEqual(block.prev_hash, _id(99))
        self.assertEqual(block.transactions, txs)
        self.assertEqual(block.merkle_root, merkle_root([tx.tx_id for tx in txs]))
        self.assertEqual(block.compute_merkle_root(), block.merkle_root)
        self.assertEqual(block.hash, header_hash(block.header))
        self.assertEqual(block.header_bytes(), serialize_header(block.header))

    def test_merkle_root_is_tamper_evident(self):
        txs = [StubTx(_id(i)) for i in range(4)]
        block = build_block(1, _id(100), 1000, REFERENCE_DIFFICULTY, txs)
        tampered = list(txs)
        tampered[2] = StubTx(_id(77))
        other = build_block(1, _id(100), 1000, REFERENCE_DIFFICULTY, tampered)
        self.assertNotEqual(block.merkle_root, other.merkle_root)
        self.assertEqual(block.merkle_root, block.compute_merkle_root())


class TestGenesis(unittest.TestCase):
    def test_genesis_fields_are_protocol_constants(self):
        self.assertEqual(GENESIS_BLOCK.index, 0)
        self.assertEqual(GENESIS_BLOCK.prev_hash, b"\x00" * 32)
        self.assertEqual(GENESIS_BLOCK.timestamp, GENESIS_TIMESTAMP)
        self.assertEqual(GENESIS_BLOCK.difficulty, REFERENCE_DIFFICULTY)
        self.assertEqual(GENESIS_BLOCK.transactions, ())
        self.assertEqual(GENESIS_BLOCK.merkle_root, EMPTY_ROOT)
        self.assertEqual(GENESIS_BLOCK.compute_merkle_root(), EMPTY_ROOT)
        self.assertEqual(len(serialize_header(GENESIS_HEADER)), 92)
        self.assertEqual(GENESIS_BLOCK.hash, header_hash(GENESIS_HEADER))

    def test_genesis_allocation_table(self):
        self.assertEqual(len(GENESIS_ALLOCATION), 4)
        for address, amount in GENESIS_ALLOCATION.items():
            self.assertIsInstance(address, bytes)
            self.assertEqual(len(address), 20)
            self.assertIsInstance(amount, int)
            self.assertGreater(amount, 0)
        self.assertEqual(len(set(GENESIS_ALLOCATION)), len(GENESIS_ALLOCATION))
        self.assertEqual(sum(GENESIS_ALLOCATION.values()), TOTAL_GENESIS_SUPPLY)
        self.assertEqual(len(b2_block.GENESIS_DEMO_ECDSA_SECRETS), 2)
        self.assertEqual(len(b2_block.GENESIS_DEMO_EDDSA_SEEDS), 2)


class TestLinking(unittest.TestCase):
    def test_changing_any_field_of_a_block_breaks_the_next_link(self):
        """Induction base: a block hash commits to every header field."""
        h1 = BlockHeader(1, _id(1), _id(2), 1_700_000_001, 8, 42)
        h2 = BlockHeader(2, header_hash(h1), _id(3), 1_700_000_002, 8, 7)
        self.assertEqual(h2.prev_hash, header_hash(h1))

        mutations = {
            "index": BlockHeader(2, h1.prev_hash, h1.merkle_root, h1.timestamp, h1.difficulty, h1.pow_nonce),
            "prev_hash": BlockHeader(h1.index, _id(4), h1.merkle_root, h1.timestamp, h1.difficulty, h1.pow_nonce),
            "merkle_root": BlockHeader(h1.index, h1.prev_hash, _id(5), h1.timestamp, h1.difficulty, h1.pow_nonce),
            "timestamp": BlockHeader(h1.index, h1.prev_hash, h1.merkle_root, h1.timestamp + 1, h1.difficulty, h1.pow_nonce),
            "difficulty": BlockHeader(h1.index, h1.prev_hash, h1.merkle_root, h1.timestamp, h1.difficulty + 1, h1.pow_nonce),
            "pow_nonce": BlockHeader(h1.index, h1.prev_hash, h1.merkle_root, h1.timestamp, h1.difficulty, h1.pow_nonce + 1),
        }
        for name, mutated in mutations.items():
            with self.subTest(field=name):
                self.assertNotEqual(header_hash(mutated), header_hash(h1))
                self.assertNotEqual(header_hash(mutated), h2.prev_hash)


if __name__ == "__main__":
    unittest.main(verbosity=2)
