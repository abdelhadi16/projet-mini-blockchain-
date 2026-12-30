"""
b2_block.py -- Layer B, Member 1 (Elhadi): blocks and the block header.

Specification implemented here (B2):

  * 92-byte big-endian block header:
        index (8) | prev_hash (32) | merkle_root (32) | timestamp (8)
        | difficulty (4) | pow_nonce (8)
  * serialize_header and header_hash = SHA256(header bytes)
  * Block = header + transaction list, compute_merkle_root over tx ids
  * the genesis block as a protocol constant (no transactions, empty root)
  * the genesis allocation table (starting balances for the account state)

The proof-of-work rules (mining, verify_pow, expected_difficulty, cumulative
work and fork choice) live in b3_pow.py.

The block nonce is called ``pow_nonce`` everywhere, never ``nonce``, so it
can never be confused with the account nonce carried by transactions.

Layer B only uses the Layer M boundaries sha256 / Merkle functions; no
curve arithmetic appears in this file.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Sequence

from crypto.math_utils import EMPTY_ROOT, merkle_root, sha256

# ---------------------------------------------------------------------------
# Protocol sizes and difficulty range                                        #
# ---------------------------------------------------------------------------

HASH_SIZE = 32
HEADER_SIZE = 92

INDEX_SIZE = 8
PREV_HASH_SIZE = 32
MERKLE_ROOT_SIZE = 32
TIMESTAMP_SIZE = 8
DIFFICULTY_SIZE = 4
POW_NONCE_SIZE = 8

UINT64_MAX = (1 << 64) - 1
UINT32_MAX = (1 << 32) - 1

# Difficulty is accepted only in this fixed range (spec: 1 to 255).
MIN_DIFFICULTY = 1
MAX_DIFFICULTY = 255

# The reference protocol keeps one constant difficulty.  It is the value the
# validator expects through b3_pow.expected_difficulty(height).  It is small
# enough for fast tests (about 2^8 = 256 hashes to mine a block) and large
# enough that a block declaring difficulty 1 is visibly rejected.
REFERENCE_DIFFICULTY = 8


# ---------------------------------------------------------------------------
# Block header                                                               #
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BlockHeader:
    """The 92-byte block header.

    Serialization enforces the *wire* ranges only (what fits in each field).
    The semantic difficulty range 1..255, the expected difficulty and the
    proof of work are checked by b3_pow / the validator, so deliberately bad
    headers can still be built and serialized in tests.
    """

    index: int
    prev_hash: bytes
    merkle_root: bytes
    timestamp: int
    difficulty: int
    pow_nonce: int

    def __post_init__(self) -> None:
        if not isinstance(self.index, int) or not (0 <= self.index <= UINT64_MAX):
            raise ValueError(f"index must fit in 8 unsigned bytes, got {self.index!r}")
        if not isinstance(self.timestamp, int) or not (0 <= self.timestamp <= UINT64_MAX):
            raise ValueError(
                f"timestamp must fit in 8 unsigned bytes, got {self.timestamp!r}"
            )
        if not isinstance(self.difficulty, int) or not (0 <= self.difficulty <= UINT32_MAX):
            raise ValueError(
                f"difficulty must fit in 4 unsigned bytes, got {self.difficulty!r}"
            )
        if not isinstance(self.pow_nonce, int) or not (0 <= self.pow_nonce <= UINT64_MAX):
            raise ValueError(
                f"pow_nonce must fit in 8 unsigned bytes, got {self.pow_nonce!r}"
            )
        for name in ("prev_hash", "merkle_root"):
            raw = getattr(self, name)
            if not isinstance(raw, (bytes, bytearray, memoryview)):
                raise TypeError(f"{name} must be bytes-like, got {type(raw).__name__}")
            value = bytes(raw)
            if len(value) != HASH_SIZE:
                raise ValueError(f"{name} must be {HASH_SIZE} bytes, got {len(value)}")
            object.__setattr__(self, name, value)


def serialize_header(header: BlockHeader) -> bytes:
    """Serialize ``header`` to exactly 92 bytes, all fields big endian."""
    if not isinstance(header, BlockHeader):
        raise TypeError("serialize_header expects a BlockHeader")
    return b"".join(
        (
            header.index.to_bytes(INDEX_SIZE, "big"),
            header.prev_hash,
            header.merkle_root,
            header.timestamp.to_bytes(TIMESTAMP_SIZE, "big"),
            header.difficulty.to_bytes(DIFFICULTY_SIZE, "big"),
            header.pow_nonce.to_bytes(POW_NONCE_SIZE, "big"),
        )
    )


def header_hash(header: BlockHeader) -> bytes:
    """SHA256 of the 92 serialized header bytes (one 32-byte digest)."""
    return sha256(serialize_header(header))


def header_from_bytes(data: bytes) -> BlockHeader:
    """Parse 92 header bytes back into a BlockHeader (exact inverse)."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("header data must be bytes-like")
    data = bytes(data)
    if len(data) != HEADER_SIZE:
        raise ValueError(f"header must be {HEADER_SIZE} bytes, got {len(data)}")
    offset = 0

    def take(size: int) -> bytes:
        nonlocal offset
        chunk = data[offset : offset + size]
        offset += size
        return chunk

    return BlockHeader(
        index=int.from_bytes(take(INDEX_SIZE), "big"),
        prev_hash=take(PREV_HASH_SIZE),
        merkle_root=take(MERKLE_ROOT_SIZE),
        timestamp=int.from_bytes(take(TIMESTAMP_SIZE), "big"),
        difficulty=int.from_bytes(take(DIFFICULTY_SIZE), "big"),
        pow_nonce=int.from_bytes(take(POW_NONCE_SIZE), "big"),
    )


# ---------------------------------------------------------------------------
# Transaction identifiers and Merkle root                                    #
# ---------------------------------------------------------------------------


def transaction_id(tx: Any) -> bytes:
    """Return the 32-byte tx_id of a transaction.

    Member 3's b1_transaction will expose ``tx_id`` either as a bytes
    property or as a method; raw 32-byte ids are also accepted so block tests
    do not depend on the transaction module being finished.
    """
    if isinstance(tx, (bytes, bytearray, memoryview)):
        tx_id = bytes(tx)
    elif isinstance(tx, dict) and "tx_id" in tx:
        tx_id = tx["tx_id"]
    elif hasattr(tx, "tx_id"):
        tx_id = tx.tx_id
        if callable(tx_id):
            tx_id = tx_id()
    else:
        raise TypeError(
            "transaction must expose a 32-byte tx_id (bytes, property or method)"
        )
    if callable(tx_id):
        tx_id = tx_id()
    if not isinstance(tx_id, (bytes, bytearray, memoryview)):
        raise TypeError("tx_id must be bytes-like")
    tx_id = bytes(tx_id)
    if len(tx_id) != HASH_SIZE:
        raise ValueError(f"tx_id must be {HASH_SIZE} bytes, got {len(tx_id)}")
    return tx_id


def compute_merkle_root(transactions: Iterable[Any]) -> bytes:
    """Merkle root of the transaction identifiers of a block.

    An empty transaction list gives the defined empty root sha256(b"").
    """
    ids = [transaction_id(tx) for tx in transactions]
    return merkle_root(ids)


# ---------------------------------------------------------------------------
# Block                                                                      #
# ---------------------------------------------------------------------------


@dataclass
class Block:
    """A block header together with its transactions."""

    header: BlockHeader
    transactions: Sequence[Any] = field(default_factory=list)

    @property
    def index(self) -> int:
        return self.header.index

    @property
    def prev_hash(self) -> bytes:
        return self.header.prev_hash

    @property
    def merkle_root(self) -> bytes:
        return self.header.merkle_root

    @property
    def timestamp(self) -> int:
        return self.header.timestamp

    @property
    def difficulty(self) -> int:
        return self.header.difficulty

    @property
    def pow_nonce(self) -> int:
        return self.header.pow_nonce

    @property
    def hash(self) -> bytes:
        return header_hash(self.header)

    def compute_merkle_root(self) -> bytes:
        """Merkle root recomputed from this block's transactions."""
        return compute_merkle_root(self.transactions)

    def header_bytes(self) -> bytes:
        return serialize_header(self.header)


def build_block(
    index: int,
    prev_hash: bytes,
    timestamp: int,
    difficulty: int,
    transactions: Iterable[Any] = (),
    pow_nonce: int = 0,
) -> Block:
    """Convenience constructor that fills merkle_root from the transactions.

    The header is left unmined (pow_nonce as given); mine it with
    b3_pow.mine_block.
    """
    txs = list(transactions)
    header = BlockHeader(
        index=index,
        prev_hash=bytes(prev_hash),
        merkle_root=compute_merkle_root(txs),
        timestamp=timestamp,
        difficulty=difficulty,
        pow_nonce=pow_nonce,
    )
    return Block(header, txs)


# ---------------------------------------------------------------------------
# Genesis block and genesis allocation table                                 #
# ---------------------------------------------------------------------------

# Fixed protocol constants for the genesis block.  Difficulty is the
# reference difficulty and the nonce was found by mining the genesis header
# at that difficulty, so even genesis passes verify_pow.
GENESIS_INDEX = 0
GENESIS_PREV_HASH = b"\x00" * HASH_SIZE
GENESIS_TIMESTAMP = 1_700_000_000
GENESIS_DIFFICULTY = REFERENCE_DIFFICULTY
GENESIS_POW_NONCE = 764

GENESIS_HEADER = BlockHeader(
    index=GENESIS_INDEX,
    prev_hash=GENESIS_PREV_HASH,
    merkle_root=EMPTY_ROOT,
    timestamp=GENESIS_TIMESTAMP,
    difficulty=GENESIS_DIFFICULTY,
    pow_nonce=GENESIS_POW_NONCE,
)
GENESIS_BLOCK = Block(GENESIS_HEADER, ())

# Deterministic demo keys behind the genesis accounts.  They are recorded so
# that later tasks (wallet helper, signed transactions, mixed-network tests)
# can spend from the funded genesis accounts; they must never be used on a
# real network.  Address = first 20 bytes of sha256(encoded public key).
GENESIS_DEMO_ECDSA_SECRETS = (
    0x1111111111111111111111111111111111111111111111111111111111111111,
    0x2222222222222222222222222222222222222222222222222222222222222222,
)
GENESIS_DEMO_EDDSA_SEEDS = (
    bytes.fromhex("33" * 32),
    bytes.fromhex("44" * 32),
)

# 20-byte addresses -> starting balances.  Seeded into the account state by
# Member 2 (b5_state) and used by the validator for the genesis state.
GENESIS_ALLOCATION: dict[bytes, int] = {
    # ECDSA account 1
    bytes.fromhex("5b6b92b37b765963ab61d52a3171a54da33778c1"): 1_000_000,
    # ECDSA account 2
    bytes.fromhex("4c98afd617dc61c12995e7cd96067f2c4c29fd97"): 1_000_000,
    # EdDSA account 1
    bytes.fromhex("6c8f8607dbe87077a62a2990ce07d94aaf749df7"): 1_000_000,
    # EdDSA account 2
    bytes.fromhex("b14705888f4a68391a09aa5968dd25d16c3bba7b"): 1_000_000,
}

TOTAL_GENESIS_SUPPLY = sum(GENESIS_ALLOCATION.values())
