"""
b3_pow.py -- Layer B, Member 1 (Elhadi): proof of work, cumulative work and
fork choice.

Specification implemented here (B3):

  * difficulty accepted only in the fixed range 1..255, with
    expected_difficulty(height) giving the protocol value (a constant in this
    reference version)
  * verify_pow: one hash compared with the target 2^(256 - difficulty)
  * mine: increment pow_nonce until the hash is below the target; when the
    64-bit pow_nonce space is exhausted, raise the timestamp and restart
  * cumulative work = sum of 2^difficulty over the blocks
  * choose_best_chain: pick the valid candidate chain with the most work

Mining is deterministic given the header: the first pow_nonce (then the
first timestamp) that satisfies the target is returned.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Callable, Iterable, Sequence

from b2_block import (
    MAX_DIFFICULTY,
    MIN_DIFFICULTY,
    REFERENCE_DIFFICULTY,
    UINT64_MAX,
    Block,
    BlockHeader,
    header_hash,
)

# ---------------------------------------------------------------------------
# Difficulty rules                                                           #
# ---------------------------------------------------------------------------

# Highest value of pow_nonce; module-level so a test can patch it to a small
# number and exercise the "nonce space exhausted -> bump timestamp" branch
# without looping 2^64 times.  Production value is the full 64-bit maximum.
MAX_POW_NONCE = UINT64_MAX


class PowError(ValueError):
    """Base class for proof-of-work rule violations."""


class InvalidDifficultyError(PowError):
    """Difficulty is outside the accepted range 1..255."""


class DifficultyMismatchError(PowError):
    """Difficulty is in range but is not the protocol's expected value."""


def validate_difficulty(difficulty: int) -> None:
    """Raise InvalidDifficultyError unless 1 <= difficulty <= 255."""
    if not isinstance(difficulty, int) or isinstance(difficulty, bool):
        raise InvalidDifficultyError(f"difficulty must be an int, got {difficulty!r}")
    if not (MIN_DIFFICULTY <= difficulty <= MAX_DIFFICULTY):
        raise InvalidDifficultyError(
            f"difficulty must be in {MIN_DIFFICULTY}..{MAX_DIFFICULTY}, got {difficulty}"
        )


def is_valid_difficulty(difficulty: int) -> bool:
    try:
        validate_difficulty(difficulty)
    except InvalidDifficultyError:
        return False
    return True


def expected_difficulty(height: int) -> int:
    """Protocol difficulty for the block at ``height``.

    The reference version keeps it constant: every block must declare
    REFERENCE_DIFFICULTY.  The validator compares the block's self-declared
    difficulty against this value, so a miner cannot simply pick an easy
    difficulty for itself.
    """
    return REFERENCE_DIFFICULTY


def require_expected_difficulty(header: BlockHeader) -> None:
    """Raise unless the header's difficulty matches the protocol value.

    A difficulty outside 1..255 raises InvalidDifficultyError; a valid but
    easier (or harder) self-declared value raises DifficultyMismatchError.
    """
    validate_difficulty(header.difficulty)
    expected = expected_difficulty(header.index)
    if header.difficulty != expected:
        raise DifficultyMismatchError(
            f"block {header.index} declares difficulty {header.difficulty}, "
            f"protocol expects {expected}"
        )


# ---------------------------------------------------------------------------
# Proof of work                                                              #
# ---------------------------------------------------------------------------


def pow_target(difficulty: int) -> int:
    """Integer target: a header hash is valid when read as int < target.

    target = 2^(256 - difficulty), so each hash succeeds with probability
    2^(-difficulty) and about 2^difficulty hashes are needed on average.
    """
    validate_difficulty(difficulty)
    return 1 << (256 - difficulty)


def verify_pow(header: BlockHeader) -> bool:
    """Single-hash proof-of-work check for one header."""
    if not isinstance(header, BlockHeader):
        raise TypeError("verify_pow expects a BlockHeader")
    target = pow_target(header.difficulty)
    return int.from_bytes(header_hash(header), "big") < target


def mine(header: BlockHeader) -> BlockHeader:
    """Return a copy of ``header`` whose hash satisfies its difficulty.

    pow_nonce is incremented from its current value.  If the whole nonce
    range up to MAX_POW_NONCE is exhausted, timestamp is raised by one and
    the search restarts at pow_nonce = 0.
    """
    if not isinstance(header, BlockHeader):
        raise TypeError("mine expects a BlockHeader")
    validate_difficulty(header.difficulty)

    timestamp = header.timestamp
    nonce_start = header.pow_nonce
    while True:
        for nonce in range(nonce_start, MAX_POW_NONCE + 1):
            candidate = replace(header, timestamp=timestamp, pow_nonce=nonce)
            if verify_pow(candidate):
                return candidate
        # 64-bit pow_nonce space exhausted for this timestamp.
        if timestamp >= UINT64_MAX:
            raise OverflowError("timestamp reached 2^64 - 1 while mining")
        timestamp += 1
        nonce_start = 0


def mine_block(block: Block) -> Block:
    """Mine the block header and return a new Block with the same txs."""
    return Block(mine(block.header), list(block.transactions))


# ---------------------------------------------------------------------------
# Cumulative work and fork choice                                            #
# ---------------------------------------------------------------------------


def _as_header(block_or_header: Block | BlockHeader) -> BlockHeader:
    if isinstance(block_or_header, Block):
        return block_or_header.header
    if isinstance(block_or_header, BlockHeader):
        return block_or_header
    raise TypeError("expected a Block or a BlockHeader")


def block_work(block_or_header: Block | BlockHeader) -> int:
    """Work of one block: 2^difficulty."""
    header = _as_header(block_or_header)
    return 1 << header.difficulty


def cumulative_work(chain: Iterable[Block | BlockHeader]) -> int:
    """Total work of a chain: sum of 2^difficulty over its blocks."""
    return sum(block_work(item) for item in chain)


def choose_best_chain(
    chains: Iterable[Sequence[Block]],
    is_valid: Callable[[Sequence[Block]], bool] | None = None,
) -> list[Block]:
    """Pick the valid candidate chain with the greatest cumulative work.

    ``is_valid`` is an optional predicate (for example a wrapper around
    Member 4's validate_chain) used to discard invalid candidates.  Ties are
    resolved in favour of the first candidate seen.  Returns a new list.
    """
    best: list[Block] | None = None
    best_work = -1
    for chain in chains:
        candidate = list(chain)
        if not candidate:
            continue
        if is_valid is not None and not is_valid(candidate):
            continue
        work = cumulative_work(candidate)
        if work > best_work:
            best = candidate
            best_work = work
    if best is None:
        raise ValueError("no valid candidate chain")
    return best
