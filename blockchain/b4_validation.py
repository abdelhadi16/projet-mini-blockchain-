"""
b4_validation.py -- Layer B, Member 4: chain validation and fork choice.

``validate_block(block, prev_block, state, ...)`` runs the nine ordered
checks of the specification on one block, cheapest first:

  1. HEIGHT      - index is exactly previous index + 1
  2. LINK        - prev_hash names the previous block's header hash
  3. DIFFICULTY  - difficulty is in 1..255 and equals the protocol value
  4. POW         - the header hash is below the difficulty target
  5. MERKLE      - the header merkle_root matches the transactions' tx ids
  6. TIME        - timestamp is strictly after the previous block and not
                   more than MAX_FUTURE_DRIFT seconds ahead of ``now``
  7. STATE RULES - per transaction, cheap structural stateless rules, then
                   funds (FUNDS), then account nonce (NONCE)
  8. SIGNATURE   - per transaction ECDSA/EdDSA verification, run only
                   after every cheap check for the whole block passed
  9. COMMIT      - the updated working State is returned

Every check raises a typed ``ValidationError`` subclass with a ``.code``:
HEIGHT, LINK, DIFFICULTY, POW, MERKLE, TIME, FUNDS, NONCE or SIGNATURE.
Two auxiliary codes cover malformed input outside those nine protocol
checks: STATELESS (bad transaction layout/chain id/amount) and GENESIS
(chain does not start with the protocol genesis block).

State atomicity: ``validate_block`` only ever mutates an internal
``state.copy()``.  If any check fails, the caller's state is untouched.
``validate_chain`` replays a chain starting at the protocol genesis block
on a working copy and returns the final state only when every block passes.

``select_best_chain`` wraps b3_pow.choose_best_chain and picks the valid
candidate chain with the greatest cumulative work.
"""

from __future__ import annotations

import time
from typing import Any, Iterable, Sequence

from blockchain.b1_transaction import (
    InvalidTransactionError,
    check_stateless_fields,
    verify_transaction,
)
from blockchain.b2_block import (
    GENESIS_HEADER,
    Block,
    BlockHeader,
    header_hash,
)
from blockchain.b3_pow import (
    PowError,
    choose_best_chain as _choose_best_chain,
    require_expected_difficulty,
    verify_pow,
)
from blockchain.b5_state import (
    InsufficientFundsError,
    InvalidNonceError,
    State,
    genesis_state,
)

# A block timestamp may be at most this many seconds ahead of the
# validator's clock; it must still be strictly greater than its parent's.
MAX_FUTURE_DRIFT = 120


# ---------------------------------------------------------------------------
# Typed error codes (one class per check)                                    #
# ---------------------------------------------------------------------------


class ValidationError(ValueError):
    """Base class for block/chain validation failures."""

    code = "VALIDATION"

    @property
    def error_code(self) -> str:
        """Alias for ``code`` for callers that prefer an explicit name."""
        return self.code


class HeightError(ValidationError):
    code = "HEIGHT"


class LinkError(ValidationError):
    code = "LINK"


class DifficultyError(ValidationError):
    code = "DIFFICULTY"


class ProofOfWorkError(ValidationError):
    code = "POW"


class MerkleRootError(ValidationError):
    code = "MERKLE"


class TimestampError(ValidationError):
    code = "TIME"


class FundsError(ValidationError):
    code = "FUNDS"


class NonceError(ValidationError):
    code = "NONCE"


class SignatureError(ValidationError):
    code = "SIGNATURE"


class StatelessError(ValidationError):
    """Auxiliary code: malformed transaction fields in a block."""

    code = "STATELESS"


class GenesisError(ValidationError):
    """Auxiliary code: a chain does not start with the genesis block."""

    code = "GENESIS"


# The nine protocol error codes required by the specification, in check order.
ERROR_CODES = (
    "HEIGHT",
    "LINK",
    "DIFFICULTY",
    "POW",
    "MERKLE",
    "TIME",
    "FUNDS",
    "NONCE",
    "SIGNATURE",
)

ERROR_CLASSES = {
    "HEIGHT": HeightError,
    "LINK": LinkError,
    "DIFFICULTY": DifficultyError,
    "POW": ProofOfWorkError,
    "MERKLE": MerkleRootError,
    "TIME": TimestampError,
    "FUNDS": FundsError,
    "NONCE": NonceError,
    "SIGNATURE": SignatureError,
    "STATELESS": StatelessError,
    "GENESIS": GenesisError,
}


# ---------------------------------------------------------------------------
# Previous-block helpers                                                      #
# ---------------------------------------------------------------------------


def _previous_block_fields(prev: Any) -> tuple[int, bytes, int]:
    if isinstance(prev, Block):
        return prev.index, prev.hash, prev.timestamp
    if isinstance(prev, BlockHeader):
        return prev.index, header_hash(prev), prev.timestamp
    raise TypeError("previous block must be a Block or a BlockHeader")


# ---------------------------------------------------------------------------
# Block validation                                                            #
# ---------------------------------------------------------------------------


def validate_block(
    block: Block,
    prev_block: Block | BlockHeader,
    state: State,
    *,
    now: int | None = None,
    max_future_drift: int = MAX_FUTURE_DRIFT,
) -> State:
    """Validate one block against ``prev_block`` and return the new state.

    The input ``state`` is never modified.  On success the returned State
    is the post-block state; on any failure a typed ``ValidationError``
    (with ``.code``) is raised and the input state is still untouched.
    """
    if not isinstance(block, Block):
        raise TypeError("block must be a Block")
    if not isinstance(state, State):
        raise TypeError("state must be a b5_state.State")

    prev_index, prev_hash, prev_timestamp = _previous_block_fields(prev_block)

    # 1. HEIGHT -----------------------------------------------------------
    if block.index != prev_index + 1:
        raise HeightError(
            f"block height {block.index}, expected {prev_index + 1}"
        )

    # 2. LINK -------------------------------------------------------------
    if block.prev_hash != prev_hash:
        raise LinkError(
            f"block {block.index} prev_hash {block.prev_hash.hex()} "
            f"does not link to {prev_hash.hex()}"
        )

    # 3. DIFFICULTY -------------------------------------------------------
    try:
        require_expected_difficulty(block.header)
    except PowError as error:
        raise DifficultyError(f"block {block.index}: {error}") from error

    # 4. POW --------------------------------------------------------------
    if not verify_pow(block.header):
        raise ProofOfWorkError(
            f"block {block.index} header hash does not meet "
            f"difficulty {block.difficulty}"
        )

    # 5. MERKLE -----------------------------------------------------------
    try:
        computed_root = block.compute_merkle_root()
    except Exception as error:  # malformed tx id etc.
        raise MerkleRootError(
            f"block {block.index} transactions have no computable tx ids: {error}"
        ) from error
    if computed_root != block.merkle_root:
        raise MerkleRootError(
            f"block {block.index} merkle root {block.merkle_root.hex()} "
            f"does not match transactions ({computed_root.hex()})"
        )

    # 6. TIME -------------------------------------------------------------
    current_time = int(time.time()) if now is None else int(now)
    if block.timestamp <= prev_timestamp:
        raise TimestampError(
            f"block {block.index} timestamp {block.timestamp} is not "
            f"after previous timestamp {prev_timestamp}"
        )
    if block.timestamp > current_time + max_future_drift:
        raise TimestampError(
            f"block {block.index} timestamp {block.timestamp} is more than "
            f"{max_future_drift}s ahead of now ({current_time})"
        )

    # 7. TRANSACTION STATELESS RULES + FUNDS + NONCE ----------------------
    # Work on a private copy: a failure here (or later) leaves the
    # committed state untouched.
    working = state.copy()
    for position, tx in enumerate(block.transactions):
        try:
            check_stateless_fields(tx)
        except InvalidTransactionError as error:
            raise StatelessError(
                f"block {block.index} transaction {position}: {error}"
            ) from error
        except Exception as error:
            raise StatelessError(
                f"block {block.index} transaction {position} is malformed: {error}"
            ) from error
        try:
            working.apply(tx)
        except InsufficientFundsError as error:
            raise FundsError(
                f"block {block.index} transaction {position}: {error}"
            ) from error
        except InvalidNonceError as error:
            raise NonceError(
                f"block {block.index} transaction {position}: {error}"
            ) from error
        except Exception as error:
            raise StatelessError(
                f"block {block.index} transaction {position} cannot be "
                f"applied: {error}"
            ) from error

    # 8. SIGNATURE VERIFICATION (most expensive, always last) ------------
    for position, tx in enumerate(block.transactions):
        try:
            valid = verify_transaction(tx)
        except Exception:
            valid = False
        if not valid:
            raise SignatureError(
                f"block {block.index} transaction {position}: invalid signature"
            )

    # 9. COMMIT: return the updated working state -------------------------
    return working


# ---------------------------------------------------------------------------
# Chain validation and fork choice                                            #
# ---------------------------------------------------------------------------


def validate_chain(
    chain: Sequence[Block],
    initial_state: State | None = None,
    *,
    now: int | None = None,
    max_future_drift: int = MAX_FUTURE_DRIFT,
) -> State:
    """Replay ``chain`` from the genesis block on a working state.

    ``chain[0]`` must be the protocol genesis block; every later block is
    validated with ``validate_block``.  The returned State is the state
    after the last block.  If any check fails, the corresponding typed
    ValidationError is raised and neither ``initial_state`` nor the
    validator's committed state changes.
    """
    blocks = list(chain)
    if not blocks:
        raise GenesisError("chain is empty")
    genesis = blocks[0]
    if not isinstance(genesis, Block):
        raise GenesisError("first chain element must be a Block")
    if genesis.header != GENESIS_HEADER or list(genesis.transactions):
        raise GenesisError(
            "chain does not start with the protocol genesis block"
        )

    working = (
        genesis_state().copy()
        if initial_state is None
        else initial_state.copy()
    )
    current_time = int(time.time()) if now is None else int(now)
    prev_block: Block = genesis
    for position, block in enumerate(blocks[1:], start=1):
        if not isinstance(block, Block):
            raise ValidationError(f"chain element {position} is not a Block")
        working = validate_block(
            block,
            prev_block,
            working,
            now=current_time,
            max_future_drift=max_future_drift,
        )
        prev_block = block
    return working


def validate_chain_result(
    chain: Sequence[Block],
    initial_state: State | None = None,
    *,
    now: int | None = None,
    max_future_drift: int = MAX_FUTURE_DRIFT,
) -> tuple[bool, ValidationError | None]:
    """Return ``(True, None)`` for a valid chain, else ``(False, error)``."""
    try:
        validate_chain(
            chain,
            initial_state,
            now=now,
            max_future_drift=max_future_drift,
        )
    except ValidationError as error:
        return False, error
    return True, None


def is_valid_chain(
    chain: Sequence[Block],
    initial_state: State | None = None,
    *,
    now: int | None = None,
    max_future_drift: int = MAX_FUTURE_DRIFT,
) -> bool:
    """Boolean wrapper around ``validate_chain``."""
    ok, _ = validate_chain_result(
        chain,
        initial_state,
        now=now,
        max_future_drift=max_future_drift,
    )
    return ok


def select_best_chain(
    chains: Iterable[Sequence[Block]],
    initial_state: State | None = None,
    *,
    now: int | None = None,
    max_future_drift: int = MAX_FUTURE_DRIFT,
) -> list[Block]:
    """Pick the valid candidate chain with the greatest cumulative work.

    Invalid candidates are discarded by ``validate_chain``; among valid
    candidates b3_pow.choose_best_chain compares cumulative work
    (sum of 2^difficulty) and resolves ties in favour of the first chain.
    """

    def valid(candidate: Sequence[Block]) -> bool:
        return is_valid_chain(
            candidate,
            initial_state,
            now=now,
            max_future_drift=max_future_drift,
        )

    return _choose_best_chain(chains, is_valid=valid)


__all__ = [
    "DifficultyError",
    "ERROR_CLASSES",
    "ERROR_CODES",
    "FundsError",
    "GenesisError",
    "HeightError",
    "LinkError",
    "MAX_FUTURE_DRIFT",
    "MerkleRootError",
    "NonceError",
    "ProofOfWorkError",
    "SignatureError",
    "StatelessError",
    "TimestampError",
    "ValidationError",
    "is_valid_chain",
    "select_best_chain",
    "validate_block",
    "validate_chain",
    "validate_chain_result",
]
