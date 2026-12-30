"""
b5_state.py -- Layer B, Member 2: account state and replay protection.

Specification implemented here (B5):

  * ``State`` holds two maps keyed by 20-byte addresses:
        balances       : address -> current balance   (missing key reads 0)
        account_nonce  : address -> last accepted nonce (missing key reads 0)
  * The next valid transaction from an account carries nonce
    ``account_nonce[address] + 1`` (so the first transaction of a fresh
    account uses nonce 1).
  * ``check(tx)`` validates funds first, then the account nonce.
  * ``apply(tx)`` calls ``check(tx)``, debits the sender, credits the
    recipient and stores the transaction nonce.  It is correct for a
    transfer to oneself (the net balance is unchanged, the nonce advances).
  * ``copy()`` returns an independent working copy so the validator can
    roll back a failed block without touching the committed state.
  * ``genesis_state()`` / ``State.from_genesis()`` seed the state from the
    genesis allocation table (b2_block.GENESIS_ALLOCATION).

Error codes follow the validator's vocabulary: ``FUNDS`` for an overspend
and ``NONCE`` for a gap, duplicate, old or otherwise invalid nonce.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Mapping

from blockchain.b1_transaction import ADDRESS_SIZE
from blockchain.b2_block import GENESIS_ALLOCATION, TOTAL_GENESIS_SUPPLY


class StateError(ValueError):
    """Base class for account-state rule violations."""

    code = "STATE"


class InsufficientFundsError(StateError):
    """The sender balance is smaller than the transaction amount."""

    code = "FUNDS"


class InvalidNonceError(StateError):
    """The transaction nonce is not the account's next valid nonce."""

    code = "NONCE"


def _check_address(address: Any) -> bytes:
    if not isinstance(address, (bytes, bytearray, memoryview)):
        raise TypeError("address must be bytes-like")
    address = bytes(address)
    if len(address) != ADDRESS_SIZE:
        raise ValueError(f"address must be {ADDRESS_SIZE} bytes, got {len(address)}")
    return address


class State:
    """Account balances and last accepted account nonces."""

    def __init__(self, allocation: Mapping[bytes, int] | None = None) -> None:
        # defaultdict(int): a missing key reads as zero, as the spec requires.
        self.balances: defaultdict[bytes, int] = defaultdict(int)
        self.account_nonce: defaultdict[bytes, int] = defaultdict(int)
        if allocation is not None:
            for address, amount in allocation.items():
                key = _check_address(address)
                if type(amount) is not int or amount < 0:
                    raise ValueError(
                        f"allocation amount must be a non-negative int, got {amount!r}"
                    )
                self.balances[key] = self.balances.get(key, 0) + amount

    @classmethod
    def from_genesis(cls) -> "State":
        """Seed a state from the protocol genesis allocation table."""
        return cls(GENESIS_ALLOCATION)

    # ------------------------------------------------------------------
    # Read-only helpers (missing keys read as zero)
    # ------------------------------------------------------------------

    def balance(self, address: bytes) -> int:
        return self.balances.get(_check_address(address), 0)

    def nonce(self, address: bytes) -> int:
        return self.account_nonce.get(_check_address(address), 0)

    def next_nonce(self, address: bytes) -> int:
        return self.nonce(address) + 1

    def total_supply(self) -> int:
        return sum(self.balances.values())

    # ------------------------------------------------------------------
    # State transition rules
    # ------------------------------------------------------------------

    def check(self, tx: Any) -> None:
        """Validate ``tx`` against this state: funds first, then nonce.

        Raises ``InsufficientFundsError`` (code ``FUNDS``) or
        ``InvalidNonceError`` (code ``NONCE``).  Never mutates the state.
        """
        sender = _check_address(tx.sender)
        recipient = _check_address(tx.recipient)
        if type(tx.amount) is not int or tx.amount <= 0:
            raise InsufficientFundsError(
                f"amount must be a positive integer, got {tx.amount!r}"
            )
        balance = self.balances.get(sender, 0)
        if tx.amount > balance:
            raise InsufficientFundsError(
                f"sender {sender.hex()} has balance {balance}, "
                f"cannot spend {tx.amount}"
            )
        expected = self.account_nonce.get(sender, 0) + 1
        if tx.nonce != expected:
            raise InvalidNonceError(
                f"account {sender.hex()} last nonce "
                f"{expected - 1}, expected {expected}, got {tx.nonce}"
            )
        # Recipient must still be a valid 20-byte address key.
        _ = recipient

    def apply(self, tx: Any) -> None:
        """Apply ``tx`` if ``check(tx)`` passes; atomic on failure."""
        self.check(tx)
        sender = tx.sender
        recipient = tx.recipient
        # Debit, then credit.  When sender == recipient the two operations
        # cancel and the balance is unchanged while the nonce advances.
        self.balances[sender] = self.balances.get(sender, 0) - tx.amount
        self.balances[recipient] = self.balances.get(recipient, 0) + tx.amount
        self.account_nonce[sender] = tx.nonce

    def copy(self) -> "State":
        """Return an independent working copy (for rollback on failure)."""
        clone = State()
        clone.balances = defaultdict(int, self.balances)
        clone.account_nonce = defaultdict(int, self.account_nonce)
        return clone

    # ------------------------------------------------------------------
    # Comparison / display
    # ------------------------------------------------------------------

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, State):
            return NotImplemented
        return (
            self.balances == other.balances
            and self.account_nonce == other.account_nonce
        )

    def __repr__(self) -> str:
        return (
            f"State(accounts={len(self.balances)}, "
            f"total_supply={self.total_supply()})"
        )


def genesis_state() -> State:
    """Canonical initial state seeded from GENESIS_ALLOCATION."""
    return State.from_genesis()


__all__ = [
    "InsufficientFundsError",
    "InvalidNonceError",
    "State",
    "StateError",
    "TOTAL_GENESIS_SUPPLY",
    "genesis_state",
]
