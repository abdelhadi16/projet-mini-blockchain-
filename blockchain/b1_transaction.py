from __future__ import annotations

from dataclasses import dataclass, field, replace

from crypto.signature_schemes import UnsupportedSchemeError, get_scheme
from crypto.math_utils import sha256

CHAIN_ID = 1
ADDRESS_SIZE = 20
PAYLOAD_SIZE = 61


class InvalidTransactionError(ValueError):
    pass


def address_from_public_key(public_key: bytes) -> bytes:
    return sha256(public_key)[:ADDRESS_SIZE]


def _check_uint(name: str, value: int, size: int) -> None:
    if type(value) is not int or not 0 <= value < 2 ** (8 * size):
        raise ValueError(f"{name} must fit in {size} unsigned bytes")


@dataclass(frozen=True)
class Transaction:
    chain_id: int
    scheme: int
    nonce: int
    public_key: bytes
    recipient: bytes
    amount: int
    signature: bytes = b""

    def __post_init__(self) -> None:
        _check_uint("chain_id", self.chain_id, 4)
        _check_uint("scheme", self.scheme, 1)
        _check_uint("nonce", self.nonce, 8)
        _check_uint("amount", self.amount, 8)
        for value in (self.public_key, self.recipient, self.signature):
            if not isinstance(value, bytes):
                raise TypeError("public_key, recipient and signature must be bytes")
        if len(self.recipient) != ADDRESS_SIZE:
            raise ValueError(f"recipient must be {ADDRESS_SIZE} bytes")

    @property
    def sender(self) -> bytes:
        return address_from_public_key(self.public_key)

    def payload(self) -> bytes:
        return (
            self.chain_id.to_bytes(4, "big")
            + self.scheme.to_bytes(1, "big")
            + self.nonce.to_bytes(8, "big")
            + self.sender
            + self.recipient
            + self.amount.to_bytes(8, "big")
        )

    @property
    def tx_id(self) -> bytes:
        if not self.signature:
            raise ValueError("an unsigned transaction has no tx_id")
        return sha256(self.payload() + self.public_key + self.signature)


def sign_transaction(tx: Transaction, secret: bytes) -> Transaction:
    scheme = get_scheme(tx.scheme)
    if scheme.public_key(secret) != tx.public_key:
        raise ValueError("the private key does not match the public key")
    return replace(tx, signature=scheme.sign(secret, tx.payload()))


def verify_transaction(tx: Transaction) -> bool:
    return get_scheme(tx.scheme).verify(tx.public_key, tx.payload(), tx.signature)


def check_stateless_fields(tx: Transaction, chain_id: int = CHAIN_ID) -> None:
    """Cheap, signature-free stateless rules for a transaction.

    Used by the validator to run every cheap check (including the account
    state rules) before paying for signature verification, and by
    ``check_stateless`` as its first phase.
    """
    if tx.chain_id != chain_id:
        raise InvalidTransactionError(f"chain_id {tx.chain_id}, expected {chain_id}")
    try:
        scheme = get_scheme(tx.scheme)
    except UnsupportedSchemeError as error:
        raise InvalidTransactionError(str(error)) from error
    if len(tx.public_key) != scheme.public_key_size:
        raise InvalidTransactionError("wrong public key size")
    if len(tx.signature) != scheme.signature_size:
        raise InvalidTransactionError("wrong signature size")
    if tx.amount == 0:
        raise InvalidTransactionError("amount must be positive")


def check_stateless(tx: Transaction, chain_id: int = CHAIN_ID) -> None:
    check_stateless_fields(tx, chain_id)
    if not verify_transaction(tx):
        raise InvalidTransactionError("invalid signature")


@dataclass(frozen=True)
class Wallet:
    scheme: int
    secret: bytes = field(repr=False)

    @classmethod
    def create(cls, scheme: int) -> Wallet:
        return cls(scheme, get_scheme(scheme).generate_secret())

    @property
    def public_key(self) -> bytes:
        return get_scheme(self.scheme).public_key(self.secret)

    @property
    def address(self) -> bytes:
        return address_from_public_key(self.public_key)

    def transfer(self, recipient: bytes, amount: int, nonce: int, chain_id: int = CHAIN_ID) -> Transaction:
        tx = Transaction(chain_id, self.scheme, nonce, self.public_key, recipient, amount)
        return sign_transaction(tx, self.secret)
