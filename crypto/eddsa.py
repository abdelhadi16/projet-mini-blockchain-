from __future__ import annotations

import os
from typing import NamedTuple

from crypto.ed25519 import (
    BASE,
    ELL,
    InvalidPointError,
    decode_point,
    encode_point,
    int_from_le_bytes,
    int_to_le_bytes,
)
from math_operations import Field
from math_utils import sha512

SEED_SIZE = 32
PUBLIC_KEY_SIZE = 32
SIGNATURE_SIZE = 64

SCALARS = Field(ELL)


class ExpandedKey(NamedTuple):


    scalar: int
    prefix: bytes
    public: bytes

    # Keep the secret scalar and prefix out of logs and tracebacks.
    def __repr__(self) -> str:
        return f"ExpandedKey(public={self.public.hex()})"


def generate_seed() -> bytes:

    return os.urandom(SEED_SIZE)


def clamp(data: bytes) -> int:
    if len(data) != 32:
        raise ValueError(f"clamp needs 32 bytes, got {len(data)}")
    raw = bytearray(data)
    raw[0] &= 0b1111_1000
    raw[31] &= 0b0111_1111
    raw[31] |= 0b0100_0000
    return int_from_le_bytes(raw)


def expand_seed(seed: bytes) -> ExpandedKey:
    if len(seed) != SEED_SIZE:
        raise ValueError(f"seed must be {SEED_SIZE} bytes, got {len(seed)}")
    digest = sha512(seed)
    scalar = clamp(digest[:32])
    return ExpandedKey(scalar, digest[32:], encode_point(scalar * BASE))


def public_key(seed: bytes) -> bytes:
    return expand_seed(seed).public


def derive_nonce(prefix: bytes, message: bytes) -> int:
    return _hash_to_scalar(prefix, message)


def challenge(r_bytes: bytes, public: bytes, message: bytes) -> int:
    return _hash_to_scalar(r_bytes, public, message)


def sign(seed: bytes, message: bytes) -> bytes:

    key = expand_seed(seed)
    return _sign_with_nonce(key, message, derive_nonce(key.prefix, message))


def _sign_with_nonce(key: ExpandedKey, message: bytes, r: int) -> bytes:

    r_bytes = encode_point(r * BASE)
    k = challenge(r_bytes, key.public, message)
    s = SCALARS.add(r, SCALARS.mul(k, key.scalar))
    return r_bytes + int_to_le_bytes(s, 32)


def verify(public: bytes, message: bytes, signature: bytes) -> bool:

    if len(signature) != SIGNATURE_SIZE:
        return False
    r_bytes, s = signature[:32], int_from_le_bytes(signature[32:])
    if s >= ELL:
        return False
    try:
        a = decode_point(public)
    except InvalidPointError:
        return False
    if a.is_small_order():
        return False
    k = challenge(r_bytes, public, message)

    return encode_point(s * BASE + k * -a) == r_bytes


def _hash_to_scalar(*parts: bytes) -> int:
    return int_from_le_bytes(sha512(b"".join(parts))) % ELL