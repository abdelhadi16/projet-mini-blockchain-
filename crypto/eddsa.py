from __future__ import annotations

import os
from typing import NamedTuple

from crypto.m3_curves import B_ED25519, ED25519, F_L_ED25519, L_ED25519, PointDecodingError
from crypto.math_utils import sha512

SEED_SIZE = 32
PUBLIC_KEY_SIZE = 32
SIGNATURE_SIZE = 64


class ExpandedKey(NamedTuple):


    scalar: int
    prefix: bytes
    public: bytes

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
    return int.from_bytes(raw, "little")


def expand_seed(seed: bytes) -> ExpandedKey:
    if len(seed) != SEED_SIZE:
        raise ValueError(f"seed must be {SEED_SIZE} bytes, got {len(seed)}")
    digest = sha512(seed)
    scalar = clamp(digest[:32])
    return ExpandedKey(scalar, digest[32:], ED25519.encode_point(ED25519.mul(scalar, B_ED25519)))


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

    r_bytes = ED25519.encode_point(ED25519.mul(r, B_ED25519))
    k = challenge(r_bytes, key.public, message)
    s = F_L_ED25519.add(r, F_L_ED25519.mul(k, key.scalar))
    return r_bytes + s.to_bytes(32, "little")


def verify(public: bytes, message: bytes, signature: bytes) -> bool:

    if len(signature) != SIGNATURE_SIZE:
        return False
    r_bytes, s = signature[:32], int.from_bytes(signature[32:], "little")
    if s >= L_ED25519:
        return False
    try:
        a = ED25519.decode_point(public)
    except PointDecodingError:
        return False
    k = challenge(r_bytes, public, message)

    r = ED25519.add(ED25519.mul(s, B_ED25519), ED25519.mul(k, ED25519.neg(a)))
    return ED25519.encode_point(r) == r_bytes


def _hash_to_scalar(*parts: bytes) -> int:
    return int.from_bytes(sha512(b"".join(parts)), "little") % L_ED25519
