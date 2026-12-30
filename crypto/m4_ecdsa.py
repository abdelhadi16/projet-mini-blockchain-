"""
m4_ecdsa.py -- Layer M, Member 3 (Neila): ECDSA over secp256k1.

Specification implemented here (MATH TASK 3):

  * key generation: private scalar d in [1, n-1] from the operating system
    random source (``secrets``), public key Q = d*G as a 33-byte compressed
    SEC1 point (strictly validated whenever it is used),
  * deterministic RFC 6979 nonces with HMAC-SHA256 (same key + message always
    gives the same signature),
  * signing: e = SHA256(message) mod n, r = x(k*G) mod n,
    s = k^-1 * (e + r*d) mod n, low-s enforced, output r || s as 64 bytes
    (two 32-byte big-endian integers),
  * verification: reject r or s outside [1, n-1], reject high s (s > n/2),
    reject an invalid public key or the point at infinity, accept exactly
    when x(u1*G + u2*Q) mod n == r.

All scalar arithmetic uses ``F_N_SECP256K1`` (modulo the curve order n) and
all point arithmetic uses ``SECP256K1`` from m3_curves.py.  The base field
modulus p is never used for a scalar quantity.

The two attack demonstrations (reused nonce and related nonces) and the
malleability demo live in attacks/ecdsa_attacks.py.  The old ecdsa.py module is
kept only as a thin re-export of this file.
"""

from __future__ import annotations

import secrets
from collections.abc import Iterator

from crypto.math_utils import hmac_sha256, sha256
from crypto.m3_curves import (
    F_N_SECP256K1,
    G_SECP256K1,
    N_SECP256K1,
    P_SECP256K1,
    SECP256K1,
    WeierstrassPoint,
)

# ---------------------------------------------------------------------------
# Public constants                                                           #
# ---------------------------------------------------------------------------

CURVE = SECP256K1
G = G_SECP256K1
N = N_SECP256K1
P = P_SECP256K1

HASH_NAME = "SHA-256"
SCALAR_SIZE = 32          # bytes in r, s, and the private scalar
PRIVATE_KEY_SIZE = SCALAR_SIZE
PUBLIC_KEY_SIZE = 33      # compressed SEC1 point: 1 prefix byte + 32-byte x
SIGNATURE_SIZE = 64       # r || s, 32 bytes each

# RFC 6979 sizes for secp256k1 with SHA-256: qlen = hlen = rlen = 256 bits.
QLEN = 256
HLEN = 32
RLEN = 32
_V_LEN = HLEN

# Low-s bound: s is canonical when 1 <= s <= floor(n/2).
_LOW_S_MAX = N // 2

# All ECDSA scalar arithmetic uses F_n (modulo the curve order n), never
# the base field F_p modulo p.
_SCALAR_FIELD = F_N_SECP256K1


# ---------------------------------------------------------------------------
# Errors                                                                     #
# ---------------------------------------------------------------------------


class ECDSAError(ValueError):
    """Base class for ECDSA errors raised by this module."""


class InvalidPrivateKeyError(ECDSAError):
    """The private scalar is not an integer in [1, n-1]."""


class InvalidNonceError(ECDSAError):
    """An explicit nonce is outside [1, n-1] or yields r = 0 / s = 0."""


class InvalidSignatureError(ECDSAError):
    """A signature is not a well-formed 64-byte canonical (r, s) pair."""


# ---------------------------------------------------------------------------
# Small helpers                                                              #
# ---------------------------------------------------------------------------


def _as_bytes(value: object, name: str) -> bytes:
    """Return ``value`` as immutable bytes or raise a clear TypeError."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise TypeError(f"{name} must be bytes-like, got {type(value).__name__}")


def validate_private_key(private_key: int) -> int:
    """Validate the private scalar d: an int with 1 <= d <= n-1."""
    if isinstance(private_key, bool) or not isinstance(private_key, int):
        raise InvalidPrivateKeyError(
            f"private key must be an int, got {type(private_key).__name__}"
        )
    if not 1 <= private_key < N:
        raise InvalidPrivateKeyError(
            f"private key must be in [1, n-1], got {private_key}"
        )
    return private_key


def validate_nonce(nonce: int) -> int:
    """Validate an explicit ECDSA nonce k: an int with 1 <= k <= n-1."""
    if isinstance(nonce, bool) or not isinstance(nonce, int):
        raise InvalidNonceError(
            f"nonce must be an int, got {type(nonce).__name__}"
        )
    if not 1 <= nonce < N:
        raise InvalidNonceError(f"nonce must be in [1, n-1], got {nonce}")
    return nonce


# ---------------------------------------------------------------------------
# RFC 6979 deterministic nonce generation (HMAC-SHA256)                      #
# ---------------------------------------------------------------------------


def bits2int(data: bytes, qlen: int = QLEN) -> int:
    """RFC 6979 bits2int: read bits big-endian, keeping the leftmost qlen."""
    raw = _as_bytes(data, "data")
    if not isinstance(qlen, int) or isinstance(qlen, bool) or qlen <= 0:
        raise ValueError("qlen must be a positive integer")
    value = int.from_bytes(raw, "big")
    bit_length = len(raw) * 8
    if bit_length > qlen:
        value >>= bit_length - qlen
    return value


def int2octets(value: int, rlen: int = RLEN) -> bytes:
    """RFC 6979 int2octets: fixed ``rlen``-byte big-endian encoding."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("value must be an int")
    if not isinstance(rlen, int) or isinstance(rlen, bool) or rlen <= 0:
        raise ValueError("rlen must be a positive integer")
    if value < 0 or value.bit_length() > 8 * rlen:
        raise ValueError(f"value {value} does not fit in {rlen} bytes")
    return value.to_bytes(rlen, "big")


def bits2octets(data: bytes, qlen: int = QLEN, rlen: int = RLEN) -> bytes:
    """RFC 6979 bits2octets: bits2int reduced modulo n, then int2octets."""
    z1 = bits2int(data, qlen)
    return int2octets(z1 % N, rlen)


def rfc6979_nonces(private_key: int, message: bytes) -> Iterator[int]:
    """Yield RFC 6979 (HMAC-SHA256) nonce candidates for secp256k1.

    The generator is resumable: if a caller asks for the next candidate
    (for example because r or s came out zero), RFC 6979 step h is applied
    before producing the next value.
    """
    d = validate_private_key(private_key)
    raw_message = _as_bytes(message, "message")
    h1 = sha256(raw_message)

    x = int2octets(d)
    h1_octets = bits2octets(h1)

    # RFC 6979 section 3.2, steps b-g.
    V = b"\x01" * _V_LEN
    K = b"\x00" * _V_LEN
    K = hmac_sha256(K, V + b"\x00" + x + h1_octets)
    V = hmac_sha256(K, V)
    K = hmac_sha256(K, V + b"\x01" + x + h1_octets)
    V = hmac_sha256(K, V)

    while True:
        # Step d: build enough output bits for one candidate.
        T = b""
        while len(T) < QLEN // 8:
            V = hmac_sha256(K, V)
            T += V
        k = bits2int(T, QLEN)

        if 1 <= k < N:
            yield k

        # Step h: update K and V before trying the next candidate.
        K = hmac_sha256(K, V + b"\x00")
        V = hmac_sha256(K, V)


# ---------------------------------------------------------------------------
# Hashing and key encoding                                                   #
# ---------------------------------------------------------------------------


def hash_to_scalar(message: bytes) -> int:
    """e = int(SHA256(message)) mod n.  The digest is a scalar mod n only."""
    raw_message = _as_bytes(message, "message")
    return int.from_bytes(sha256(raw_message), "big") % N


# Older name used by Neila's original ecdsa.py; kept as a clear alias.
hash_message = hash_to_scalar


def private_key_to_bytes(private_key: int) -> bytes:
    """Encode a private scalar as 32 big-endian bytes."""
    return int2octets(validate_private_key(private_key), SCALAR_SIZE)


def private_key_from_bytes(data: bytes) -> int:
    """Decode a 32-byte big-endian private scalar and validate its range."""
    raw = _as_bytes(data, "private key")
    if len(raw) != SCALAR_SIZE:
        raise InvalidPrivateKeyError(
            f"private key must be {SCALAR_SIZE} bytes, got {len(raw)}"
        )
    return validate_private_key(int.from_bytes(raw, "big"))


def generate_private_key() -> int:
    """Draw a private scalar uniformly from [1, n-1] using OS randomness."""
    return secrets.randbelow(N - 1) + 1


def public_key_from_private(private_key: int) -> bytes:
    """Return the 33-byte compressed public key Q = d*G."""
    d = validate_private_key(private_key)
    Q = SECP256K1.mul(d, G)
    if Q.is_infinity:
        raise ECDSAError("d*G is the point at infinity")  # impossible for d != 0
    return SECP256K1.encode_point(Q)


# Name used by the original ecdsa.py and the rest of the project.
generate_public_key = public_key_from_private


def generate_keypair() -> tuple[int, bytes]:
    """Return ``(private_key, compressed_public_key)`` from fresh randomness."""
    private_key = generate_private_key()
    return private_key, public_key_from_private(private_key)


def decode_public_key(public_key: bytes) -> WeierstrassPoint:
    """Strictly decode a 33-byte compressed secp256k1 public key.

    Delegates to m3_curves' fail-closed decoder, so wrong length, wrong
    prefix, x >= p, non-square x, off-curve points, the point at infinity
    and small-order points all raise a PointDecodingError.
    """
    raw = _as_bytes(public_key, "public key")
    return SECP256K1.decode_point(raw)


def is_valid_public_key(public_key: bytes) -> bool:
    """True when ``public_key`` is a valid 33-byte compressed key."""
    try:
        decode_public_key(public_key)
    except (TypeError, ValueError):
        return False
    return True


# ---------------------------------------------------------------------------
# Signature serialization                                                    #
# ---------------------------------------------------------------------------


def encode_signature(r: int, s: int) -> bytes:
    """Serialize a valid (r, s) pair as 64 bytes: r || s, big-endian."""
    for name, value in (("r", r), ("s", s)):
        if isinstance(value, bool) or not isinstance(value, int):
            raise InvalidSignatureError(f"{name} must be an int")
        if not 1 <= value < N:
            raise InvalidSignatureError(f"{name} must be in [1, n-1], got {value}")
    return r.to_bytes(SCALAR_SIZE, "big") + s.to_bytes(SCALAR_SIZE, "big")


def split_signature(signature: bytes) -> tuple[int, int]:
    """Split a 64-byte signature into big-endian integers ``(r, s)``.

    Only the length is checked here; callers that need semantic validity
    must additionally check 1 <= r, s < n (and low-s where required).
    """
    raw = _as_bytes(signature, "signature")
    if len(raw) != SIGNATURE_SIZE:
        raise InvalidSignatureError(
            f"signature must be {SIGNATURE_SIZE} bytes, got {len(raw)}"
        )
    return int.from_bytes(raw[:SCALAR_SIZE], "big"), int.from_bytes(
        raw[SCALAR_SIZE:], "big"
    )


def malleate_signature(signature: bytes) -> bytes:
    """Return the alternate (r, n-s) form of a valid signature.

    Both forms satisfy plain ECDSA; with the low-s rule only the low-s form
    is accepted by ``verify`` while the alternate is rejected.
    """
    r, s = split_signature(signature)
    if not (1 <= r < N and 1 <= s < N):
        raise InvalidSignatureError("signature components must be in [1, n-1]")
    return encode_signature(r, N - s)


# ---------------------------------------------------------------------------
# Signing                                                                    #
# ---------------------------------------------------------------------------


def _sign_with_scalar(
    e: int,
    private_key: int,
    nonce: int,
    *,
    low_s: bool,
) -> tuple[int, int] | None:
    """Compute (r, s) for a validated scalar ``e`` and nonce ``k``.

    Returns ``None`` when r = 0 or s = 0, so deterministic signing can move
    on to the next RFC 6979 candidate.  All arithmetic after the point
    multiplication is in F_n (modulo n), never modulo p.
    """
    R = SECP256K1.mul(nonce, G)
    if R.is_infinity:
        return None

    # r = x(k*G) mod n: the x coordinate is in F_p, then reduced mod n.
    r = R.x % N
    if r == 0:
        return None

    # s = k^-1 * (e + r*d) mod n
    s = _SCALAR_FIELD.mul(
        _SCALAR_FIELD.inv(nonce),
        _SCALAR_FIELD.add(e, _SCALAR_FIELD.mul(r, private_key)),
    )
    if s == 0:
        return None
    if low_s and s > _LOW_S_MAX:
        s = N - s
    return r, s


def sign_with_nonce(
    message: bytes,
    private_key: int,
    nonce: int,
    *,
    low_s: bool = True,
) -> bytes:
    """Sign using an explicit nonce (for attack demos and RFC 6979 tests).

    Production signing uses ``sign`` and RFC 6979.  This helper exists so
    the nonce-reuse / related-nonce attacks and the malleability demo can
    construct controlled signatures.  By default it enforces low-s exactly
    like ``sign``; pass ``low_s=False`` only to obtain the raw (possibly
    high-s) form for teaching and tests.
    """
    d = validate_private_key(private_key)
    k = validate_nonce(nonce)
    e = hash_to_scalar(message)
    parts = _sign_with_scalar(e, d, k, low_s=low_s)
    if parts is None:
        raise InvalidNonceError(
            "this nonce produces r = 0 or s = 0; choose another nonce"
        )
    return encode_signature(*parts)


def sign(message: bytes, private_key: int) -> bytes:
    """Sign ``message`` deterministically with RFC 6979 and low-s.

    Returns exactly 64 bytes: r || s, each a 32-byte big-endian integer.
    """
    d = validate_private_key(private_key)
    raw_message = _as_bytes(message, "message")
    e = hash_to_scalar(raw_message)

    for k in rfc6979_nonces(d, raw_message):
        parts = _sign_with_scalar(e, d, k, low_s=True)
        if parts is not None:
            return encode_signature(*parts)
    raise ECDSAError("RFC 6979 produced no usable nonce")  # pragma: no cover


# Name used by the original ecdsa.py.
sign_message = sign


# ---------------------------------------------------------------------------
# Verification                                                               #
# ---------------------------------------------------------------------------


def _verify_raw(
    raw_message: bytes,
    signature: object,
    public_key: object,
    *,
    require_low_s: bool,
) -> bool:
    """Shared verifier; signature/public-key failures return False."""
    try:
        raw_signature = _as_bytes(signature, "signature")
    except TypeError:
        return False
    if len(raw_signature) != SIGNATURE_SIZE:
        return False

    r = int.from_bytes(raw_signature[:SCALAR_SIZE], "big")
    s = int.from_bytes(raw_signature[SCALAR_SIZE:], "big")
    if not (1 <= r < N and 1 <= s < N):
        return False
    if require_low_s and s > _LOW_S_MAX:
        return False

    try:
        Q = decode_public_key(public_key)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return False

    e = hash_to_scalar(raw_message)
    w = _SCALAR_FIELD.inv(s)
    u1 = _SCALAR_FIELD.mul(e, w)
    u2 = _SCALAR_FIELD.mul(r, w)

    R = SECP256K1.add(SECP256K1.mul(u1, G), SECP256K1.mul(u2, Q))
    if R.is_infinity:
        return False
    return R.x % N == r


def verify(message: bytes, signature: bytes, public_key: bytes) -> bool:
    """Verify a 64-byte low-s ECDSA signature against a 33-byte public key.

    Returns False for every malformed or invalid signature/public key; a
    non-bytes-like message raises TypeError as a programming error.
    """
    raw_message = _as_bytes(message, "message")
    return _verify_raw(raw_message, signature, public_key, require_low_s=True)


# Older name used by the original ecdsa.py.
verify_signature = verify


def verify_without_low_s(
    message: bytes, signature: bytes, public_key: bytes
) -> bool:
    """Plain ECDSA verification without the low-s constraint.

    Used only by the malleability demonstration and tests to show that
    (r, n-s) is a mathematically valid ECDSA signature.  Consensus code
    must call ``verify`` instead.
    """
    raw_message = _as_bytes(message, "message")
    return _verify_raw(
        raw_message, signature, public_key, require_low_s=False
    )


__all__ = [
    "CURVE",
    "G",
    "N",
    "P",
    "HASH_NAME",
    "SCALAR_SIZE",
    "PRIVATE_KEY_SIZE",
    "PUBLIC_KEY_SIZE",
    "SIGNATURE_SIZE",
    "ECDSAError",
    "InvalidPrivateKeyError",
    "InvalidNonceError",
    "InvalidSignatureError",
    "validate_private_key",
    "validate_nonce",
    "bits2int",
    "int2octets",
    "bits2octets",
    "rfc6979_nonces",
    "hash_to_scalar",
    "hash_message",
    "private_key_to_bytes",
    "private_key_from_bytes",
    "generate_private_key",
    "public_key_from_private",
    "generate_public_key",
    "generate_keypair",
    "decode_public_key",
    "is_valid_public_key",
    "encode_signature",
    "split_signature",
    "malleate_signature",
    "sign_with_nonce",
    "sign",
    "sign_message",
    "verify",
    "verify_signature",
    "verify_without_low_s",
]
