from dataclasses import dataclass
from typing import Callable

from crypto import m4_ecdsa as ecdsa
from crypto import eddsa

ECDSA = 1
EDDSA = 2


class UnsupportedSchemeError(ValueError):
    pass


@dataclass(frozen=True)
class SignatureScheme:
    name: str
    public_key_size: int
    signature_size: int
    generate_secret: Callable[[], bytes]
    public_key: Callable[[bytes], bytes]
    sign: Callable[[bytes, bytes], bytes]
    verify: Callable[[bytes, bytes, bytes], bool]


def _ecdsa_generate_secret() -> bytes:
    return ecdsa.private_key_to_bytes(ecdsa.generate_private_key())


def _ecdsa_public_key(secret: bytes) -> bytes:
    return ecdsa.public_key_from_private(ecdsa.private_key_from_bytes(secret))


def _ecdsa_sign(secret: bytes, message: bytes) -> bytes:
    return ecdsa.sign(message, ecdsa.private_key_from_bytes(secret))


def _ecdsa_verify(public: bytes, message: bytes, signature: bytes) -> bool:
    return ecdsa.verify(message, signature, public)


SCHEMES = {
    ECDSA: SignatureScheme(
        "ECDSA",
        ecdsa.PUBLIC_KEY_SIZE,
        ecdsa.SIGNATURE_SIZE,
        _ecdsa_generate_secret,
        _ecdsa_public_key,
        _ecdsa_sign,
        _ecdsa_verify,
    ),
    EDDSA: SignatureScheme(
        "EdDSA",
        eddsa.PUBLIC_KEY_SIZE,
        eddsa.SIGNATURE_SIZE,
        eddsa.generate_seed,
        eddsa.public_key,
        eddsa.sign,
        eddsa.verify,
    ),
}


def get_scheme(number: int) -> SignatureScheme:
    if number not in SCHEMES:
        raise UnsupportedSchemeError(f"unsupported signature scheme {number}")
    return SCHEMES[number]
