from dataclasses import dataclass
from typing import Callable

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


SCHEMES = {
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
