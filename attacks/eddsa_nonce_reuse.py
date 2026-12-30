"""
attacks/eddsa_nonce_reuse.py -- Layer M: EdDSA reused-nonce scalar recovery.

Demonstrates that signing two different messages with the same EdDSA nonce
leaks the private scalar:

    a = (s1 - s2) / (k1 - k2) mod L

Usage:
    python -m attacks.eddsa_nonce_reuse    # or: python attacks/eddsa_nonce_reuse.py
"""

from __future__ import annotations

import sys
from pathlib import Path

# Allow both `python -m attacks.eddsa_nonce_reuse` and direct execution.
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from crypto.eddsa import _sign_with_nonce, challenge, derive_nonce, expand_seed, sign
from crypto.m3_curves import F_L_ED25519, L_ED25519


def recover_scalar(public: bytes, m1: bytes, sig1: bytes, m2: bytes, sig2: bytes) -> int:
    if sig1[:32] != sig2[:32]:
        raise ValueError("the signatures do not share the same nonce")
    s1, s2 = int.from_bytes(sig1[32:], "little"), int.from_bytes(sig2[32:], "little")
    k1, k2 = challenge(sig1[:32], public, m1), challenge(sig2[:32], public, m2)
    # a = (s1 - s2) / (k1 - k2) mod L
    f = F_L_ED25519
    return f.mul(f.sub(s1, s2), f.inv(f.sub(k1, k2)))


def main() -> None:
    seed = bytes(range(32))
    key = expand_seed(seed)
    m1, m2 = b"pay 10 to Alice", b"pay 11 to Alice"
    r1, r2 = derive_nonce(key.prefix, m1), derive_nonce(key.prefix, m2)

    print("normal signing")
    print("  nonce 1:", hex(r1))
    print("  nonce 2:", hex(r2))
    print("  same message, same signature:", sign(seed, m1) == sign(seed, m1))

    print("same nonce used twice")
    sig1, sig2 = _sign_with_nonce(key, m1, r1), _sign_with_nonce(key, m2, r1)
    recovered = recover_scalar(key.public, m1, sig1, m2, sig2)
    print("  recovered key:", hex(recovered))
    print("  real key:     ", hex(key.scalar % L_ED25519))
    print("  equal:", recovered == key.scalar % L_ED25519)


if __name__ == "__main__":
    main()
