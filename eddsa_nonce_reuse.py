from crypto.ed25519 import ELL, int_from_le_bytes
from crypto.eddsa import SCALARS, _sign_with_nonce, challenge, derive_nonce, expand_seed, sign


def recover_scalar(public: bytes, m1: bytes, sig1: bytes, m2: bytes, sig2: bytes) -> int:
    if sig1[:32] != sig2[:32]:
        raise ValueError("the signatures do not share the same nonce")
    s1, s2 = int_from_le_bytes(sig1[32:]), int_from_le_bytes(sig2[32:])
    k1, k2 = challenge(sig1[:32], public, m1), challenge(sig2[:32], public, m2)
    # a = (s1 - s2) / (k1 - k2) mod ELL
    return SCALARS.mul(SCALARS.sub(s1, s2), SCALARS.inv(SCALARS.sub(k1, k2)))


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
    print("  real key:     ", hex(key.scalar % ELL))
    print("  equal:", recovered == key.scalar % ELL)


if __name__ == "__main__":
    main()
