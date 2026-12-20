import hashlib
from typing import NamedTuple, Optional, Sequence

# Hash primitives

def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def hmac_sha256(key: bytes, msg: bytes) -> bytes:
    block_size = 64
    if len(key) > block_size:
        key = sha256(key)
    key = key + b"\x00" * (block_size - len(key))
    ipad = bytes(b ^ 0x36 for b in key)
    opad = bytes(b ^ 0x5c for b in key)
    inner = sha256(ipad + msg)
    return sha256(opad + inner)

# Merkle tree — construction

def _hash_leaf(data: bytes) -> bytes:
    return sha256(b"\x00" + data)


def _hash_node(left: bytes, right: bytes) -> bytes:
    return sha256(b"\x01" + left + right)


def _next_level(level: list[bytes]) -> list[bytes]:
    out = []
    for i in range(0, len(level), 2):
        if i + 1 < len(level):
            out.append(_hash_node(level[i], level[i + 1]))
        else:
            out.append(level[i])  # promoted unchanged
    return out


EMPTY_ROOT: bytes = sha256(b"")


def merkle_root(leaves: Sequence[bytes]) -> bytes:

    if not leaves:
        return EMPTY_ROOT
    level = [_hash_leaf(leaf) for leaf in leaves]
    while len(level) > 1:
        level = _next_level(level)
    return level[0]

class ProofStep(NamedTuple):
    sibling: Optional[bytes]
    side: Optional[str]


def merkle_proof(leaves: Sequence[bytes], index: int) -> list[ProofStep]:
    if not leaves:
        raise ValueError("cannot prove membership in an empty tree")
    if index < 0 or index >= len(leaves):
        raise ValueError(f"index {index} out of range for {len(leaves)} leaves")

    level = [_hash_leaf(leaf) for leaf in leaves]
    proof: list[ProofStep] = []
    idx = index

    while len(level) > 1:
        if idx % 2 == 0:
            if idx + 1 < len(level):
                proof.append(ProofStep(level[idx + 1], "R"))
            else:
                proof.append(ProofStep(None, None))   # unpaired: promoted
        else:
            proof.append(ProofStep(level[idx - 1], "L"))
        level = _next_level(level)
        idx //= 2

    return proof


def verify_merkle_proof(leaf: bytes, proof: Sequence[ProofStep], root: bytes) -> bool:
    h = _hash_leaf(leaf)
    for step in proof:
        if step.sibling is None:
            if step.side is not None:
                return False
            continue
        if not isinstance(step.sibling, bytes) or len(step.sibling) != 32:
            return False
        if step.side == "R":
            h = _hash_node(h, step.sibling)
        elif step.side == "L":
            h = _hash_node(step.sibling, h)
        else:
            return False
    return h == root
