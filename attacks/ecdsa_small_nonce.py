"""
attacks/ecdsa_small_nonce.py -- Layer M, Member 3: small / biased ECDSA nonce
brute force.

If a signer picks a nonce k from a small range (for example a badly seeded
PRNG, a truncated nonce, or a biased generator), an attacker does not need
two signatures: one signature is enough.  The attack enumerates the points

    R = 1*G, 2*G, 3*G, ..., max_nonce*G

with one point addition per step (no scalar multiplication inside the loop)
and keeps the candidates where

    x(R) mod n == r.

For every such candidate the signing equation

    s = k^-1 * (e + r*d) mod n

gives the private key directly:

    d = (s*k - e) * r^-1 mod n,    e = SHA256(message) mod n.

Low-s normalization replaces s by n - s when s > n/2, which is the same as
using the negated nonce -k.  Both k and n - k have the same x coordinate, so
for every matching point the attack tries both scalar signs and verifies the
candidate d against the public key Q = d*G.  No shared nonce and no second
signature are needed.

The demo recovers a 12-bit nonce (3011) in about 3010 point additions.  At
the measured pure-Python cost of roughly 135 microseconds per point addition
this is a fraction of a second; a 32-bit nonce would cost 2^32 additions
(about 6.7 days on the same machine), and 64 bits is out of reach for a
direct scan -- which is why real signers use full-size, unpredictable nonces
(RFC 6979 in m4_ecdsa.py).

Results are written to results/ecdsa_small_nonce_results.json.

Usage:
    python -m attacks.ecdsa_small_nonce            # run demo, save results JSON
    python attacks/ecdsa_small_nonce.py            # same, directly
    python -m attacks.ecdsa_small_nonce --no-save  # run demo without writing
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

# Allow both `python -m attacks.ecdsa_small_nonce` and direct execution.
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from crypto.m3_curves import F_N_SECP256K1, G_SECP256K1, N_SECP256K1, SECP256K1
from crypto.m4_ecdsa import (
    InvalidSignatureError,
    decode_public_key,
    hash_to_scalar,
    public_key_from_private,
    sign_with_nonce,
    split_signature,
    verify,
)

N = N_SECP256K1
_FN = F_N_SECP256K1

# Generated demo outputs live in the repo-level results/, not beside the source.
RESULTS_DIR = _REPO_ROOT / "results"


class AttackError(ValueError):
    """The signature does not reveal a small nonce in the searched range."""


# ---------------------------------------------------------------------------
# Input validation helpers                                                   #
# ---------------------------------------------------------------------------


def _as_bytes(value: object, name: str) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError(f"{name} must be bytes-like, got {type(value).__name__}")
    return bytes(value)


def _parse_signature(signature: bytes) -> tuple[int, int]:
    try:
        r, s = split_signature(signature)
    except InvalidSignatureError as exc:
        raise AttackError(f"signature: {exc}") from exc
    if not (1 <= r < N and 1 <= s < N):
        raise AttackError("signature: r and s must be in [1, n-1]")
    return r, s


def _parse_max_nonce(max_nonce: int) -> int:
    if isinstance(max_nonce, bool) or not isinstance(max_nonce, int):
        raise TypeError(
            f"max_nonce must be an int, got {type(max_nonce).__name__}"
        )
    if max_nonce < 1:
        raise ValueError("max_nonce must be a positive integer")
    return max_nonce


# ---------------------------------------------------------------------------
# Core attack                                                                #
# ---------------------------------------------------------------------------


def scan_small_nonces(
    message: bytes,
    signature: bytes,
    public_key: bytes,
    *,
    max_nonce: int = 1 << 16,
) -> dict[str, Any]:
    """Search nonces k in [1, max_nonce] and recover d if one matches.

    The loop walks R = k*G incrementally: G, 2*G, 3*G, ... using one point
    addition per candidate.  When x(R) mod n equals the signature's r, the
    signing equation yields d for the effective nonce k or n - k (the two
    signs differ only by the low-s normalization).  A candidate is accepted
    only when d*G equals the supplied public key, so false matches are
    rejected.

    Returns a dictionary with ``found`` (bool), ``private_key`` (int or None),
    ``small_nonce`` (the small k whose point matched), ``effective_nonce``
    (k or n - k actually used in the formula), ``x_matches`` and
    ``point_additions``.  Raises AttackError for malformed signatures or
    public keys and TypeError/ValueError for bad argument types.
    """
    raw_message = _as_bytes(message, "message")
    raw_signature = _as_bytes(signature, "signature")
    raw_public_key = _as_bytes(public_key, "public_key")
    limit = _parse_max_nonce(max_nonce)

    r, s = _parse_signature(raw_signature)
    try:
        target = decode_public_key(raw_public_key)
    except (TypeError, ValueError) as exc:
        raise AttackError(f"public_key: {exc}") from exc

    e = hash_to_scalar(raw_message)
    r_inverse = _FN.inv(r)

    point = G_SECP256K1
    point_additions = 0
    x_matches = 0

    for k in range(1, limit + 1):
        if k > 1:
            point = SECP256K1.add(point, G_SECP256K1)
            point_additions += 1
        if point.is_infinity:
            continue
        if point.x % N != r:
            continue

        x_matches += 1
        # x(k*G) == x(-k*G), so both scalar signs can produce this r.
        for effective_nonce in (k, N - k):
            candidate = _FN.mul(
                _FN.sub(_FN.mul(s, effective_nonce), e),
                r_inverse,
            )
            if not 1 <= candidate < N:
                continue
            if SECP256K1.mul(candidate, G_SECP256K1) == target:
                return {
                    "found": True,
                    "private_key": candidate,
                    "small_nonce": k,
                    "effective_nonce": effective_nonce,
                    "x_matches": x_matches,
                    "point_additions": point_additions,
                    "scanned_nonces": k,
                    "max_nonce": limit,
                }

    return {
        "found": False,
        "private_key": None,
        "small_nonce": None,
        "effective_nonce": None,
        "x_matches": x_matches,
        "point_additions": point_additions,
        "scanned_nonces": limit,
        "max_nonce": limit,
    }


def recover_private_key_small_nonce(
    message: bytes,
    signature: bytes,
    public_key: bytes,
    *,
    max_nonce: int = 1 << 16,
) -> int:
    """Recover the ECDSA private key when the nonce k <= max_nonce.

    Thin wrapper around :func:`scan_small_nonces` returning the integer
    private key, or raising AttackError when no small nonce is found in the
    searched range.
    """
    result = scan_small_nonces(message, signature, public_key, max_nonce=max_nonce)
    if not result["found"]:
        raise AttackError(
            f"no private key recovered: no nonce in [1, {max_nonce}] "
            "matches r and the supplied public key"
        )
    return result["private_key"]


# ---------------------------------------------------------------------------
# Demo fixtures and runner                                                   #
# ---------------------------------------------------------------------------

DEMO_PRIVATE_KEY = int.from_bytes(
    bytes.fromhex(
        "1f2e3d4c5b6a798897a6b5c4d3e2f10f"
        "1e2d3c4b5a69788796a5b4c3d2e1f000"
    ),
    "big",
)
DEMO_NONCE = 3011          # 12-bit nonce (< 4096)
DEMO_MAX_NONCE = 1 << 12   # search space of 4096 candidates
DEMO_MESSAGE = b"small nonce demo: pay Bob 25 coins"


def run_demo(save_path: str | Path | None = None) -> dict[str, Any]:
    """Run the small-nonce demo, optionally save JSON, and return results."""
    public_key = public_key_from_private(DEMO_PRIVATE_KEY)
    signature = sign_with_nonce(DEMO_MESSAGE, DEMO_PRIVATE_KEY, DEMO_NONCE)
    r, s = split_signature(signature)
    scan = scan_small_nonces(
        DEMO_MESSAGE,
        signature,
        public_key,
        max_nonce=DEMO_MAX_NONCE,
    )
    recovered = scan["private_key"]
    recovered_hex = f"{recovered:064x}" if recovered is not None else None
    match = recovered == DEMO_PRIVATE_KEY
    effective_nonce = scan["effective_nonce"]
    low_s_flipped = effective_nonce is not None and effective_nonce != scan["small_nonce"]

    results: dict[str, Any] = {
        "private_key_hex": f"{DEMO_PRIVATE_KEY:064x}",
        "public_key_hex": public_key.hex(),
        "message_utf8": DEMO_MESSAGE.decode(),
        "signature_hex": signature.hex(),
        "r_hex": f"{r:064x}",
        "s_hex": f"{s:064x}",
        "true_nonce": DEMO_NONCE,
        "true_nonce_hex": f"{DEMO_NONCE:064x}",
        "nonce_bits": DEMO_NONCE.bit_length(),
        "max_nonce": DEMO_MAX_NONCE,
        "recovered_private_key_hex": recovered_hex,
        "match": match,
        "small_nonce_found": scan["small_nonce"],
        "effective_nonce_hex": (
            f"{effective_nonce:064x}" if effective_nonce is not None else None
        ),
        "low_s_flipped": low_s_flipped,
        "x_matches": scan["x_matches"],
        "point_additions": scan["point_additions"],
        "search_space": DEMO_MAX_NONCE,
        "signature_verifies": verify(DEMO_MESSAGE, signature, public_key),
        "recovered_signature_verifies": (
            verify(DEMO_MESSAGE, signature, public_key_from_private(recovered))
            if recovered is not None
            else False
        ),
    }
    results["demo_ok"] = bool(
        results["signature_verifies"]
        and results["recovered_signature_verifies"]
        and results["match"]
        and results["small_nonce_found"] == DEMO_NONCE
        and results["point_additions"] < DEMO_MAX_NONCE
    )

    print("ECDSA small-nonce brute force")
    print("=" * 42)
    print(f"true nonce        = {DEMO_NONCE} ({DEMO_NONCE.bit_length()} bits)")
    print(f"search space      = 1..{DEMO_MAX_NONCE}")
    print(f"point additions   = {results['point_additions']}")
    print(f"low-s flipped     = {low_s_flipped}")
    print(f"recovered key     = {recovered_hex}")
    print(f"match             = {match}")
    print(f"demo ok           = {results['demo_ok']}")

    if save_path is not None:
        destination = Path(save_path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(
            json.dumps(results, indent=2) + "\n", encoding="utf-8"
        )
        print(f"saved: {destination}")

    return results


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument(
        "--no-save",
        action="store_true",
        help="do not write results/ecdsa_small_nonce_results.json",
    )
    args = parser.parse_args(argv)
    output = (
        None
        if args.no_save
        else RESULTS_DIR / "ecdsa_small_nonce_results.json"
    )
    run_demo(output)


if __name__ == "__main__":
    main()
