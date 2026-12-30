"""
attacks/ecdsa_attacks.py -- Layer M, Member 3 (Neila): nonce attacks on ECDSA.

Three demonstrations, each runnable from the command line:

  1. Reused nonce: two signatures share the same k (so r1 = r2).
         k = (e1 - e2) / (s1 - s2) mod n
         d = (s1 * k - e1) / r1 mod n
  2. Related nonces: k2 = a * k1 + b mod n with known a, b.
         d = (s1*e2 - a*s2*e1 - b*s1*s2) / (a*s2*r1 - s1*r2) mod n
  3. Malleability: (r, n - s) is a valid plain ECDSA signature, but the
     low-s verifier rejects it while accepting the original.

Both attacks handle low-s normalization.  If a raw signature had s > n/2,
the signer stores n - s, which is equivalent to replacing its nonce k by
-k.  The attack therefore tries the observed and negated form of s for
each signature and keeps the candidate that verifies both signatures under
the derived public key.  The numeric demo output is written to
results/m4_ecdsa_attacks_results.json.

Usage:
    python -m attacks.ecdsa_attacks            # run demos, save results JSON
    python attacks/ecdsa_attacks.py            # same, directly
    python -m attacks.ecdsa_attacks --no-save  # run demos without writing a file
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

# Allow both `python -m attacks.ecdsa_attacks` and `python attacks/ecdsa_attacks.py`.
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from crypto.m3_curves import F_N_SECP256K1, N_SECP256K1
from crypto.m4_ecdsa import (
    InvalidSignatureError,
    hash_to_scalar,
    malleate_signature,
    public_key_from_private,
    sign,
    sign_with_nonce,
    split_signature,
    verify,
    verify_without_low_s,
)

N = N_SECP256K1
_FN = F_N_SECP256K1

# Generated demo outputs live in the repo-level results/, not beside the source.
RESULTS_DIR = _REPO_ROOT / "results"


class AttackError(ValueError):
    """The supplied signatures do not allow the requested recovery."""


# ---------------------------------------------------------------------------
# Helpers                                                                    #
# ---------------------------------------------------------------------------


def _as_message(value: bytes, name: str) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError(f"{name} must be bytes-like, got {type(value).__name__}")
    return bytes(value)


def _as_signature(value: bytes, name: str) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError(f"{name} must be bytes-like, got {type(value).__name__}")
    return bytes(value)


def _parse_valid_signature(signature: bytes, name: str) -> tuple[int, int]:
    try:
        r, s = split_signature(signature)
    except InvalidSignatureError as exc:
        raise AttackError(f"{name}: {exc}") from exc
    if not (1 <= r < N and 1 <= s < N):
        raise AttackError(f"{name}: r and s must be in [1, n-1]")
    return r, s


def _as_scalar_mod_n(value: int, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int, got {type(value).__name__}")
    return value % N


def _candidate_is_valid(
    candidate: int,
    checks: Sequence[tuple[bytes, bytes]],
) -> bool:
    """True when 1 <= candidate < n and it verifies every signature."""
    if not 1 <= candidate < N:
        return False
    try:
        public_key = public_key_from_private(candidate)
    except (TypeError, ValueError):
        return False
    return all(
        verify_without_low_s(message, signature, public_key)
        for message, signature in checks
    )


# ---------------------------------------------------------------------------
# Attack 1: reused nonce                                                     #
# ---------------------------------------------------------------------------


def recover_private_key_reused_nonce(
    message1: bytes,
    signature1: bytes,
    message2: bytes,
    signature2: bytes,
) -> int:
    """Recover d from two signatures whose nonces were equal.

    The two signatures must have the same r (same x(k*G) mod n).  The
    function tries both the observed s and its negation for each signature
    to absorb a possible low-s flip, then validates candidates by checking
    both signatures against Q = d*G.  Raises AttackError when no candidate
    verifies.
    """
    m1 = _as_message(message1, "message1")
    m2 = _as_message(message2, "message2")
    sig1 = _as_signature(signature1, "signature1")
    sig2 = _as_signature(signature2, "signature2")
    r1, s1 = _parse_valid_signature(sig1, "signature1")
    r2, s2 = _parse_valid_signature(sig2, "signature2")
    if r1 != r2:
        raise AttackError(
            "the signatures do not share r, so they do not show nonce reuse"
        )

    e1 = hash_to_scalar(m1)
    e2 = hash_to_scalar(m2)
    checks = ((m1, sig1), (m2, sig2))

    for s1_eff in (s1, N - s1):
        for s2_eff in (s2, N - s2):
            denominator = _FN.sub(s1_eff, s2_eff)
            if denominator == 0:
                continue
            k = _FN.mul(_FN.sub(e1, e2), _FN.inv(denominator))
            numerator = _FN.sub(_FN.mul(s1_eff, k), e1)
            candidate = _FN.mul(numerator, _FN.inv(r1))
            if _candidate_is_valid(candidate, checks):
                return candidate

    raise AttackError(
        "no private key recovered: the signatures do not satisfy the "
        "reused-nonce equations"
    )


# ---------------------------------------------------------------------------
# Attack 2: related nonces k2 = a*k1 + b                                      #
# ---------------------------------------------------------------------------


def recover_private_key_related_nonces(
    message1: bytes,
    signature1: bytes,
    message2: bytes,
    signature2: bytes,
    a: int,
    b: int,
) -> int:
    """Recover d when k2 = a*k1 + b (mod n) for known a and b.

    Solving the two signature equations together with the linear relation
    gives
        d = (s1*e2 - a*s2*e1 - b*s1*s2) / (a*s2*r1 - s1*r2) mod n.
    As in attack 1, all sign choices for the low-s forms are tried and a
    candidate must verify both signatures.  Raises AttackError on failure.
    """
    m1 = _as_message(message1, "message1")
    m2 = _as_message(message2, "message2")
    sig1 = _as_signature(signature1, "signature1")
    sig2 = _as_signature(signature2, "signature2")
    r1, s1 = _parse_valid_signature(sig1, "signature1")
    r2, s2 = _parse_valid_signature(sig2, "signature2")
    a_mod = _as_scalar_mod_n(a, "a")
    b_mod = _as_scalar_mod_n(b, "b")

    e1 = hash_to_scalar(m1)
    e2 = hash_to_scalar(m2)
    checks = ((m1, sig1), (m2, sig2))

    for s1_eff in (s1, N - s1):
        for s2_eff in (s2, N - s2):
            denominator = _FN.sub(
                _FN.mul(a_mod, _FN.mul(s2_eff, r1)),
                _FN.mul(s1_eff, r2),
            )
            if denominator == 0:
                continue
            numerator = _FN.sub(
                _FN.sub(
                    _FN.mul(s1_eff, e2),
                    _FN.mul(a_mod, _FN.mul(s2_eff, e1)),
                ),
                _FN.mul(b_mod, _FN.mul(s1_eff, s2_eff)),
            )
            candidate = _FN.mul(numerator, _FN.inv(denominator))
            if _candidate_is_valid(candidate, checks):
                return candidate

    raise AttackError(
        "no private key recovered: check the relation k2 = a*k1 + b and "
        "that both signatures belong to the same key"
    )


# ---------------------------------------------------------------------------
# Demo fixtures and runner                                                   #
# ---------------------------------------------------------------------------

DEMO_PRIVATE_KEY_REUSE = int(
    "0f1e2d3c4b5a69788796a5b4c3d2e1f00112233445566778899aabbccddeeff0", 16
)
DEMO_PRIVATE_KEY_RELATED = int(
    "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f809", 16
)
DEMO_NONCE_REUSE = int(
    "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff", 16
)
DEMO_NONCE_RELATED_1 = int(
    "0f0e0d0c0b0a09080706050403020100f0e0d0c0b0a090807060504030201000", 16
)
DEMO_RELATED_A = 3
DEMO_RELATED_B = 5

DEMO_MESSAGE_REUSE_1 = b"attack demo: pay Alice 10 coins"
DEMO_MESSAGE_REUSE_2 = b"attack demo: pay Bob 20 coins"
DEMO_MESSAGE_RELATED_1 = b"related nonce demo: pay Carol 7 coins"
DEMO_MESSAGE_RELATED_2 = b"related nonce demo: pay Dave 9 coins"
DEMO_MESSAGE_MALLEABILITY = b"malleability demo: pay Erin 5 coins"


def run_demos(save_path: str | Path | None = None) -> dict[str, Any]:
    """Run the three demos, print a summary and optionally save raw JSON."""
    # --- 1. Reused nonce ---------------------------------------------------
    sig_reuse_1 = sign_with_nonce(
        DEMO_MESSAGE_REUSE_1, DEMO_PRIVATE_KEY_REUSE, DEMO_NONCE_REUSE
    )
    sig_reuse_2 = sign_with_nonce(
        DEMO_MESSAGE_REUSE_2, DEMO_PRIVATE_KEY_REUSE, DEMO_NONCE_REUSE
    )
    pub_reuse = public_key_from_private(DEMO_PRIVATE_KEY_REUSE)
    recovered_reuse = recover_private_key_reused_nonce(
        DEMO_MESSAGE_REUSE_1, sig_reuse_1, DEMO_MESSAGE_REUSE_2, sig_reuse_2
    )
    reuse_ok = recovered_reuse == DEMO_PRIVATE_KEY_REUSE

    # --- 2. Related nonces -------------------------------------------------
    nonce_2 = (DEMO_RELATED_A * DEMO_NONCE_RELATED_1 + DEMO_RELATED_B) % N
    sig_rel_1 = sign_with_nonce(
        DEMO_MESSAGE_RELATED_1, DEMO_PRIVATE_KEY_RELATED, DEMO_NONCE_RELATED_1
    )
    sig_rel_2 = sign_with_nonce(
        DEMO_MESSAGE_RELATED_2, DEMO_PRIVATE_KEY_RELATED, nonce_2
    )
    pub_related = public_key_from_private(DEMO_PRIVATE_KEY_RELATED)
    recovered_related = recover_private_key_related_nonces(
        DEMO_MESSAGE_RELATED_1,
        sig_rel_1,
        DEMO_MESSAGE_RELATED_2,
        sig_rel_2,
        DEMO_RELATED_A,
        DEMO_RELATED_B,
    )
    related_ok = recovered_related == DEMO_PRIVATE_KEY_RELATED

    # --- 3. Malleability ---------------------------------------------------
    canonical = sign(DEMO_MESSAGE_MALLEABILITY, DEMO_PRIVATE_KEY_REUSE)
    alternate = malleate_signature(canonical)
    r_can, s_can = split_signature(canonical)
    _, s_alt = split_signature(alternate)
    canonical_verify = verify(
        DEMO_MESSAGE_MALLEABILITY, canonical, pub_reuse
    )
    alternate_raw_verify = verify_without_low_s(
        DEMO_MESSAGE_MALLEABILITY, alternate, pub_reuse
    )
    alternate_strict_verify = verify(
        DEMO_MESSAGE_MALLEABILITY, alternate, pub_reuse
    )
    malleability_ok = (
        canonical_verify
        and alternate_raw_verify
        and not alternate_strict_verify
        and s_can <= N // 2
        and s_alt > N // 2
    )

    results: dict[str, Any] = {
        "reused_nonce": {
            "private_key_hex": f"{DEMO_PRIVATE_KEY_REUSE:064x}",
            "recovered_private_key_hex": f"{recovered_reuse:064x}",
            "match": reuse_ok,
            "nonce_hex": f"{DEMO_NONCE_REUSE:064x}",
            "message1_utf8": DEMO_MESSAGE_REUSE_1.decode(),
            "message2_utf8": DEMO_MESSAGE_REUSE_2.decode(),
            "signature1_hex": sig_reuse_1.hex(),
            "signature2_hex": sig_reuse_2.hex(),
            "public_key_hex": pub_reuse.hex(),
            "both_signatures_verify": (
                verify(DEMO_MESSAGE_REUSE_1, sig_reuse_1, pub_reuse)
                and verify(DEMO_MESSAGE_REUSE_2, sig_reuse_2, pub_reuse)
            ),
        },
        "related_nonces": {
            "private_key_hex": f"{DEMO_PRIVATE_KEY_RELATED:064x}",
            "recovered_private_key_hex": f"{recovered_related:064x}",
            "match": related_ok,
            "a": DEMO_RELATED_A,
            "b": DEMO_RELATED_B,
            "nonce1_hex": f"{DEMO_NONCE_RELATED_1:064x}",
            "nonce2_hex": f"{nonce_2:064x}",
            "relation_check": nonce_2
            == (DEMO_RELATED_A * DEMO_NONCE_RELATED_1 + DEMO_RELATED_B) % N,
            "message1_utf8": DEMO_MESSAGE_RELATED_1.decode(),
            "message2_utf8": DEMO_MESSAGE_RELATED_2.decode(),
            "signature1_hex": sig_rel_1.hex(),
            "signature2_hex": sig_rel_2.hex(),
            "public_key_hex": pub_related.hex(),
            "both_signatures_verify": (
                verify(DEMO_MESSAGE_RELATED_1, sig_rel_1, pub_related)
                and verify(DEMO_MESSAGE_RELATED_2, sig_rel_2, pub_related)
            ),
        },
        "malleability": {
            "private_key_hex": f"{DEMO_PRIVATE_KEY_REUSE:064x}",
            "public_key_hex": pub_reuse.hex(),
            "message_utf8": DEMO_MESSAGE_MALLEABILITY.decode(),
            "canonical_signature_hex": canonical.hex(),
            "alternate_signature_hex": alternate.hex(),
            "canonical_r_hex": f"{r_can:064x}",
            "canonical_s_hex": f"{s_can:064x}",
            "alternate_s_hex": f"{s_alt:064x}",
            "canonical_verifies_low_s": canonical_verify,
            "alternate_verifies_plain_ecdsa": alternate_raw_verify,
            "alternate_rejected_by_low_s_verifier": not alternate_strict_verify,
            "demo_ok": malleability_ok,
        },
    }

    print("ECDSA nonce attacks -- numerical demonstration")
    print("=" * 62)
    print("1) Reused nonce")
    print(f"   d          = {DEMO_PRIVATE_KEY_REUSE:064x}")
    print(f"   recovered  = {recovered_reuse:064x}")
    print(f"   match      = {reuse_ok}")
    print("2) Related nonces  k2 = a*k1 + b")
    print(f"   a, b       = {DEMO_RELATED_A}, {DEMO_RELATED_B}")
    print(f"   d          = {DEMO_PRIVATE_KEY_RELATED:064x}")
    print(f"   recovered  = {recovered_related:064x}")
    print(f"   match      = {related_ok}")
    print("3) Malleability  (r, s) -> (r, n-s)")
    print(f"   s          = {s_can:064x}")
    print(f"   n - s      = {s_alt:064x}")
    print(f"   original verifies (low-s)      = {canonical_verify}")
    print(f"   alternate verifies (plain)     = {alternate_raw_verify}")
    print(f"   alternate rejected (low-s)     = {not alternate_strict_verify}")
    print(f"   demo ok                        = {malleability_ok}")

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
        help="do not write results/m4_ecdsa_attacks_results.json",
    )
    args = parser.parse_args(argv)
    output = (
        None
        if args.no_save
        else RESULTS_DIR / "m4_ecdsa_attacks_results.json"
    )
    run_demos(output)


if __name__ == "__main__":
    main()
