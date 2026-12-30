"""
attacks/eddsa_attacks.py -- Layer M, Member 4: Ed25519 implementation-pitfall
attacks.

Two classic EdDSA verification bugs are demonstrated against deliberately
naive verifiers; the strict verifier in crypto/eddsa.py rejects both.

  1. Missing S < L range check (signature malleability).
     Ed25519 verification operates modulo the prime order L of the base
     point B, so for any valid signature (R, S) the forged pair (R, S + L)
     satisfies [S + L]B = [S]B = R + [k]A.  A verifier that checks the curve
     equation but forgets 0 <= S < L accepts both encodings; our verifier
     rejects S + L.

  2. Small-order public key with a cofactored verifier.
     A verifier that decodes the public key leniently and checks the
     cofactored equation

         [8S]B = [8]R + [8k]A

     accepts a universal forgery for any public key A of order dividing 8:
     choose R = B and S = 1.  Then [8S]B = [8]B = [8]R and [8k]A = O, so the
     equation holds for every message k = H(R || A || M) mod L.  The strict
     decoder rejects such keys with SmallOrderPointError (and the identity
     key with IdentityPointError).

The two naive verifiers below exist only as vulnerable reference code for
the demonstration; consensus code must always use crypto.eddsa.verify.

Results are written to results/eddsa_attacks_results.json.

Usage:
    python -m attacks.eddsa_attacks            # run demo, save results JSON
    python attacks/eddsa_attacks.py            # same, directly
    python -m attacks.eddsa_attacks --no-save  # run demo without writing
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

# Allow both `python -m attacks.eddsa_attacks` and direct execution.
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from crypto import eddsa
from crypto.eddsa import challenge
from crypto.m3_curves import (
    B_ED25519,
    ED25519,
    L_ED25519,
    PointDecodingError,
)

RESULTS_DIR = _REPO_ROOT / "results"

# Order-8 point on Ed25519 (same fixture as tests/test_eddsa.py).
ORDER_8_PUBLIC_KEY = bytes.fromhex(
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"
)

DEMO_SEED = bytes(range(32))
DEMO_MESSAGE = b"eddsa attack demo: pay Alice 10 coins"


# ---------------------------------------------------------------------------
# Vulnerable reference verifiers (teaching only -- never use for consensus) #
# ---------------------------------------------------------------------------


def _parse_signature(signature: object) -> tuple[bytes, int] | None:
    if not isinstance(signature, (bytes, bytearray, memoryview)):
        return None
    raw = bytes(signature)
    if len(raw) != eddsa.SIGNATURE_SIZE:
        return None
    return raw[:32], int.from_bytes(raw[32:], "little")


def naive_verify_missing_s_range(
    public: bytes, message: bytes, signature: bytes
) -> bool:
    """Buggy verifier: checks [S]B - [k]A == R but omits the S < L check.

    Used only to show that (R, S + L) passes a verifier that forgot the
    canonical range check.  Public key decoding is still strict here so the
    two bugs stay isolated.
    """
    if not isinstance(public, (bytes, bytearray, memoryview)):
        return False
    if not isinstance(message, (bytes, bytearray, memoryview)):
        return False
    parsed = _parse_signature(signature)
    if parsed is None:
        return False
    public = bytes(public)
    message = bytes(message)
    r_bytes, s = parsed

    try:
        a = ED25519.decode_point(public)
    except PointDecodingError:
        return False
    k = challenge(r_bytes, public, message)
    computed = ED25519.add(
        ED25519.mul(s, B_ED25519),
        ED25519.mul(k, ED25519.neg(a)),
    )
    return ED25519.encode_point(computed) == r_bytes


def naive_verify_cofactored_lenient(
    public: bytes, message: bytes, signature: bytes
) -> bool:
    """Buggy verifier: lenient key decoding + cofactored equation.

    Decodes A and R with ``reject_small_order=False`` and
    ``reject_identity=False`` and checks

        [8S]B == [8]R + [8k]A

    without any canonical S < L check.  A small-order key A makes the
    challenge term vanish after multiplying by 8, so (R=B, S=1) verifies for
    every message.  Used only for the demonstration.
    """
    if not isinstance(public, (bytes, bytearray, memoryview)):
        return False
    if not isinstance(message, (bytes, bytearray, memoryview)):
        return False
    parsed = _parse_signature(signature)
    if parsed is None:
        return False
    public = bytes(public)
    message = bytes(message)
    r_bytes, s = parsed

    try:
        a = ED25519.decode_point(
            public, reject_identity=False, reject_small_order=False
        )
        r = ED25519.decode_point(
            r_bytes, reject_identity=False, reject_small_order=False
        )
    except PointDecodingError:
        return False

    k = challenge(r_bytes, public, message)
    left = ED25519.mul(8 * s, B_ED25519)
    right = ED25519.add(
        ED25519.mul(8, r),
        ED25519.mul(8 * k, a),
    )
    return left == right


# ---------------------------------------------------------------------------
# Demo runner                                                                #
# ---------------------------------------------------------------------------


def _strict_decode_rejection(public: bytes) -> str | None:
    try:
        ED25519.decode_point(public)
    except PointDecodingError as exc:
        return type(exc).__name__
    return None


def run_demo(save_path: str | Path | None = None) -> dict[str, Any]:
    """Run both EdDSA attack demos, optionally save JSON, and return results."""
    # --- 1. Missing S < L range check -------------------------------------
    public = eddsa.public_key(DEMO_SEED)
    signature = eddsa.sign(DEMO_SEED, DEMO_MESSAGE)
    r_bytes = signature[:32]
    s = int.from_bytes(signature[32:], "little")
    s_plus_l = s + L_ED25519
    malleated = r_bytes + s_plus_l.to_bytes(32, "little")

    strict_original = eddsa.verify(public, DEMO_MESSAGE, signature)
    strict_malleated = eddsa.verify(public, DEMO_MESSAGE, malleated)
    naive_original = naive_verify_missing_s_range(
        public, DEMO_MESSAGE, signature
    )
    naive_malleated = naive_verify_missing_s_range(
        public, DEMO_MESSAGE, malleated
    )
    s_plus_l_demo_ok = bool(
        strict_original
        and not strict_malleated
        and naive_original
        and naive_malleated
        and s < L_ED25519
        and s_plus_l >= L_ED25519
        and s_plus_l < 2**256
    )

    # --- 2. Small-order public key with a cofactored verifier -------------
    forged_signature = ED25519.encode_point(B_ED25519) + (1).to_bytes(32, "little")
    small_order_point = ED25519.decode_point(
        ORDER_8_PUBLIC_KEY, reject_small_order=False, reject_identity=False
    )
    order = next(
        k
        for k in (1, 2, 4, 8)
        if ED25519.mul(k, small_order_point) == ED25519.identity
    )
    strict_decode_error = _strict_decode_rejection(ORDER_8_PUBLIC_KEY)
    strict_forged = eddsa.verify(
        ORDER_8_PUBLIC_KEY, DEMO_MESSAGE, forged_signature
    )
    naive_forged = naive_verify_cofactored_lenient(
        ORDER_8_PUBLIC_KEY, DEMO_MESSAGE, forged_signature
    )
    other_message = DEMO_MESSAGE + b" (second message)"
    naive_forged_other = naive_verify_cofactored_lenient(
        ORDER_8_PUBLIC_KEY, other_message, forged_signature
    )
    small_order_demo_ok = bool(
        order == 8
        and strict_decode_error == "SmallOrderPointError"
        and not strict_forged
        and naive_forged
        and naive_forged_other
    )

    results: dict[str, Any] = {
        "s_plus_l_malleability": {
            "public_key_hex": public.hex(),
            "message_utf8": DEMO_MESSAGE.decode(),
            "original_signature_hex": signature.hex(),
            "malleated_signature_hex": malleated.hex(),
            "r_hex": r_bytes.hex(),
            "original_s_hex": f"{s:064x}",
            "malleated_s_hex": f"{s_plus_l:064x}",
            "original_s_below_L": s < L_ED25519,
            "malleated_s_at_least_L": s_plus_l >= L_ED25519,
            "strict_verify_original": strict_original,
            "strict_verify_malleated": strict_malleated,
            "naive_verify_without_s_range_original": naive_original,
            "naive_verify_without_s_range_malleated": naive_malleated,
            "demo_ok": s_plus_l_demo_ok,
        },
        "small_order_public_key_forgery": {
            "public_key_hex": ORDER_8_PUBLIC_KEY.hex(),
            "forged_r_hex": forged_signature[:32].hex(),
            "forged_s": 1,
            "forged_signature_hex": forged_signature.hex(),
            "message_utf8": DEMO_MESSAGE.decode(),
            "point_order": order,
            "strict_decode_error": strict_decode_error,
            "strict_verify_forged_signature": strict_forged,
            "naive_cofactored_verify_forged_signature": naive_forged,
            "naive_cofactored_verify_other_message": naive_forged_other,
            "demo_ok": small_order_demo_ok,
        },
    }
    results["all_expectations_met"] = bool(
        s_plus_l_demo_ok and small_order_demo_ok
    )

    print("EdDSA implementation attacks")
    print("=" * 58)
    print("1) Missing S < L range check  (R, S) -> (R, S + L)")
    print(f"   strict accepts original      = {strict_original}")
    print(f"   strict accepts malleated     = {strict_malleated}")
    print(f"   naive (no range check) original  = {naive_original}")
    print(f"   naive (no range check) malleated = {naive_malleated}")
    print(f"   demo ok                      = {s_plus_l_demo_ok}")
    print("2) Small-order public key forgery  (R = B, S = 1)")
    print(f"   public key order             = {order}")
    print(f"   strict decode error          = {strict_decode_error}")
    print(f"   strict verify forged         = {strict_forged}")
    print(f"   naive cofactored verify      = {naive_forged}")
    print(f"   naive cofactored other msg   = {naive_forged_other}")
    print(f"   demo ok                      = {small_order_demo_ok}")
    print(f"\nall expectations met: {results['all_expectations_met']}")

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
        help="do not write results/eddsa_attacks_results.json",
    )
    args = parser.parse_args(argv)
    output = (
        None
        if args.no_save
        else RESULTS_DIR / "eddsa_attacks_results.json"
    )
    run_demo(output)


if __name__ == "__main__":
    main()
