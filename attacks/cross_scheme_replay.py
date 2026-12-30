"""
attacks/cross_scheme_replay.py -- Layer B: cross-chain and cross-scheme replay
demonstrations.

Three scenarios built on the real transaction format and verifier:

  1. Cross-chain replay.  A transaction signed for chain_id = 1 is valid on
     its own chain, but check_stateless_fields(tx, chain_id=2) rejects it on
     another chain with a chain_id mismatch.  A naive validator that forgets
     to check chain_id would accept the same signed bytes on chain 2.  Editing
     chain_id to 2 changes the signed 61-byte payload, so the original
     signature no longer verifies.

  2. Cross-scheme relabelling.  Flipping the scheme byte (ECDSA <-> EdDSA)
     between the 1-byte scheme IDs changes the signed payload and the expected
     key size (33 bytes for ECDSA, 32 for EdDSA); check_stateless_fields
     rejects the relabelled transaction with "wrong public key size" and
     verify_transaction returns False.  Both schemes use 64-byte signatures,
     so the scheme tag is what prevents cross-scheme confusion.

  3. Raw cross-verification.  A valid ECDSA signature does not verify under
     EdDSA and a valid EdDSA signature does not verify under ECDSA, even for
     the same message.  Domain separation is both algorithmic and enforced by
     the scheme byte inside the signed payload.

Results are written to results/cross_scheme_replay_results.json.

Usage:
    python -m attacks.cross_scheme_replay            # run demo, save JSON
    python attacks/cross_scheme_replay.py            # same, directly
    python -m attacks.cross_scheme_replay --no-save  # run demo without writing
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any, Sequence

# Allow both `python -m attacks.cross_scheme_replay` and direct execution.
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from blockchain.b1_transaction import (
    CHAIN_ID,
    InvalidTransactionError,
    Transaction,
    Wallet,
    check_stateless,
    check_stateless_fields,
    verify_transaction,
)
from blockchain.b2_block import GENESIS_DEMO_ECDSA_SECRETS, GENESIS_DEMO_EDDSA_SEEDS
from crypto import eddsa
from crypto.signature_schemes import ECDSA, EDDSA, get_scheme
from crypto.m4_ecdsa import (
    public_key_from_private,
    sign as ecdsa_sign,
    verify as ecdsa_verify,
)

RESULTS_DIR = _REPO_ROOT / "results"

DEMO_AMOUNT = 1_000
DEMO_NONCE = 1
DEMO_MESSAGE = b"cross-scheme domain separation demo"

# Second genesis account (EdDSA account 2) as a deterministic recipient.
RECIPIENT = bytes.fromhex("b14705888f4a68391a09aa5968dd25d16c3bba7b")


def _naive_verify_ignoring_chain_id(tx: Transaction) -> bool:
    """Buggy verifier: checks sizes and signature but never checks chain_id.

    Used only to show what a chain that forgets the chain_id rule would
    accept.  Real validation must call check_stateless / validate_block.
    """
    try:
        scheme = get_scheme(tx.scheme)
    except Exception:
        return False
    if len(tx.public_key) != scheme.public_key_size:
        return False
    if len(tx.signature) != scheme.signature_size:
        return False
    if tx.amount == 0:
        return False
    return verify_transaction(tx)


def _cross_chain_case(wallet: Wallet, scheme_name: str) -> dict[str, Any]:
    tx = wallet.transfer(RECIPIENT, DEMO_AMOUNT, DEMO_NONCE, chain_id=CHAIN_ID)

    # The transaction is valid on the chain it was signed for.
    signed_chain_check_passed = True
    try:
        check_stateless(tx)
    except InvalidTransactionError:
        signed_chain_check_passed = False

    # The real validator on chain 2 rejects the chain_id mismatch.
    chain2_rejected = False
    chain2_error = None
    try:
        check_stateless_fields(tx, chain_id=2)
    except InvalidTransactionError as error:
        chain2_rejected = True
        chain2_error = str(error)

    # A naive validator that ignores chain_id would accept it.
    naive_accepts = _naive_verify_ignoring_chain_id(tx)

    # Relabelling chain_id to 2 changes the signed payload; signature breaks.
    relabelled = replace(tx, chain_id=2)
    relabelled_rejected = False
    relabelled_error = None
    relabelled_signature_valid = verify_transaction(relabelled)
    try:
        check_stateless(relabelled, chain_id=2)
    except InvalidTransactionError as error:
        relabelled_rejected = True
        relabelled_error = str(error)

    return {
        "scheme": scheme_name,
        "sender": tx.sender.hex(),
        "recipient": tx.recipient.hex(),
        "amount": tx.amount,
        "nonce": tx.nonce,
        "tx_id_hex": tx.tx_id.hex(),
        "signed_chain_id": tx.chain_id,
        "valid_on_signed_chain": signed_chain_check_passed,
        "rejected_on_chain_2": chain2_rejected,
        "chain_2_error": chain2_error,
        "naive_verifier_ignoring_chain_id_accepts": naive_accepts,
        "relabelled_chain_id_2_rejected": relabelled_rejected,
        "relabelled_chain_id_2_error": relabelled_error,
        "relabelled_signature_valid": relabelled_signature_valid,
        "relabelling_changes_tx_id": relabelled.tx_id != tx.tx_id,
    }


def _relabel_case(
    tx: Transaction, original_name: str, new_scheme: int, new_name: str
) -> dict[str, Any]:
    relabelled = replace(tx, scheme=new_scheme)
    fields_error = None
    try:
        check_stateless_fields(relabelled)
    except InvalidTransactionError as error:
        fields_error = str(error)
    signature_valid = verify_transaction(relabelled)
    accepted = fields_error is None and signature_valid
    return {
        "original_scheme": original_name,
        "new_scheme": new_name,
        "fields_error": fields_error,
        "signature_valid_under_new_scheme": signature_valid,
        "accepted": accepted,
        "payload_changed": relabelled.payload() != tx.payload(),
        "tx_id_changed": relabelled.tx_id != tx.tx_id,
    }


def run_demo(save_path: str | Path | None = None) -> dict[str, Any]:
    """Run all cross-chain/cross-scheme scenarios and optionally save JSON."""
    ecdsa_secret_int = GENESIS_DEMO_ECDSA_SECRETS[0]
    ecdsa_secret = ecdsa_secret_int.to_bytes(32, "big")
    eddsa_seed = GENESIS_DEMO_EDDSA_SEEDS[0]
    ecdsa_wallet = Wallet(ECDSA, ecdsa_secret)
    eddsa_wallet = Wallet(EDDSA, eddsa_seed)

    # --- 1. Cross-chain replay -------------------------------------------
    ecdsa_case = _cross_chain_case(ecdsa_wallet, "ECDSA")
    eddsa_case = _cross_chain_case(eddsa_wallet, "EdDSA")
    chain_cases = {"ECDSA": ecdsa_case, "EdDSA": eddsa_case}
    cross_chain_ok = all(
        case["valid_on_signed_chain"]
        and case["rejected_on_chain_2"]
        and case["chain_2_error"] is not None
        and "chain_id" in case["chain_2_error"]
        and case["naive_verifier_ignoring_chain_id_accepts"]
        and case["relabelled_chain_id_2_rejected"]
        and not case["relabelled_signature_valid"]
        and case["relabelling_changes_tx_id"]
        for case in chain_cases.values()
    )

    # --- 2. Cross-scheme relabelling -------------------------------------
    ecdsa_tx = ecdsa_wallet.transfer(
        RECIPIENT, DEMO_AMOUNT, DEMO_NONCE, chain_id=CHAIN_ID
    )
    eddsa_tx = eddsa_wallet.transfer(
        RECIPIENT, DEMO_AMOUNT, DEMO_NONCE, chain_id=CHAIN_ID
    )
    ecdsa_to_eddsa = _relabel_case(ecdsa_tx, "ECDSA", EDDSA, "EdDSA")
    eddsa_to_ecdsa = _relabel_case(eddsa_tx, "EdDSA", ECDSA, "ECDSA")
    relabel_cases = [ecdsa_to_eddsa, eddsa_to_ecdsa]
    relabel_ok = all(
        not case["accepted"]
        and not case["signature_valid_under_new_scheme"]
        and case["fields_error"] is not None
        and case["payload_changed"]
        for case in relabel_cases
    )

    # --- 3. Raw signature cross-verification -----------------------------
    ecdsa_pub = public_key_from_private(ecdsa_secret_int)
    ecdsa_sig = ecdsa_sign(DEMO_MESSAGE, ecdsa_secret_int)
    eddsa_pub = eddsa.public_key(eddsa_seed)
    eddsa_sig = eddsa.sign(eddsa_seed, DEMO_MESSAGE)

    raw = {
        "message_utf8": DEMO_MESSAGE.decode(),
        "ecdsa_public_key_hex": ecdsa_pub.hex(),
        "ecdsa_signature_hex": ecdsa_sig.hex(),
        "eddsa_public_key_hex": eddsa_pub.hex(),
        "eddsa_signature_hex": eddsa_sig.hex(),
        "ecdsa_signature_verifies_as_ecdsa": ecdsa_verify(
            DEMO_MESSAGE, ecdsa_sig, ecdsa_pub
        ),
        "eddsa_signature_verifies_as_eddsa": eddsa.verify(
            eddsa_pub, DEMO_MESSAGE, eddsa_sig
        ),
        "ecdsa_signature_verifies_as_eddsa": eddsa.verify(
            eddsa_pub, DEMO_MESSAGE, ecdsa_sig
        ),
        "eddsa_signature_verifies_as_ecdsa": ecdsa_verify(
            DEMO_MESSAGE, eddsa_sig, ecdsa_pub
        ),
    }
    raw_ok = bool(
        raw["ecdsa_signature_verifies_as_ecdsa"]
        and raw["eddsa_signature_verifies_as_eddsa"]
        and not raw["ecdsa_signature_verifies_as_eddsa"]
        and not raw["eddsa_signature_verifies_as_ecdsa"]
    )

    results: dict[str, Any] = {
        "cross_chain_replay": {
            "signed_chain_id": CHAIN_ID,
            "target_chain_id": 2,
            "cases": chain_cases,
            "all_cases_ok": cross_chain_ok,
        },
        "cross_scheme_relabel": {
            "cases": relabel_cases,
            "all_cases_ok": relabel_ok,
        },
        "raw_signature_cross_verification": {**raw, "demo_ok": raw_ok},
        "all_expectations_met": bool(cross_chain_ok and relabel_ok and raw_ok),
    }

    print("Cross-chain / cross-scheme replay demo")
    print("=" * 58)
    print("1) Cross-chain replay (chain 1 -> chain 2)")
    for name, case in chain_cases.items():
        print(
            f"   {name}: valid on chain 1={case['valid_on_signed_chain']}, "
            f"rejected on chain 2={case['rejected_on_chain_2']}, "
            f"naive ignore-chain-id accepts="
            f"{case['naive_verifier_ignoring_chain_id_accepts']}"
        )
    print("2) Cross-scheme relabelling")
    for case in relabel_cases:
        print(
            f"   {case['original_scheme']} -> {case['new_scheme']}: "
            f"rejected={not case['accepted']} ({case['fields_error']})"
        )
    print("3) Raw signatures under the wrong scheme")
    print(
        f"   ECDSA sig as EdDSA = {raw['ecdsa_signature_verifies_as_eddsa']}; "
        f"EdDSA sig as ECDSA = {raw['eddsa_signature_verifies_as_ecdsa']}"
    )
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
        help="do not write results/cross_scheme_replay_results.json",
    )
    args = parser.parse_args(argv)
    output = (
        None
        if args.no_save
        else RESULTS_DIR / "cross_scheme_replay_results.json"
    )
    run_demo(output)


if __name__ == "__main__":
    main()
