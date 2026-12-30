"""
attacks/double_spend.py -- Layer B: double-spend and overspend inside one
block.

A block is validated transaction by transaction on a working copy of the
account state (see b4_validation.validate_block).  Three scenarios with the
first genesis ECDSA account (Alice, starting balance 1,000,000) show why the
block-level state rules are necessary:

  1. Same-nonce double spend.  Alice signs two payments of 400,000 -- one to
     Bob and one to Carol -- both carrying nonce 1.  Each transaction is
     individually well formed, signed and affordable from the starting state,
     and after the first payment Alice still has 600,000, so the second
     transaction passes the funds rule and fails with code NONCE on the
     second transaction: Alice's account nonce is 1, so the expected next
     nonce is 2.

  2. Sequential overspend.  Alice signs a payment of 600,000 with nonce 1
     and a second payment of 600,000 with the correct next nonce 2.  Both
     signatures and nonces are valid, but after the first payment Alice has
     only 400,000 left, so the block fails validation with code FUNDS on the
     second transaction.

  3. Honest baseline.  A block containing only the nonce-1 payment validates:
     the returned post-block state shows Alice debited (1,000,000 -> 400,000),
     Bob credited (1,000,000 -> 1,600,000), Alice's account nonce = 1 and the
     total supply unchanged (4,000,000).

In both attack scenarios validation works on a copy of the state and raises
a typed ValidationError before the block is committed, so the caller's state
is unchanged and no money is created or moved.

Results are written to results/double_spend_results.json.

Usage:
    python -m attacks.double_spend            # run demo, save results JSON
    python attacks/double_spend.py            # same, directly
    python -m attacks.double_spend --no-save  # run demo without writing
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

# Allow both `python -m attacks.double_spend` and direct execution.
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from blockchain.b1_transaction import (
    Wallet,
    check_stateless,
)
from blockchain.b2_block import (
    GENESIS_BLOCK,
    GENESIS_DEMO_ECDSA_SECRETS,
    REFERENCE_DIFFICULTY,
    build_block,
)
from blockchain.b3_pow import mine_block
from blockchain.b4_validation import ValidationError, validate_block
from blockchain.b5_state import (
    InsufficientFundsError,
    InvalidNonceError,
    State,
    genesis_state,
)
from crypto.signature_schemes import ECDSA

RESULTS_DIR = _REPO_ROOT / "results"

# Alice: first genesis ECDSA account (balance 1,000,000 in GENESIS_ALLOCATION).
ALICE = Wallet(ECDSA, GENESIS_DEMO_ECDSA_SECRETS[0].to_bytes(32, "big"))
ALICE_ADDRESS = ALICE.address
# Two other genesis accounts, used as recipients.
BOB_ADDRESS = bytes.fromhex("4c98afd617dc61c12995e7cd96067f2c4c29fd97")
CAROL_ADDRESS = bytes.fromhex("6c8f8607dbe87077a62a2990ce07d94aaf749df7")

SAME_NONCE_AMOUNT = 400_000   # affordable after the first payment (600,000 left)
OVERSPEND_AMOUNT = 600_000    # second 600,000 payment exceeds the 400,000 left
NOW = GENESIS_BLOCK.timestamp + 10_000


def _mined_block(transactions: Sequence[Any]) -> Any:
    block = build_block(
        1,
        GENESIS_BLOCK.hash,
        GENESIS_BLOCK.timestamp + 1,
        REFERENCE_DIFFICULTY,
        list(transactions),
    )
    return mine_block(block)


def _attempt_validation(
    state: State, block: Any
) -> tuple[str | None, str | None, State | None]:
    try:
        new_state = validate_block(block, GENESIS_BLOCK, state, now=NOW)
    except ValidationError as error:
        return error.code, str(error), None
    return None, None, new_state


def _stateless_ok(tx: Any) -> bool:
    try:
        check_stateless(tx)
    except Exception:
        return False
    return True


def run_demo(save_path: str | Path | None = None) -> dict[str, Any]:
    """Run the three double-spend/overspend scenarios and optionally save JSON."""
    tx_same_nonce_to_bob = ALICE.transfer(BOB_ADDRESS, SAME_NONCE_AMOUNT, 1)
    tx_same_nonce_to_carol = ALICE.transfer(CAROL_ADDRESS, SAME_NONCE_AMOUNT, 1)
    tx_n1_to_bob = ALICE.transfer(BOB_ADDRESS, OVERSPEND_AMOUNT, 1)
    tx_n2_to_carol = ALICE.transfer(CAROL_ADDRESS, OVERSPEND_AMOUNT, 2)

    # ------------------------------------------------------------------
    # Scenario 1: two transactions with the same nonce in one block ----
    # ------------------------------------------------------------------
    state1 = genesis_state()
    before1 = state1.copy()
    alice_before1 = state1.balance(ALICE_ADDRESS)
    both_stateless_valid = _stateless_ok(tx_same_nonce_to_bob) and _stateless_ok(
        tx_same_nonce_to_carol
    )
    each_valid_alone = True
    try:
        state1.check(tx_same_nonce_to_bob)   # check() never mutates the state
        state1.check(tx_same_nonce_to_carol)
    except (InsufficientFundsError, InvalidNonceError):
        each_valid_alone = False

    block_same_nonce = _mined_block(
        [tx_same_nonce_to_bob, tx_same_nonce_to_carol]
    )
    code1, error1, _ = _attempt_validation(state1, block_same_nonce)
    same_nonce = {
        "description": (
            "two signed 400000 payments with nonce 1 in one block: "
            "rejected with NONCE"
        ),
        "alice_address": ALICE_ADDRESS.hex(),
        "amount_per_payment": SAME_NONCE_AMOUNT,
        "transaction_nonces": [1, 1],
        "tx_to_bob_tx_id": tx_same_nonce_to_bob.tx_id.hex(),
        "tx_to_carol_tx_id": tx_same_nonce_to_carol.tx_id.hex(),
        "block_transaction_count": 2,
        "block_mined": True,
        "each_individually_stateless_valid": both_stateless_valid,
        "each_individually_valid_from_start_state": each_valid_alone,
        "rejected": code1 is not None,
        "error_code": code1,
        "error": error1,
        "rejected_transaction_position": 1,
        "state_unchanged": state1 == before1,
        "alice_balance_before": alice_before1,
        "alice_balance_after_rejected_block": state1.balance(ALICE_ADDRESS),
        "total_supply_before": before1.total_supply(),
        "total_supply_after": state1.total_supply(),
        "total_supply_constant": state1.total_supply() == before1.total_supply(),
    }
    same_nonce["demo_ok"] = bool(
        same_nonce["each_individually_stateless_valid"]
        and same_nonce["each_individually_valid_from_start_state"]
        and same_nonce["rejected"]
        and same_nonce["error_code"] == "NONCE"
        and same_nonce["state_unchanged"]
        and same_nonce["total_supply_constant"]
        and same_nonce["alice_balance_after_rejected_block"] == alice_before1
        and (alice_before1 - SAME_NONCE_AMOUNT) >= SAME_NONCE_AMOUNT
        and "expected 2, got 1" in (same_nonce["error"] or "")
    )

    # ------------------------------------------------------------------
    # Scenario 2: correct sequential nonces but overspend in one block -
    # ------------------------------------------------------------------
    state2 = genesis_state()
    before2 = state2.copy()
    alice_before2 = state2.balance(ALICE_ADDRESS)
    tx1_ok = _stateless_ok(tx_n1_to_bob)
    tx2_ok = _stateless_ok(tx_n2_to_carol)
    state2.check(tx_n1_to_bob)

    # Applying tx1 alone leaves Alice with less than tx2 tries to spend.
    working = state2.copy()
    working.apply(tx_n1_to_bob)
    balance_after_first = working.balance(ALICE_ADDRESS)
    second_fails_funds = False
    try:
        working.apply(tx_n2_to_carol)
    except InsufficientFundsError:
        second_fails_funds = True

    block_overspend = _mined_block([tx_n1_to_bob, tx_n2_to_carol])
    code2, error2, _ = _attempt_validation(state2, block_overspend)
    sequential = {
        "description": (
            "correct nonces 1 then 2 but two 600000 payments: rejected with FUNDS"
        ),
        "alice_address": ALICE_ADDRESS.hex(),
        "amount_per_payment": OVERSPEND_AMOUNT,
        "transaction_nonces": [1, 2],
        "tx1_tx_id": tx_n1_to_bob.tx_id.hex(),
        "tx2_tx_id": tx_n2_to_carol.tx_id.hex(),
        "block_transaction_count": 2,
        "block_mined": True,
        "both_stateless_checks_passed": tx1_ok and tx2_ok,
        "alice_balance_before": alice_before2,
        "alice_balance_after_first_payment_if_applied": balance_after_first,
        "second_payment_amount": OVERSPEND_AMOUNT,
        "second_payment_shortfall": OVERSPEND_AMOUNT - balance_after_first,
        "second_payment_rejected_with_funds_when_applied_after_first": (
            second_fails_funds
        ),
        "rejected": code2 is not None,
        "error_code": code2,
        "error": error2,
        "rejected_transaction_position": 1,
        "state_unchanged": state2 == before2,
        "alice_balance_after_rejected_block": state2.balance(ALICE_ADDRESS),
        "total_supply_before": before2.total_supply(),
        "total_supply_after": state2.total_supply(),
        "total_supply_constant": state2.total_supply() == before2.total_supply(),
    }
    sequential["demo_ok"] = bool(
        sequential["both_stateless_checks_passed"]
        and sequential["second_payment_rejected_with_funds_when_applied_after_first"]
        and sequential["rejected"]
        and sequential["error_code"] == "FUNDS"
        and sequential["state_unchanged"]
        and sequential["total_supply_constant"]
        and "cannot spend 600000" in (sequential["error"] or "")
    )

    # ------------------------------------------------------------------
    # Scenario 3: honest baseline block with only the nonce-1 payment --
    # ------------------------------------------------------------------
    state3 = genesis_state()
    before3 = state3.copy()
    block_honest = _mined_block([tx_n1_to_bob])
    code3, error3, after3 = _attempt_validation(state3, block_honest)
    accepted = code3 is None and after3 is not None
    baseline = {
        "description": (
            "single nonce-1 payment block validates and conserves total supply"
        ),
        "block_transaction_count": 1,
        "block_mined": True,
        "accepted": accepted,
        "error_code": code3,
        "error": error3,
        "input_state_unchanged": state3 == before3,
        "alice_balance_before": before3.balance(ALICE_ADDRESS),
        "alice_balance_after": (
            after3.balance(ALICE_ADDRESS) if after3 is not None else None
        ),
        "bob_balance_before": before3.balance(BOB_ADDRESS),
        "bob_balance_after": (
            after3.balance(BOB_ADDRESS) if after3 is not None else None
        ),
        "alice_nonce_after": (
            after3.nonce(ALICE_ADDRESS) if after3 is not None else None
        ),
        "total_supply_before": before3.total_supply(),
        "total_supply_after": (
            after3.total_supply() if after3 is not None else None
        ),
        "total_supply_constant": (
            after3 is not None
            and after3.total_supply() == before3.total_supply()
        ),
    }
    baseline["demo_ok"] = bool(
        baseline["accepted"]
        and baseline["input_state_unchanged"]
        and baseline["alice_balance_after"]
        == before3.balance(ALICE_ADDRESS) - OVERSPEND_AMOUNT
        and baseline["bob_balance_after"]
        == before3.balance(BOB_ADDRESS) + OVERSPEND_AMOUNT
        and baseline["alice_nonce_after"] == 1
        and baseline["total_supply_constant"]
    )

    results: dict[str, Any] = {
        "alice_address": ALICE_ADDRESS.hex(),
        "recipient_bob": BOB_ADDRESS.hex(),
        "recipient_carol": CAROL_ADDRESS.hex(),
        "same_nonce_amount": SAME_NONCE_AMOUNT,
        "overspend_amount": OVERSPEND_AMOUNT,
        "same_nonce_double_spend": same_nonce,
        "sequential_overspend": sequential,
        "honest_baseline": baseline,
        "all_expectations_met": bool(
            same_nonce["demo_ok"]
            and sequential["demo_ok"]
            and baseline["demo_ok"]
        ),
    }

    print("Block double-spend / overspend demo")
    print("=" * 58)
    print("1) Same-nonce double spend in one block")
    print(
        f"   each tx individually valid = "
        f"{same_nonce['each_individually_stateless_valid']} / "
        f"{same_nonce['each_individually_valid_from_start_state']}"
    )
    print(
        f"   block rejected = {same_nonce['rejected']} "
        f"({same_nonce['error_code']}: {same_nonce['error']})"
    )
    print(
        f"   state unchanged = {same_nonce['state_unchanged']}, "
        f"total supply constant = {same_nonce['total_supply_constant']}"
    )
    print("2) Sequential overspend (nonces 1 then 2)")
    print(
        f"   block rejected = {sequential['rejected']} "
        f"({sequential['error_code']}: {sequential['error']})"
    )
    print(
        f"   state unchanged = {sequential['state_unchanged']}, "
        f"total supply constant = {sequential['total_supply_constant']}"
    )
    print("3) Honest baseline block")
    print(
        f"   accepted = {baseline['accepted']}, Alice balance "
        f"{baseline['alice_balance_before']} -> {baseline['alice_balance_after']}, "
        f"Bob balance {baseline['bob_balance_before']} -> "
        f"{baseline['bob_balance_after']}"
    )
    print(
        f"   total supply {baseline['total_supply_before']} -> "
        f"{baseline['total_supply_after']} "
        f"(constant={baseline['total_supply_constant']})"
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
        help="do not write results/double_spend_results.json",
    )
    args = parser.parse_args(argv)
    output = (
        None
        if args.no_save
        else RESULTS_DIR / "double_spend_results.json"
    )
    run_demo(output)


if __name__ == "__main__":
    main()
