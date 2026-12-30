"""
attacks/replay_demo.py -- Layer B, Member 2: replay attack demonstration.

Three scenarios with the same captured transaction (Alice -> Bob):

  1. A toy ledger *without* nonces: the captured signed transaction is
     rebroadcast until Alice's balance is drained (the signature stays
     valid because the payload never changes).
  2. The real ledger (State from b5_state): the first submission is
     accepted, the rebroadcast is rejected with NONCE and the balances do
     not change, so the transaction executes at most once.
  3. An attacker edits the nonce of the captured transaction: verification
     fails because the nonce is part of the signed payload.

Raw results are saved to results/b5_replay_results.json.

Usage:
    python -m attacks.replay_demo [--no-save]     # or: python attacks/replay_demo.py
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any, Sequence

# Allow both `python -m attacks.replay_demo` and `python attacks/replay_demo.py`.
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from blockchain.b1_transaction import InvalidTransactionError, Wallet, check_stateless
from blockchain.b2_block import GENESIS_ALLOCATION, GENESIS_DEMO_EDDSA_SEEDS
from blockchain.b5_state import StateError, genesis_state
from crypto.signature_schemes import EDDSA

RESULTS_DIR = _REPO_ROOT / "results"


def run_demo() -> dict[str, Any]:
    """Run the three replay scenarios and return a JSON-serialisable report."""
    alice = Wallet(EDDSA, GENESIS_DEMO_EDDSA_SEEDS[0])
    bob = Wallet(EDDSA, GENESIS_DEMO_EDDSA_SEEDS[1])
    alice_start = GENESIS_ALLOCATION[alice.address]
    bob_start = GENESIS_ALLOCATION[bob.address]
    amount = 250_000

    # The captured transaction: Alice pays Bob 250,000 (nonce 1).
    captured = alice.transfer(bob.address, amount, 1)
    check_stateless(captured)

    # ------------------------------------------------------------------
    # Scenario 1: toy ledger with balances only (no nonces) -------------
    # ------------------------------------------------------------------
    toy = {alice.address: alice_start, bob.address: bob_start}

    def toy_apply(tx: Any) -> bool:
        if toy.get(tx.sender, 0) < tx.amount:
            return False
        toy[tx.sender] = toy.get(tx.sender, 0) - tx.amount
        toy[tx.recipient] = toy.get(tx.recipient, 0) + tx.amount
        return True

    toy_balance_history = [toy[alice.address]]
    accepted_replays = 0
    while toy_apply(captured):
        accepted_replays += 1
        toy_balance_history.append(toy[alice.address])
        if accepted_replays > 100:  # safety guard, never reached here
            raise AssertionError("toy ledger replay loop did not terminate")

    toy_drained = toy[alice.address] == 0
    scenario_1 = {
        "description": "toy ledger without nonces: rebroadcast drains Alice",
        "transaction_amount": amount,
        "alice_start_balance": alice_start,
        "alice_balance_after_each_accepted_application": toy_balance_history,
        "accepted_applications": accepted_replays,
        "rebroadcast_after_first_was_accepted": accepted_replays > 1,
        "alice_final_balance": toy[alice.address],
        "alice_drained": toy_drained,
        "toy_total_supply_after": sum(toy.values()),
    }

    # ------------------------------------------------------------------
    # Scenario 2: real ledger with account nonces -----------------------
    # ------------------------------------------------------------------
    ledger = genesis_state()
    alice_before = ledger.balance(alice.address)
    bob_before = ledger.balance(bob.address)
    supply_before = ledger.total_supply()

    check_stateless(captured)
    ledger.apply(captured)
    accepted_once = ledger.nonce(alice.address) == captured.nonce

    after_first = {
        "alice": ledger.balance(alice.address),
        "bob": ledger.balance(bob.address),
        "nonce": ledger.nonce(alice.address),
    }

    replay_rejected = False
    replay_error = None
    replay_error_code = None
    try:
        check_stateless(captured)  # signature is still valid
        ledger.apply(captured)
    except StateError as error:
        replay_rejected = True
        replay_error = str(error)
        replay_error_code = error.code

    scenario_2 = {
        "description": "real ledger rejects the rebroadcast with NONCE",
        "alice_before": alice_before,
        "bob_before": bob_before,
        "accepted_first_submission": accepted_once,
        "after_first_submission": after_first,
        "rebroadcast_rejected": replay_rejected,
        "rebroadcast_error_code": replay_error_code,
        "rebroadcast_error": replay_error,
        "alice_final_balance": ledger.balance(alice.address),
        "bob_final_balance": ledger.balance(bob.address),
        "alice_final_nonce": ledger.nonce(alice.address),
        "balances_unchanged_by_replay": (
            ledger.balance(alice.address) == after_first["alice"]
            and ledger.balance(bob.address) == after_first["bob"]
        ),
        "total_supply_before": supply_before,
        "total_supply_after": ledger.total_supply(),
        "total_supply_constant": ledger.total_supply() == supply_before,
    }

    # ------------------------------------------------------------------
    # Scenario 3: attacker edits the nonce of the captured transaction --
    # ------------------------------------------------------------------
    forged = replace(captured, nonce=captured.nonce + 1)
    edited_nonce_rejected = False
    forged_error = None
    try:
        check_stateless(forged)
    except InvalidTransactionError as error:
        edited_nonce_rejected = True
        forged_error = str(error)

    scenario_3 = {
        "description": "editing the nonce breaks the signature",
        "original_nonce": captured.nonce,
        "edited_nonce": forged.nonce,
        "edited_transaction_rejected": edited_nonce_rejected,
        "edited_transaction_error": forged_error,
        "signature_still_valid": not edited_nonce_rejected,
    }

    all_expectations_met = bool(
        scenario_1["rebroadcast_after_first_was_accepted"]
        and scenario_1["alice_drained"]
        and accepted_once
        and replay_rejected
        and replay_error_code == "NONCE"
        and scenario_2["balances_unchanged_by_replay"]
        and scenario_2["total_supply_constant"]
        and edited_nonce_rejected
    )

    return {
        "sender": alice.address.hex(),
        "recipient": bob.address.hex(),
        "scheme": "EdDSA",
        "captured_transaction": {
            "amount": captured.amount,
            "nonce": captured.nonce,
            "tx_id": captured.tx_id.hex(),
        },
        "scenario_1_toy_ledger_without_nonces": scenario_1,
        "scenario_2_real_ledger_rejects_replay": scenario_2,
        "scenario_3_attacker_edits_nonce": scenario_3,
        "all_expectations_met": all_expectations_met,
    }


def print_report(results: dict[str, Any]) -> None:
    s1 = results["scenario_1_toy_ledger_without_nonces"]
    s2 = results["scenario_2_real_ledger_rejects_replay"]
    s3 = results["scenario_3_attacker_edits_nonce"]
    print("Replay attack demo (Alice -> Bob, EdDSA)")
    print(
        f"captured tx: amount={results['captured_transaction']['amount']} "
        f"nonce={results['captured_transaction']['nonce']}"
    )
    print("\n1) Toy ledger without nonces")
    print(
        f"   Alice balance history: "
        f"{s1['alice_balance_after_each_accepted_application']} "
        f"(accepted {s1['accepted_applications']} times, drained={s1['alice_drained']})"
    )
    print("\n2) Real ledger with account nonces")
    print(
        f"   first submission accepted: Alice={s2['after_first_submission']['alice']}, "
        f"Bob={s2['after_first_submission']['bob']}, "
        f"nonce={s2['after_first_submission']['nonce']}"
    )
    print(
        f"   rebroadcast rejected: {s2['rebroadcast_rejected']} "
        f"({s2['rebroadcast_error_code']}: {s2['rebroadcast_error']})"
    )
    print(
        f"   total supply constant: {s2['total_supply_constant']} "
        f"({s2['total_supply_before']} -> {s2['total_supply_after']})"
    )
    print("\n3) Attacker edits the nonce")
    print(
        f"   nonce {s3['original_nonce']} -> {s3['edited_nonce']}: "
        f"rejected={s3['edited_transaction_rejected']} "
        f"({s3['edited_transaction_error']})"
    )
    print(f"\nall expectations met: {results['all_expectations_met']}")


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument(
        "--no-save",
        action="store_true",
        help="do not write results/b5_replay_results.json",
    )
    args = parser.parse_args(argv)
    results = run_demo()
    print_report(results)
    if not args.no_save:
        destination = RESULTS_DIR / "b5_replay_results.json"
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
        print(f"\nsaved: {destination}")


if __name__ == "__main__":
    main()
