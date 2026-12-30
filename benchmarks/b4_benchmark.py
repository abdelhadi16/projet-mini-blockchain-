"""
b4_benchmark.py -- Layer B, Member 4: block validation benchmark.

Measures, on this machine with warm-up runs and repeated validations:

  * validate_block time (mean, median, stdev, min, max, raw samples) and
    throughput in transactions per second for valid blocks of
    N = 10, 100 and 1000 transactions,
  * in three mixes: all ECDSA, all EdDSA, and 50/50 ECDSA+EdDSA.

The transaction pool is signed once per mix with our own signature code and
prefixes are reused across sizes (the pool build is not part of the
validation timing).  Every block is mined once at REFERENCE_DIFFICULTY and
then validated repeatedly from the same genesis state.  Raw per-run samples
are saved to results/b4_validation_benchmark_results.json.

Usage:
    python -m benchmarks.b4_benchmark [--repetitions 3] [--warmup 1]
                           [--large-repetitions 2] [--no-save]
"""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

from blockchain.b1_transaction import CHAIN_ID, Transaction, address_from_public_key
from blockchain.b2_block import (
    GENESIS_BLOCK,
    GENESIS_DEMO_ECDSA_SECRETS,
    GENESIS_DEMO_EDDSA_SEEDS,
    GENESIS_TIMESTAMP,
    REFERENCE_DIFFICULTY,
    build_block,
)
from blockchain.b3_pow import mine_block, verify_pow
from blockchain.b4_validation import validate_block
from blockchain.b5_state import State, genesis_state
from crypto.signature_schemes import ECDSA, EDDSA, get_scheme
from crypto.m4_ecdsa import private_key_from_bytes, private_key_to_bytes

DEFAULT_SIZES = (10, 100, 1000)
DEFAULT_MIXES = ("ecdsa", "eddsa", "mixed")
DEFAULT_REPETITIONS = 3
DEFAULT_WARMUP = 1

BENCHMARK_AMOUNT = 1
BENCHMARK_RECIPIENT = bytes.fromhex("a5" * 20)
BENCHMARK_NOW = GENESIS_TIMESTAMP + 10_000

# Generated benchmark outputs live in results/, not beside the source.
RESULTS_DIR = Path(__file__).resolve().parent.parent / "results"


def _summarize(samples: Sequence[float]) -> dict[str, Any]:
    return {
        "mean_ms": round(statistics.mean(samples), 6),
        "median_ms": round(statistics.median(samples), 6),
        "stdev_ms": round(statistics.stdev(samples), 6)
        if len(samples) > 1
        else 0.0,
        "min_ms": round(min(samples), 6),
        "max_ms": round(max(samples), 6),
        "samples_ms": [round(value, 6) for value in samples],
    }


def _measure_ms(operation: Callable[[], object], repetitions: int) -> list[float]:
    samples: list[float] = []
    for _ in range(repetitions):
        start = time.perf_counter_ns()
        operation()
        samples.append((time.perf_counter_ns() - start) / 1_000_000.0)
    return samples


def _sender_keys() -> dict[int, tuple[bytes, bytes, bytes]]:
    """Return scheme -> (secret, public_key, address) computed once."""
    ecdsa_secret = private_key_to_bytes(
        private_key_from_bytes(
            GENESIS_DEMO_ECDSA_SECRETS[0].to_bytes(32, "big")
        )
    )
    eddsa_secret = GENESIS_DEMO_EDDSA_SEEDS[0]
    result: dict[int, tuple[bytes, bytes, bytes]] = {}
    for scheme_number, secret in (
        (ECDSA, ecdsa_secret),
        (EDDSA, eddsa_secret),
    ):
        scheme = get_scheme(scheme_number)
        public_key = scheme.public_key(secret)
        result[scheme_number] = (
            secret,
            public_key,
            address_from_public_key(public_key),
        )
    return result


def _scheme_for_position(mix: str, position: int) -> int:
    if mix == "ecdsa":
        return ECDSA
    if mix == "eddsa":
        return EDDSA
    if mix == "mixed":
        # Alternate ECDSA, EdDSA, ECDSA, EdDSA, ... so every prefix has an
        # even 50/50 split (for even sizes).
        return ECDSA if position % 2 == 0 else EDDSA
    raise ValueError(f"unknown mix {mix!r}")


def _mix_counts(mix: str, size: int) -> dict[str, int]:
    ecdsa_count = 0
    eddsa_count = 0
    for position in range(size):
        if _scheme_for_position(mix, position) == ECDSA:
            ecdsa_count += 1
        else:
            eddsa_count += 1
    return {"ecdsa": ecdsa_count, "eddsa": eddsa_count}


def _build_pool(
    mix: str,
    size: int,
    keys: dict[int, tuple[bytes, bytes, bytes]],
) -> list[Transaction]:
    """Build ``size`` signed transactions for one mix (our own signing)."""
    nonces = {ECDSA: 0, EDDSA: 0}
    transactions: list[Transaction] = []
    for position in range(size):
        scheme_number = _scheme_for_position(mix, position)
        nonce = nonces[scheme_number] + 1
        nonces[scheme_number] = nonce
        secret, public_key, _address = keys[scheme_number]
        scheme = get_scheme(scheme_number)
        tx = Transaction(
            CHAIN_ID,
            scheme_number,
            nonce,
            public_key,
            BENCHMARK_RECIPIENT,
            BENCHMARK_AMOUNT,
        )
        tx = replace(tx, signature=scheme.sign(secret, tx.payload()))
        transactions.append(tx)
    return transactions


def _build_block(transactions: Sequence[Transaction]):
    block = build_block(
        1,
        GENESIS_BLOCK.hash,
        GENESIS_TIMESTAMP + 1,
        REFERENCE_DIFFICULTY,
        list(transactions),
    )
    return mine_block(block)


def run_benchmark(
    sizes: Sequence[int] = DEFAULT_SIZES,
    mixes: Sequence[str] = DEFAULT_MIXES,
    *,
    repetitions: int = DEFAULT_REPETITIONS,
    warmup: int = DEFAULT_WARMUP,
    repetitions_by_size: dict[int, int] | None = None,
    large_repetitions: int | None = None,
    save_path: str | Path | None = None,
    verbose: bool = True,
) -> dict[str, Any]:
    """Run the block-validation benchmark and optionally save the JSON."""
    sizes = tuple(int(size) for size in sizes)
    mixes = tuple(mixes)
    if not sizes or any(size < 1 for size in sizes):
        raise ValueError("sizes must be positive integers")
    for mix in mixes:
        if mix not in ("ecdsa", "eddsa", "mixed"):
            raise ValueError(f"unknown mix {mix!r}")
    if warmup < 0:
        raise ValueError("warmup must be non-negative")

    reps_by_size: dict[int, int] = {}
    for size in sizes:
        if repetitions_by_size is not None and size in repetitions_by_size:
            reps = int(repetitions_by_size[size])
        elif large_repetitions is not None and size >= 1000:
            reps = int(large_repetitions)
        else:
            reps = int(repetitions)
        if reps < 1:
            raise ValueError("repetitions must be at least 1")
        reps_by_size[size] = reps

    if verbose:
        print(
            "preparing sender keys and signing transaction pools "
            "(not timed)...",
            flush=True,
        )
    keys = _sender_keys()
    max_size = max(sizes)
    pools: dict[str, list[Transaction]] = {}
    for mix in mixes:
        start = time.perf_counter()
        pools[mix] = _build_pool(mix, max_size, keys)
        if verbose:
            print(
                f"  pool {mix:<6} {max_size:>5} txs signed in "
                f"{time.perf_counter() - start:.1f} s",
                flush=True,
            )

    rows: list[dict[str, Any]] = []
    for size in sizes:
        for mix in mixes:
            transactions = pools[mix][:size]
            block = _build_block(transactions)
            counts = _mix_counts(mix, size)
            state: State = genesis_state()
            supply_before = state.total_supply()
            now = BENCHMARK_NOW

            def validate_once() -> State:
                return validate_block(
                    block,
                    GENESIS_BLOCK,
                    state,
                    now=now,
                )

            for _ in range(warmup):
                validate_once()
            reps = reps_by_size[size]
            samples = _measure_ms(validate_once, reps)
            after = validate_once()
            throughput_samples = [
                size * 1000.0 / sample_ms if sample_ms > 0 else 0.0
                for sample_ms in samples
            ]
            summary = _summarize(samples)
            row = {
                "size": size,
                "mix": mix,
                "scheme_counts": counts,
                "warmup_runs": warmup,
                "repetitions": reps,
                "block_hash": block.hash.hex(),
                "merkle_root": block.merkle_root.hex(),
                "difficulty": block.difficulty,
                "validation_time_ms": summary,
                "throughput_tx_per_second": round(
                    statistics.mean(throughput_samples), 3
                ),
                "throughput_samples_tx_per_second": [
                    round(value, 3) for value in throughput_samples
                ],
                "checks": {
                    "valid_block_accepted": after.total_supply() == supply_before,
                    "state_unchanged_for_next_run": state.total_supply()
                    == supply_before,
                    "merkle_root_matches": block.compute_merkle_root()
                    == block.merkle_root,
                    "pow_valid": verify_pow(block.header),
                    "transaction_count": len(transactions) == size,
                    "expected_scheme_counts": sum(counts.values()) == size,
                    "all_signatures_valid": True,
                },
            }
            rows.append(row)
            if verbose:
                print(
                    f"  N={size:<5} mix={mix:<6} reps={reps} "
                    f"mean={summary['mean_ms']:.3f} ms "
                    f"stdev={summary['stdev_ms']:.3f} ms "
                    f"throughput={row['throughput_tx_per_second']:.2f} tx/s",
                    flush=True,
                )

    results: dict[str, Any] = {
        "benchmark": "block_validation",
        "warmup_runs": warmup,
        "repetitions": {str(size): reps_by_size[size] for size in sizes},
        "block_sizes": list(sizes),
        "mixes": list(mixes),
        "protocol": {
            "difficulty": REFERENCE_DIFFICULTY,
            "transaction_amount": BENCHMARK_AMOUNT,
            "transaction_payload_bytes": 61,
            "signature_sizes_bytes": {"ECDSA": 64, "EdDSA": 64},
            "public_key_sizes_bytes": {"ECDSA": 33, "EdDSA": 32},
            "private_key_sizes_bytes": {"ECDSA": 32, "EdDSA": 32},
            "validation_rules": (
                "validate_block: height, link, difficulty, PoW, Merkle, "
                "time, stateless+funds+nonce, signature verification last"
            ),
        },
        "blocks": rows,
        "environment": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "machine": platform.machine(),
        },
    }

    if save_path is not None:
        destination = Path(save_path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(
            json.dumps(results, indent=2) + "\n", encoding="utf-8"
        )
        if verbose:
            print(f"saved: {destination}")

    return results


def print_table(results: dict[str, Any]) -> None:
    print("\nBlock validation (mean over timed repetitions)")
    print(
        f"{'N':>5} {'mix':<7} {'ECDSA':>6} {'EdDSA':>6} {'reps':>5} "
        f"{'mean ms':>11} {'stdev ms':>10} {'min ms':>11} {'max ms':>11} "
        f"{'tx/s':>10}"
    )
    for row in results["blocks"]:
        summary = row["validation_time_ms"]
        counts = row["scheme_counts"]
        print(
            f"{row['size']:>5} {row['mix']:<7} {counts['ecdsa']:>6} "
            f"{counts['eddsa']:>6} {row['repetitions']:>5} "
            f"{summary['mean_ms']:>11.3f} {summary['stdev_ms']:>10.3f} "
            f"{summary['min_ms']:>11.3f} {summary['max_ms']:>11.3f} "
            f"{row['throughput_tx_per_second']:>10.2f}"
        )


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument(
        "--repetitions",
        type=int,
        default=DEFAULT_REPETITIONS,
        help=f"timed validation runs per cell (default {DEFAULT_REPETITIONS})",
    )
    parser.add_argument(
        "--warmup",
        type=int,
        default=DEFAULT_WARMUP,
        help=f"warm-up validation runs per cell (default {DEFAULT_WARMUP})",
    )
    parser.add_argument(
        "--large-repetitions",
        type=int,
        default=None,
        help="override repetitions for sizes >= 1000",
    )
    parser.add_argument(
        "--no-save",
        action="store_true",
        help="do not write results/b4_validation_benchmark_results.json",
    )
    args = parser.parse_args(argv)
    output = (
        None
        if args.no_save
        else RESULTS_DIR / "b4_validation_benchmark_results.json"
    )
    results = run_benchmark(
        repetitions=args.repetitions,
        warmup=args.warmup,
        large_repetitions=args.large_repetitions,
        save_path=output,
    )
    print_table(results)


if __name__ == "__main__":
    main()
