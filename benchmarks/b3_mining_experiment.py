"""
b3_mining_experiment.py -- Layer B, Member 1 (Elhadi): the mining experiment.

Mathematical reminder: at difficulty d each hash succeeds independently with
probability p = 2^(-d), so the number of hashes X until the first success is
geometric:  P(X = k) = (1-p)^(k-1) * p,  E[X] = 1/p = 2^d,
Var(X) = (1-p)/p^2 = 2^(2d) - 2^d.

This script mines many blocks at small difficulties 1..8 and compares the
measured mean number of hashes with the theoretical 2^d.  Raw results are
written to results/b3_mining_results.json.

Usage:
    python -m benchmarks.b3_mining_experiment [--trials 300] [--seed 2026]
"""

from __future__ import annotations

import argparse
import json
import math
import random
import statistics
from pathlib import Path

from blockchain.b2_block import BlockHeader, header_hash
from blockchain.b3_pow import pow_target

# Generated experiment outputs live in results/, not beside the source.
RESULTS_DIR = Path(__file__).resolve().parent.parent / "results"

DIFFICULTIES = (1, 2, 3, 4, 5, 6, 7, 8)
TRIALS_PER_DIFFICULTY = 300
BASE_TIMESTAMP = 1_700_000_000


def _hashes_to_mine(header: BlockHeader) -> tuple[BlockHeader, int]:
    """Mine ``header`` and return (mined header, number of hashes tried)."""
    target = pow_target(header.difficulty)
    nonce = header.pow_nonce
    timestamp = header.timestamp
    attempts = 0
    while True:
        candidate = BlockHeader(
            index=header.index,
            prev_hash=header.prev_hash,
            merkle_root=header.merkle_root,
            timestamp=timestamp,
            difficulty=header.difficulty,
            pow_nonce=nonce,
        )
        attempts += 1
        if int.from_bytes(header_hash(candidate), "big") < target:
            return candidate, attempts
        nonce += 1
        if nonce >= 1 << 64:
            nonce = 0
            timestamp += 1


def run_experiment(
    trials_per_difficulty: int = TRIALS_PER_DIFFICULTY,
    seed: int = 2026,
    save_path: str | Path | None = None,
) -> dict:
    rng = random.Random(seed)
    rows = []
    print(
        f"{'d':>2}  {'trials':>6}  {'mean':>9}  {'2^d':>6}  "
        f"{'mean/2^d':>8}  {'std':>9}  {'theory_std':>10}"
    )
    for difficulty in DIFFICULTIES:
        hashes = []
        for trial in range(trials_per_difficulty):
            prev = rng.randbytes(32)
            root = rng.randbytes(32)
            header = BlockHeader(
                index=trial + 1,
                prev_hash=prev,
                merkle_root=root,
                timestamp=BASE_TIMESTAMP + trial,
                difficulty=difficulty,
                pow_nonce=0,
            )
            _, attempts = _hashes_to_mine(header)
            hashes.append(attempts)

        mean = statistics.mean(hashes)
        std = statistics.stdev(hashes) if len(hashes) > 1 else 0.0
        theory_mean = 2**difficulty
        theory_std = math.sqrt(theory_mean * (theory_mean - 1))
        row = {
            "difficulty": difficulty,
            "trials": trials_per_difficulty,
            "mean_hashes": round(mean, 3),
            "theoretical_mean": theory_mean,
            "mean_over_theoretical": round(mean / theory_mean, 4),
            "std_hashes": round(std, 3),
            "theoretical_std": round(theory_std, 3),
            "min_hashes": min(hashes),
            "max_hashes": max(hashes),
        }
        rows.append(row)
        print(
            f"{difficulty:>2}  {trials_per_difficulty:>6}  {mean:>9.3f}  "
            f"{theory_mean:>6}  {mean / theory_mean:>8.3f}  {std:>9.3f}  "
            f"{theory_std:>10.3f}"
        )

    results = {
        "seed": seed,
        "trials_per_difficulty": trials_per_difficulty,
        "results": rows,
    }
    if save_path is not None:
        destination = Path(save_path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(
            json.dumps(results, indent=2) + "\n", encoding="utf-8"
        )
        print(f"saved: {destination}")
    return results


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument("--trials", type=int, default=TRIALS_PER_DIFFICULTY)
    parser.add_argument("--seed", type=int, default=2026)
    args = parser.parse_args(argv)
    output = RESULTS_DIR / "b3_mining_results.json"
    run_experiment(args.trials, args.seed, output)


if __name__ == "__main__":
    main()
