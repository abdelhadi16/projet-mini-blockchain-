"""
eddsa_benchmark.py -- Layer M, Member 4 (Hichem): EdDSA/Ed25519 benchmark.

Uses exactly the same methodology as m4_ecdsa_benchmark.py so the two
schemes can be merged into one comparison table:

  * one fixed message (same bytes and size as the ECDSA benchmark),
  * warm-up runs, then timed repetitions with raw per-run samples,
  * mean, median, stdev, min and max reported in milliseconds,
  * key generation (32-byte seed + 32-byte public key),
  * deterministic RFC 8032 signing (sha512 prefix nonce),
  * verification with S < L enforced,
  * wire sizes (seed 32 B, public key 32 B, signature 64 B) and checks.

Raw per-run samples are saved to results/m4_eddsa_results.json.

Usage:
    python -m benchmarks.eddsa_benchmark [--repetitions 100] [--warmup 10] [--no-save]
"""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import sys
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from crypto import eddsa

BENCHMARK_MESSAGE = b"m4 ecdsa benchmark message"
DEFAULT_REPETITIONS = 100
DEFAULT_WARMUP = 10

PRIVATE_KEY_SIZE = eddsa.SEED_SIZE
PUBLIC_KEY_SIZE = eddsa.PUBLIC_KEY_SIZE
SIGNATURE_SIZE = eddsa.SIGNATURE_SIZE

# Generated benchmark outputs live in results/, not beside the source.
RESULTS_DIR = Path(__file__).resolve().parent.parent / "results"


def _measure_ms(operation: Callable[[], object], repetitions: int) -> list[float]:
    samples: list[float] = []
    for _ in range(repetitions):
        start = time.perf_counter_ns()
        operation()
        elapsed_ns = time.perf_counter_ns() - start
        samples.append(elapsed_ns / 1_000_000.0)
    return samples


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


def run_benchmark(
    repetitions: int = DEFAULT_REPETITIONS,
    warmup: int = DEFAULT_WARMUP,
    *,
    save_path: str | Path | None = None,
) -> dict[str, Any]:
    """Run the EdDSA benchmark and optionally write the results JSON."""
    if repetitions < 1:
        raise ValueError("repetitions must be at least 1")
    if warmup < 0:
        raise ValueError("warmup must be non-negative")

    fixed_seed = bytes(range(32))
    fixed_public_key = eddsa.public_key(fixed_seed)
    expected_signature = eddsa.sign(fixed_seed, BENCHMARK_MESSAGE)

    def keygen_operation() -> None:
        seed = eddsa.generate_seed()
        public_key = eddsa.public_key(seed)
        if len(public_key) != PUBLIC_KEY_SIZE:
            raise AssertionError("unexpected public key size")

    def sign_operation() -> None:
        signature = eddsa.sign(fixed_seed, BENCHMARK_MESSAGE)
        if len(signature) != SIGNATURE_SIZE:
            raise AssertionError("unexpected signature size")

    def verify_operation() -> None:
        if not eddsa.verify(
            fixed_public_key, BENCHMARK_MESSAGE, expected_signature
        ):
            raise AssertionError("valid signature failed verification")

    # Warm up all three operations with the same counts as the ECDSA run.
    for _ in range(warmup):
        keygen_operation()
        sign_operation()
        verify_operation()

    keygen_samples = _measure_ms(keygen_operation, repetitions)
    sign_samples = _measure_ms(sign_operation, repetitions)
    verify_samples = _measure_ms(verify_operation, repetitions)

    # Determinism, size and verification checks on the measured artifacts.
    signature_now = eddsa.sign(fixed_seed, BENCHMARK_MESSAGE)
    signature_again = eddsa.sign(fixed_seed, BENCHMARK_MESSAGE)
    deterministic = signature_now == signature_again == expected_signature
    measured_sizes = bool(
        len(fixed_public_key) == PUBLIC_KEY_SIZE == 32
        and len(signature_now) == SIGNATURE_SIZE == 64
        and PRIVATE_KEY_SIZE == 32
    )
    verified = eddsa.verify(fixed_public_key, BENCHMARK_MESSAGE, signature_now)

    results: dict[str, Any] = {
        "algorithm": "EdDSA",
        "curve": "Ed25519",
        "hash": "SHA-512",
        "nonce": "RFC 8032 deterministic (prefix + message)",
        "low_s": False,
        "malleability_protection": "S < L enforced on verify",
        "message_hex": BENCHMARK_MESSAGE.hex(),
        "message_size_bytes": len(BENCHMARK_MESSAGE),
        "warmup_runs": warmup,
        "repetitions": repetitions,
        "sizes": {
            "private_key_bytes": PRIVATE_KEY_SIZE,
            "public_key_bytes": PUBLIC_KEY_SIZE,
            "signature_bytes": SIGNATURE_SIZE,
        },
        "timings_ms": {
            "keygen": _summarize(keygen_samples),
            "sign": _summarize(sign_samples),
            "verify": _summarize(verify_samples),
        },
        "checks": {
            "deterministic_signature": deterministic,
            "expected_sizes": measured_sizes,
            "valid_signature_verifies": verified,
        },
        "environment": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "machine": platform.machine(),
        },
    }

    print("EdDSA Ed25519 / SHA-512 benchmark")
    print(f"message: {BENCHMARK_MESSAGE!r} ({len(BENCHMARK_MESSAGE)} bytes)")
    print(
        f"warmup: {warmup} run(s)   repetitions: {repetitions}   "
        f"deterministic: {deterministic}"
    )
    print(
        f"{'operation':<10} {'mean ms':>10} {'median ms':>10} "
        f"{'stdev ms':>10} {'min ms':>10} {'max ms':>10}"
    )
    for name in ("keygen", "sign", "verify"):
        summary = results["timings_ms"][name]
        print(
            f"{name:<10} {summary['mean_ms']:>10.4f} "
            f"{summary['median_ms']:>10.4f} {summary['stdev_ms']:>10.4f} "
            f"{summary['min_ms']:>10.4f} {summary['max_ms']:>10.4f}"
        )
    print(
        "sizes: "
        f"private seed {PRIVATE_KEY_SIZE} B, "
        f"public key {PUBLIC_KEY_SIZE} B, "
        f"signature {SIGNATURE_SIZE} B"
    )

    if save_path is not None:
        destination = Path(save_path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(
            json.dumps(results, indent=2) + "\n", encoding="utf-8"
        )
        print(f"saved: {destination}")

    return results


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[2])
    parser.add_argument(
        "--repetitions",
        type=int,
        default=DEFAULT_REPETITIONS,
        help=f"timed runs per operation (default {DEFAULT_REPETITIONS})",
    )
    parser.add_argument(
        "--warmup",
        type=int,
        default=DEFAULT_WARMUP,
        help=f"warm-up runs per operation (default {DEFAULT_WARMUP})",
    )
    parser.add_argument(
        "--no-save",
        action="store_true",
        help="do not write results/m4_eddsa_results.json",
    )
    args = parser.parse_args(argv)
    output = (
        None if args.no_save else RESULTS_DIR / "m4_eddsa_results.json"
    )
    run_benchmark(args.repetitions, args.warmup, save_path=output)


if __name__ == "__main__":
    main()
