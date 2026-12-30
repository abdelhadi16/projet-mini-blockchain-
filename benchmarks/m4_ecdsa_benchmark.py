"""
m4_ecdsa_benchmark.py -- Layer M, Member 3 (Neila): ECDSA benchmark.

Measures, on this machine with warm-up runs and many repetitions:

  * key generation: fresh private scalar + 33-byte compressed public key,
  * signing: deterministic RFC 6979 / low-s signature over one fixed message,
  * verification: low-s verification of that signature.

Also records the exact wire sizes (32-byte private scalar, 33-byte public
key, 64-byte signature) and checks determinism.  Raw per-run samples are
saved to results/m4_ecdsa_results.json.

Usage:
    python -m benchmarks.m4_ecdsa_benchmark [--repetitions 100] [--warmup 10] [--no-save]
"""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Sequence

from crypto.m4_ecdsa import (
    PRIVATE_KEY_SIZE,
    PUBLIC_KEY_SIZE,
    SIGNATURE_SIZE,
    generate_keypair,
    sign,
    verify,
)

BENCHMARK_MESSAGE = b"m4 ecdsa benchmark message"
DEFAULT_REPETITIONS = 100
DEFAULT_WARMUP = 10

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
    """Run the ECDSA benchmark and optionally write the results JSON."""
    if repetitions < 1:
        raise ValueError("repetitions must be at least 1")
    if warmup < 0:
        raise ValueError("warmup must be non-negative")

    # Fixed key/signature for the sign and verify measurements.
    fixed_private_key, fixed_public_key = generate_keypair()
    expected_signature = sign(BENCHMARK_MESSAGE, fixed_private_key)

    def keygen_operation() -> None:
        _, public_key = generate_keypair()
        if len(public_key) != PUBLIC_KEY_SIZE:
            raise AssertionError("unexpected public key size")

    def sign_operation() -> None:
        signature = sign(BENCHMARK_MESSAGE, fixed_private_key)
        if len(signature) != SIGNATURE_SIZE:
            raise AssertionError("unexpected signature size")

    def verify_operation() -> None:
        if not verify(
            BENCHMARK_MESSAGE, expected_signature, fixed_public_key
        ):
            raise AssertionError("valid signature failed verification")

    # Warm up all three operations.
    for _ in range(warmup):
        keygen_operation()
        sign_operation()
        verify_operation()

    keygen_samples = _measure_ms(keygen_operation, repetitions)
    sign_samples = _measure_ms(sign_operation, repetitions)
    verify_samples = _measure_ms(verify_operation, repetitions)

    # Determinism and size checks on the measured artifacts.
    signature_now = sign(BENCHMARK_MESSAGE, fixed_private_key)
    signature_again = sign(BENCHMARK_MESSAGE, fixed_private_key)
    deterministic = signature_now == signature_again == expected_signature
    measured_sizes = bool(
        len(fixed_public_key) == PUBLIC_KEY_SIZE == 33
        and len(signature_now) == SIGNATURE_SIZE == 64
        and PRIVATE_KEY_SIZE == 32
    )
    verified = verify(BENCHMARK_MESSAGE, signature_now, fixed_public_key)

    results: dict[str, Any] = {
        "algorithm": "ECDSA",
        "curve": "secp256k1",
        "hash": "SHA-256",
        "nonce": "RFC 6979 (HMAC-SHA256)",
        "low_s": True,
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

    print("ECDSA secp256k1 / SHA-256 benchmark")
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
        f"private key {PRIVATE_KEY_SIZE} B, "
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
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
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
        help="do not write results/m4_ecdsa_results.json",
    )
    args = parser.parse_args(argv)
    output = (
        None
        if args.no_save
        else RESULTS_DIR / "m4_ecdsa_results.json"
    )
    run_benchmark(args.repetitions, args.warmup, save_path=output)


if __name__ == "__main__":
    main()
