"""
m3_ecdlp.py -- Layer M, Member 2 (Elhadi): the discrete logarithm experiment.

Two generic algorithms on a toy elliptic curve group of known prime order N:

  * Baby-step giant-step  (BSGS): O(sqrt(N)) group operations, O(sqrt(N)) memory,
  * Pollard rho                  : O(sqrt(N)) group operations, O(1) memory.

The toy curve has p ~ 2^40 so sqrt(N) ~ 2^20, which is small enough to run
the experiment in a few seconds.  Running the script prints the measured
number of steps next to sqrt(N) and, unless --no-save is given, writes the
raw numbers to results/m3_ecdlp_results.json.

Usage:
    python -m benchmarks.m3_ecdlp           # full 40-bit toy curve
    python -m benchmarks.m3_ecdlp --small   # tiny 14-bit curve for a quick check
"""

from __future__ import annotations

import argparse
import json
import math
import random
import time
from pathlib import Path
from typing import NamedTuple

from crypto.m3_curves import WeierstrassCurve, WeierstrassPoint

# Generated experiment outputs live in results/, not beside the source.
RESULTS_DIR = Path(__file__).resolve().parent.parent / "results"

# ---------------------------------------------------------------------------
# Curves used by the experiment                                              #
# ---------------------------------------------------------------------------

# 40-bit toy curve: y^2 = x^3 + x + 53 over F_p, prime order N = 0xffffff87c1.
# The order was found by point counting and verified in tests/test_m3.py.
TOY_P = 1099511627689
TOY_A = 1
TOY_B = 53
TOY_ORDER = 1099511596993
TOY_GENERATOR = WeierstrassPoint(194969074639, 102888496795)

TOY_CURVE = WeierstrassCurve(
    TOY_P, TOY_A, TOY_B, order=TOY_ORDER, cofactor=1, name="toy-40-bit"
)

# Tiny prime-order curve for fast unit tests: p = 10007, N = 9851 ~ 2^13.3.
SMALL_P = 10007
SMALL_A = 1
SMALL_B = 28
SMALL_ORDER = 9851
SMALL_GENERATOR = WeierstrassPoint(2, 5425)

SMALL_CURVE = WeierstrassCurve(
    SMALL_P, SMALL_A, SMALL_B, order=SMALL_ORDER, cofactor=1, name="toy-14-bit"
)


# ---------------------------------------------------------------------------
# Baby-step giant-step                                                       #
# ---------------------------------------------------------------------------


class BSGSResult(NamedTuple):
    value: int
    baby_steps: int
    giant_steps: int

    @property
    def total_steps(self) -> int:
        return self.baby_steps + self.giant_steps


def baby_step_giant_step_with_stats(
    curve: WeierstrassCurve,
    generator: WeierstrassPoint,
    target: WeierstrassPoint,
    order: int | None = None,
) -> BSGSResult:
    """Find x in [0, order) with x*G = target by baby-step giant-step.

    Write x = i*m + j with m = ceil(sqrt(order)).  We store j*G for
    0 <= j < m (baby steps), then walk target - i*(m*G) (giant steps);
    a match gives x = i*m + j.
    """
    n = order if order is not None else curve.order
    if n is None or n <= 0:
        raise ValueError("the group order must be known for BSGS")
    if not curve.is_on_curve(generator) or generator.is_infinity:
        raise ValueError("generator must be a non-identity point on the curve")
    if not curve.is_on_curve(target):
        raise ValueError("target must be a point on the curve")

    m = math.isqrt(n - 1) + 1  # ceil(sqrt(n))
    table: dict[WeierstrassPoint, int] = {}
    current = curve.infinity
    for j in range(m):
        table.setdefault(current, j)
        current = curve.add(current, generator)
    baby_steps = m

    # Giant step factor is -m*G; walking gamma = target + i*(-m*G).
    giant_factor = curve.neg(curve.mul(m, generator))
    gamma = target
    giant_steps = 0
    for i in range(m + 1):
        giant_steps += 1
        j = table.get(gamma)
        if j is not None:
            value = (i * m + j) % n
            if not curve.mul(value, generator) == target:
                raise RuntimeError("BSGS internal consistency check failed")
            return BSGSResult(value, baby_steps, giant_steps)
        gamma = curve.add(gamma, giant_factor)

    raise ValueError("discrete logarithm not found (target not in <G>)")


def baby_step_giant_step(
    curve: WeierstrassCurve,
    generator: WeierstrassPoint,
    target: WeierstrassPoint,
    order: int | None = None,
) -> int:
    """Return x with x*G = target, or raise ValueError."""
    return baby_step_giant_step_with_stats(curve, generator, target, order).value


# ---------------------------------------------------------------------------
# Pollard rho                                                                #
# ---------------------------------------------------------------------------


class PollardResult(NamedTuple):
    value: int
    steps: int
    restarts: int


_RHO_RETRIES = 32


def _rho_advance(
    curve: WeierstrassCurve,
    generator: WeierstrassPoint,
    target: WeierstrassPoint,
    state: tuple[WeierstrassPoint, int, int, int],
    order: int,
) -> tuple[WeierstrassPoint, int, int, int]:
    """One step of the random walk: X = a*G + b*T is updated accordingly."""
    point, a, b, steps = state
    # Balanced-ish deterministic partition of the group into three sets.
    partition = 0 if point.is_infinity else point.x % 3
    if partition == 0:
        point = curve.add(point, generator)
        a = (a + 1) % order
    elif partition == 1:
        point = curve.add(point, target)
        b = (b + 1) % order
    else:
        point = curve.double(point)
        a = (a * 2) % order
        b = (b * 2) % order
    return point, a, b, steps + 1


def pollard_rho_with_stats(
    curve: WeierstrassCurve,
    generator: WeierstrassPoint,
    target: WeierstrassPoint,
    order: int | None = None,
    *,
    seed: int = 0,
) -> PollardResult:
    """Find x with x*G = target by Pollard rho with Floyd cycle finding.

    Each walk state is X = a*G + b*T.  A collision X_t == X_h gives
        a_t + b_t*x = a_h + b_h*x  (mod N)
    hence x = (a_h - a_t) / (b_t - b_h) mod N, when b_t != b_h.
    An uninformative collision restarts from a fresh random start.
    """
    n = order if order is not None else curve.order
    if n is None or n <= 0:
        raise ValueError("the group order must be known for Pollard rho")
    if not curve.is_on_curve(generator) or generator.is_infinity:
        raise ValueError("generator must be a non-identity point on the curve")
    if not curve.is_on_curve(target):
        raise ValueError("target must be a point on the curve")

    rng = random.Random(seed)
    scalar_field = curve.scalar_field
    total_steps = 0
    # A generous cap: rho is expected to finish in ~sqrt(N) steps.
    step_limit = max(1000, 64 * math.isqrt(n))

    for attempt in range(1, _RHO_RETRIES + 1):
        a0 = rng.randrange(n)
        b0 = rng.randrange(n)
        start_point = curve.add(
            curve.mul(a0, generator), curve.mul(b0, target)
        )
        tortoise = (start_point, a0, b0, 0)
        hare = (start_point, a0, b0, 0)

        # Floyd's cycle finding: tortoise moves 1 step, hare moves 2.
        tortoise = _rho_advance(curve, generator, target, tortoise, n)
        hare = _rho_advance(
            curve, generator, target,
            _rho_advance(curve, generator, target, hare, n),
            n,
        )
        while tortoise[0] != hare[0] and hare[3] <= step_limit:
            tortoise = _rho_advance(curve, generator, target, tortoise, n)
            hare = _rho_advance(
                curve, generator, target,
                _rho_advance(curve, generator, target, hare, n),
                n,
            )
        total_steps += hare[3]

        if tortoise[0] != hare[0]:
            continue  # exceeded the step cap: restart with a new start

        a_t, b_t = tortoise[1], tortoise[2]
        a_h, b_h = hare[1], hare[2]
        denominator = (b_t - b_h) % n
        if denominator == 0:
            continue  # no information about x: restart

        numerator = (a_h - a_t) % n
        candidate = numerator * scalar_field.inv(denominator) % n
        if curve.mul(candidate, generator) == target:
            return PollardResult(candidate, total_steps, attempt)

    raise RuntimeError("Pollard rho failed to find the logarithm")


def pollard_rho(
    curve: WeierstrassCurve,
    generator: WeierstrassPoint,
    target: WeierstrassPoint,
    order: int | None = None,
    *,
    seed: int = 0,
) -> int:
    """Return x with x*G = target, or raise RuntimeError."""
    return pollard_rho_with_stats(curve, generator, target, order, seed=seed).value


# ---------------------------------------------------------------------------
# Experiment                                                                 #
# ---------------------------------------------------------------------------


def run_experiment(
    curve: WeierstrassCurve = TOY_CURVE,
    generator: WeierstrassPoint = TOY_GENERATOR,
    *,
    seed: int = 2026,
    save_path: str | Path | None = None,
) -> dict:
    """Run BSGS and Pollard rho on one random discrete logarithm.

    Returns a dictionary with the raw measurements; if save_path is given it
    is also written there as JSON.
    """
    n = curve.order
    assert n is not None
    rng = random.Random(seed)
    secret = rng.randrange(2, n - 1)
    target = curve.mul(secret, generator)
    sqrt_n = math.isqrt(n)

    start = time.perf_counter()
    bsgs = baby_step_giant_step_with_stats(curve, generator, target, n)
    bsgs_seconds = time.perf_counter() - start
    assert bsgs.value == secret

    start = time.perf_counter()
    rho = pollard_rho_with_stats(curve, generator, target, n, seed=seed)
    rho_seconds = time.perf_counter() - start
    assert rho.value == secret

    results = {
        "curve": curve.name,
        "p": curve.p,
        "order": n,
        "order_bits": n.bit_length(),
        "sqrt_order": sqrt_n,
        "secret": secret,
        "bsgs": {
            "value": bsgs.value,
            "baby_steps": bsgs.baby_steps,
            "giant_steps": bsgs.giant_steps,
            "total_steps": bsgs.total_steps,
            "steps_over_sqrt_order": round(bsgs.total_steps / sqrt_n, 3),
            "seconds": round(bsgs_seconds, 4),
        },
        "pollard_rho": {
            "value": rho.value,
            "steps": rho.steps,
            "restarts": rho.restarts,
            "steps_over_sqrt_order": round(rho.steps / sqrt_n, 3),
            "seconds": round(rho_seconds, 4),
        },
    }

    print(f"curve        : {curve.name}  (p = {curve.p}, N = {n}, {n.bit_length()} bits)")
    print(f"secret x     : {secret}")
    print(f"sqrt(N)      : {sqrt_n}")
    print(
        "BSGS         : "
        f"{bsgs.value == secret!s:5}  steps={bsgs.total_steps} "
        f"(baby {bsgs.baby_steps} + giant {bsgs.giant_steps})  "
        f"steps/sqrt(N)={results['bsgs']['steps_over_sqrt_order']}  "
        f"time={results['bsgs']['seconds']}s"
    )
    print(
        "Pollard rho  : "
        f"{rho.value == secret!s:5}  steps={rho.steps} "
        f"(restarts {rho.restarts})  "
        f"steps/sqrt(N)={results['pollard_rho']['steps_over_sqrt_order']}  "
        f"time={results['pollard_rho']['seconds']}s"
    )

    if save_path is not None:
        destination = Path(save_path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(
            json.dumps(results, indent=2) + "\n", encoding="utf-8"
        )
        print(f"saved        : {destination}")

    return results


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument(
        "--small",
        action="store_true",
        help="run on the tiny 14-bit test curve instead of the 40-bit toy curve",
    )
    parser.add_argument(
        "--no-save",
        action="store_true",
        help="do not write results/m3_ecdlp_results.json",
    )
    args = parser.parse_args(argv)

    curve, generator = (
        (SMALL_CURVE, SMALL_GENERATOR) if args.small else (TOY_CURVE, TOY_GENERATOR)
    )
    output = None if args.no_save else RESULTS_DIR / "m3_ecdlp_results.json"
    if args.small and output is not None:
        output = None  # never overwrite the 40-bit results with the toy run
    run_experiment(curve, generator, save_path=output)


if __name__ == "__main__":
    main()
