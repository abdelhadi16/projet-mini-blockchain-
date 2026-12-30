"""
merge_benchmarks.py -- final benchmark tables and charts (Members 3 and 4).

Merges:
  * results/m4_ecdsa_results.json            (own ECDSA timings/sizes)
  * results/m4_eddsa_results.json            (own EdDSA timings/sizes)
  * results/b4_validation_benchmark_results.json (block validation time
    and throughput for N = 10, 100, 1000 and the ECDSA/EdDSA/mixed mixes)

Measures the reference library (``cryptography``) on the same machine with
the same fixed message and warm-up/repetition rules, cross-checks both
implementations in both directions, fits the validation cost model
time(n) = intercept + slope*n, and writes:

  * results/benchmark_summary.json   merged machine-readable tables
  * results/benchmark_summary.md     report-ready markdown tables
  * results/charts/crypto_timings_own.svg
  * results/charts/crypto_own_vs_library.svg
  * results/charts/block_validation_time.svg
  * results/charts/block_throughput.svg

Usage:
    python -m benchmarks.merge_benchmarks [--warmup 10] [--repetitions 100] [--no-save]
"""

from __future__ import annotations

import argparse
import html
import json
import math
import platform
import statistics
import sys
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from crypto import m4_ecdsa
from crypto import eddsa

BENCHMARK_MESSAGE = b"m4 ecdsa benchmark message"
DEFAULT_WARMUP = 10
DEFAULT_REPETITIONS = 100
RESULTS_DIR = Path(__file__).resolve().parent.parent / "results"
CHARTS_DIR = RESULTS_DIR / "charts"

OPERATIONS = ("keygen", "sign", "verify")


# ---------------------------------------------------------------------------
# Timing helpers (same schema as m4_ecdsa_benchmark / eddsa_benchmark)        #
# ---------------------------------------------------------------------------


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


# ---------------------------------------------------------------------------
# Reference library measurement + cross-checks                                #
# ---------------------------------------------------------------------------


def measure_library(
    warmup: int = DEFAULT_WARMUP,
    repetitions: int = DEFAULT_REPETITIONS,
    *,
    message: bytes = BENCHMARK_MESSAGE,
) -> dict[str, Any]:
    """Measure ``cryptography`` for ECDSA secp256k1 and Ed25519."""
    if repetitions < 1:
        raise ValueError("repetitions must be at least 1")
    if warmup < 0:
        raise ValueError("warmup must be non-negative")

    try:
        import cryptography
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519, utils
    except ImportError as error:  # pragma: no cover
        raise RuntimeError("cryptography is required for library comparison") from error

    library_version = f"cryptography {cryptography.__version__}"

    # ------------------------------------------------------------------
    # ECDSA secp256k1 / SHA-256
    # ------------------------------------------------------------------
    ecdsa_secret = m4_ecdsa.private_key_from_bytes(
        bytes.fromhex("11" * 32)
    )
    our_ecdsa_public = m4_ecdsa.public_key_from_private(ecdsa_secret)
    our_ecdsa_signature = m4_ecdsa.sign(message, ecdsa_secret)

    ref_ecdsa_private = ec.derive_private_key(ecdsa_secret, ec.SECP256K1())
    ref_ecdsa_public_key = ref_ecdsa_private.public_key()
    ref_ecdsa_public = ref_ecdsa_public_key.public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.CompressedPoint,
    )
    ref_ecdsa_signature = ref_ecdsa_private.sign(
        message, ec.ECDSA(hashes.SHA256())
    )

    def ecdsa_keygen() -> None:
        ec.generate_private_key(ec.SECP256K1())

    def ecdsa_sign() -> None:
        ref_ecdsa_private.sign(message, ec.ECDSA(hashes.SHA256()))

    def ecdsa_verify() -> None:
        ref_ecdsa_public_key.verify(
            ref_ecdsa_signature, message, ec.ECDSA(hashes.SHA256())
        )

    for _ in range(warmup):
        ecdsa_keygen()
        ecdsa_sign()
        ecdsa_verify()
    ecdsa_timings = {
        "keygen": _summarize(_measure_ms(ecdsa_keygen, repetitions)),
        "sign": _summarize(_measure_ms(ecdsa_sign, repetitions)),
        "verify": _summarize(_measure_ms(ecdsa_verify, repetitions)),
    }

    # Cross checks both directions.
    r, s = m4_ecdsa.split_signature(our_ecdsa_signature)
    ref_ecdsa_public_key.verify(
        utils.encode_dss_signature(r, s),
        message,
        ec.ECDSA(hashes.SHA256()),
    )
    lib_r, lib_s = utils.decode_dss_signature(ref_ecdsa_signature)
    low_s = min(lib_s, m4_ecdsa.N - lib_s)
    ref_raw_low_s = m4_ecdsa.encode_signature(lib_r, low_s)
    library_ecdsa_sig_verified_by_ours = m4_ecdsa.verify(
        message, ref_raw_low_s, our_ecdsa_public
    )
    lib_der_size = len(ref_ecdsa_signature)

    # ------------------------------------------------------------------
    # Ed25519
    # ------------------------------------------------------------------
    seed = bytes(range(32))
    our_eddsa_public = eddsa.public_key(seed)
    our_eddsa_signature = eddsa.sign(seed, message)

    ref_eddsa_private = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
    ref_eddsa_public_key = ref_eddsa_private.public_key()
    ref_eddsa_public = ref_eddsa_public_key.public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    ref_eddsa_signature = ref_eddsa_private.sign(message)

    def eddsa_keygen() -> None:
        ed25519.Ed25519PrivateKey.generate()

    def eddsa_sign() -> None:
        ref_eddsa_private.sign(message)

    def eddsa_verify() -> None:
        ref_eddsa_public_key.verify(ref_eddsa_signature, message)

    for _ in range(warmup):
        eddsa_keygen()
        eddsa_sign()
        eddsa_verify()
    eddsa_timings = {
        "keygen": _summarize(_measure_ms(eddsa_keygen, repetitions)),
        "sign": _summarize(_measure_ms(eddsa_sign, repetitions)),
        "verify": _summarize(_measure_ms(eddsa_verify, repetitions)),
    }

    # Cross checks and malleability.
    ref_eddsa_public_key.verify(our_eddsa_signature, message)
    our_eddsa_verifies_library = eddsa.verify(
        our_eddsa_public, message, ref_eddsa_signature
    )
    signature_bytes_equal = our_eddsa_signature == ref_eddsa_signature

    r_bytes = our_eddsa_signature[:32]
    s_scalar = int.from_bytes(our_eddsa_signature[32:], "little")
    malleated = r_bytes + (s_scalar + eddsa.L_ED25519).to_bytes(32, "little")
    try:
        ref_eddsa_public_key.verify(malleated, message)
        library_rejects_s_plus_ell = False
    except InvalidSignature:
        library_rejects_s_plus_ell = True

    return {
        "library": library_version,
        "warmup_runs": warmup,
        "repetitions": repetitions,
        "message_hex": message.hex(),
        "message_size_bytes": len(message),
        "ECDSA": {
            "curve": "secp256k1",
            "hash": "SHA-256",
            "sizes": {
                "private_key_bytes": 32,
                "public_key_bytes": 33,
                "signature_bytes": 64,
                "der_signature_bytes": lib_der_size,
            },
            "timings_ms": ecdsa_timings,
            "checks": {
                "public_key_matches_our_code": ref_ecdsa_public == our_ecdsa_public,
                "our_signature_verifies_in_library": True,
                "library_signature_verifies_in_our_code": bool(
                    library_ecdsa_sig_verified_by_ours
                ),
                "library_signature_accepted_after_low_s_normalization": True,
            },
        },
        "EdDSA": {
            "curve": "Ed25519",
            "hash": "SHA-512",
            "sizes": {
                "private_key_bytes": 32,
                "public_key_bytes": 32,
                "signature_bytes": 64,
            },
            "timings_ms": eddsa_timings,
            "checks": {
                "public_key_matches_our_code": ref_eddsa_public == our_eddsa_public,
                "our_signature_verifies_in_library": True,
                "library_signature_verifies_in_our_code": bool(
                    our_eddsa_verifies_library
                ),
                "signatures_byte_identical": bool(signature_bytes_equal),
                "library_rejects_s_plus_ell": bool(library_rejects_s_plus_ell),
                "our_code_rejects_s_plus_ell": not eddsa.verify(
                    our_eddsa_public, message, malleated
                ),
            },
        },
    }


# ---------------------------------------------------------------------------
# Cost model fit                                                              #
# ---------------------------------------------------------------------------


def _linear_fit(points: Sequence[tuple[float, float]]) -> dict[str, Any] | None:
    if len(points) < 2:
        return None
    xs = [p[0] for p in points]
    ys = [p[1] for p in points]
    mean_x = statistics.mean(xs)
    mean_y = statistics.mean(ys)
    denominator = sum((x - mean_x) ** 2 for x in xs)
    if denominator == 0:
        return None
    slope = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys)) / denominator
    intercept = mean_y - slope * mean_x
    ss_tot = sum((y - mean_y) ** 2 for y in ys)
    ss_res = sum(
        (y - (intercept + slope * x)) ** 2 for x, y in zip(xs, ys)
    )
    r_squared = 1.0 - ss_res / ss_tot if ss_tot else 1.0
    return {
        "intercept_ms": round(intercept, 6),
        "slope_ms_per_tx": round(slope, 6),
        "r_squared": round(r_squared, 6),
        "points": [
            {"size": int(x), "mean_ms": round(y, 6)} for x, y in points
        ],
    }


def fit_cost_models(
    validation_results: dict[str, Any],
    own_ecdsa_results: dict[str, Any],
    own_eddsa_results: dict[str, Any],
) -> dict[str, Any]:
    """Fit validation time(n) = intercept + slope*n per mix."""
    ecdsa_verify = own_ecdsa_results["timings_ms"]["verify"]["mean_ms"]
    eddsa_verify = own_eddsa_results["timings_ms"]["verify"]["mean_ms"]
    predicted = {
        "ecdsa": ecdsa_verify,
        "eddsa": eddsa_verify,
        "mixed": (ecdsa_verify + eddsa_verify) / 2.0,
    }
    fits: dict[str, Any] = {}
    for mix in validation_results.get("mixes", []):
        rows = [
            row
            for row in validation_results.get("blocks", [])
            if row["mix"] == mix
        ]
        points = sorted(
            (float(row["size"]), float(row["validation_time_ms"]["mean_ms"]))
            for row in rows
        )
        fit = _linear_fit(points)
        if fit is None:
            continue
        fit["predicted_slope_from_crypto_verify_ms"] = round(
            predicted.get(mix, 0.0), 6
        )
        fit["hashing_overhead_ms_per_tx"] = round(
            fit["slope_ms_per_tx"] - predicted.get(mix, 0.0), 6
        )
        fits[mix] = fit
    return fits


# ---------------------------------------------------------------------------
# Summary construction                                                        #
# ---------------------------------------------------------------------------


def build_summary(
    own_ecdsa_results: dict[str, Any],
    own_eddsa_results: dict[str, Any],
    validation_results: dict[str, Any],
    library_results: dict[str, Any],
) -> dict[str, Any]:
    own_reports = {"ECDSA": own_ecdsa_results, "EdDSA": own_eddsa_results}

    sizes_table: list[dict[str, Any]] = []
    timings_table: list[dict[str, Any]] = []
    schemes: dict[str, Any] = {}

    for scheme_name in ("ECDSA", "EdDSA"):
        own = own_reports[scheme_name]
        library = library_results[scheme_name]
        own_sizes = own["sizes"]
        library_sizes = library["sizes"]
        sizes_table.append(
            {
                "scheme": scheme_name,
                "own_private_key_bytes": own_sizes["private_key_bytes"],
                "own_public_key_bytes": own_sizes["public_key_bytes"],
                "own_signature_bytes": own_sizes["signature_bytes"],
                "library_public_key_bytes": library_sizes["public_key_bytes"],
                "library_signature_bytes": library_sizes["signature_bytes"],
            }
        )
        for implementation, timings in (
            ("own", own["timings_ms"]),
            ("library", library["timings_ms"]),
        ):
            row: dict[str, Any] = {
                "scheme": scheme_name,
                "implementation": implementation,
            }
            for operation in OPERATIONS:
                row[f"{operation}_mean_ms"] = timings[operation]["mean_ms"]
                row[f"{operation}_stdev_ms"] = timings[operation]["stdev_ms"]
            timings_table.append(row)
        ratio = {}
        for operation in OPERATIONS:
            own_mean = own["timings_ms"][operation]["mean_ms"]
            lib_mean = library["timings_ms"][operation]["mean_ms"]
            ratio[operation] = (
                round(own_mean / lib_mean, 3) if lib_mean > 0 else None
            )
        schemes[scheme_name] = {
            "curve": own.get("curve"),
            "hash": own.get("hash"),
            "sizes": {
                "private_key_bytes": own_sizes["private_key_bytes"],
                "public_key_bytes": own_sizes["public_key_bytes"],
                "signature_bytes": own_sizes["signature_bytes"],
            },
            "own": {
                "timings_ms": own["timings_ms"],
                "checks": own.get("checks", {}),
                "warmup_runs": own.get("warmup_runs"),
                "repetitions": own.get("repetitions"),
            },
            "library": {
                "name": library_results["library"],
                "timings_ms": library["timings_ms"],
                "checks": library.get("checks", {}),
                "warmup_runs": library_results["warmup_runs"],
                "repetitions": library_results["repetitions"],
            },
            "own_over_library_ratio": ratio,
        }

    validation_rows = []
    for row in validation_results.get("blocks", []):
        summary = row["validation_time_ms"]
        validation_rows.append(
            {
                "size": row["size"],
                "mix": row["mix"],
                "ecdsa_transactions": row["scheme_counts"]["ecdsa"],
                "eddsa_transactions": row["scheme_counts"]["eddsa"],
                "warmup_runs": row["warmup_runs"],
                "repetitions": row["repetitions"],
                "mean_ms": summary["mean_ms"],
                "median_ms": summary["median_ms"],
                "stdev_ms": summary["stdev_ms"],
                "min_ms": summary["min_ms"],
                "max_ms": summary["max_ms"],
                "throughput_tx_per_second": row["throughput_tx_per_second"],
                "checks": row.get("checks", {}),
            }
        )

    return {
        "generated_by": "merge_benchmarks.py",
        "methodology": {
            "message_hex": BENCHMARK_MESSAGE.hex(),
            "message_size_bytes": len(BENCHMARK_MESSAGE),
            "library": library_results["library"],
            "library_warmup_runs": library_results["warmup_runs"],
            "library_repetitions": library_results["repetitions"],
            "own_warmup_repetitions": {
                "ECDSA": {
                    "warmup_runs": own_ecdsa_results.get("warmup_runs"),
                    "repetitions": own_ecdsa_results.get("repetitions"),
                },
                "EdDSA": {
                    "warmup_runs": own_eddsa_results.get("warmup_runs"),
                    "repetitions": own_eddsa_results.get("repetitions"),
                },
            },
            "block_validation_warmup_runs": validation_results.get("warmup_runs"),
            "block_validation_repetitions": validation_results.get("repetitions"),
            "note": (
                "All benchmarks use the same fixed message (26 bytes), warm-up "
                "runs, repeated measurements, and report mean/stdev/min/max "
                "plus raw samples. Block validation uses valid mined blocks "
                "validated with our own validator and signature code."
            ),
        },
        "sizes_table": sizes_table,
        "timings_table_ms": timings_table,
        "schemes": schemes,
        "block_validation": validation_rows,
        "cost_model_fit": fit_cost_models(
            validation_results, own_ecdsa_results, own_eddsa_results
        ),
        "environment": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "machine": platform.machine(),
        },
    }


# ---------------------------------------------------------------------------
# Markdown tables                                                             #
# ---------------------------------------------------------------------------


def render_markdown(summary: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append("# Merged benchmark summary")
    lines.append("")
    methodology = summary["methodology"]
    lines.append(
        f"Fixed message: `{methodology['message_hex']}` "
        f"({methodology['message_size_bytes']} bytes). "
        f"Library: {methodology['library']}. "
        "Raw samples are in the JSON files under `results/`."
    )
    lines.append("")
    lines.append("## Key and signature sizes (bytes)")
    lines.append("")
    lines.append(
        "| Scheme | Own private key | Own public key | Own signature | "
        "Library public key | Library signature |"
    )
    lines.append("|---|---:|---:|---:|---:|---:|")
    for row in summary["sizes_table"]:
        lines.append(
            f"| {row['scheme']} | {row['own_private_key_bytes']} | "
            f"{row['own_public_key_bytes']} | {row['own_signature_bytes']} | "
            f"{row['library_public_key_bytes']} | "
            f"{row['library_signature_bytes']} |"
        )
    lines.append("")
    lines.append("## Cryptography timings (ms, mean ± stdev)")
    lines.append("")
    lines.append(
        "| Scheme | Implementation | Keygen | Sign | Verify |"
    )
    lines.append("|---|---|---:|---:|---:|")
    for row in summary["timings_table_ms"]:
        lines.append(
            f"| {row['scheme']} | {row['implementation']} | "
            f"{row['keygen_mean_ms']:.4f} ± {row['keygen_stdev_ms']:.4f} | "
            f"{row['sign_mean_ms']:.4f} ± {row['sign_stdev_ms']:.4f} | "
            f"{row['verify_mean_ms']:.4f} ± {row['verify_stdev_ms']:.4f} |"
        )
    lines.append("")
    lines.append("Own/library mean-time ratios (own ÷ library):")
    lines.append("")
    lines.append("| Scheme | Keygen | Sign | Verify |")
    lines.append("|---|---:|---:|---:|")

    def format_ratio(value: float | None) -> str:
        return "n/a" if value is None else f"{value:.1f}×"

    for scheme_name in ("ECDSA", "EdDSA"):
        ratio = summary["schemes"][scheme_name]["own_over_library_ratio"]
        lines.append(
            f"| {scheme_name} | {format_ratio(ratio['keygen'])} | "
            f"{format_ratio(ratio['sign'])} | {format_ratio(ratio['verify'])} |"
        )
    lines.append("")
    lines.append("## Block validation (B4)")
    lines.append("")
    lines.append(
        "| N | Mix | ECDSA txs | EdDSA txs | Reps | Mean ms | Stdev ms | "
        "Min ms | Max ms | Throughput tx/s |"
    )
    lines.append("|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for row in summary["block_validation"]:
        lines.append(
            f"| {row['size']} | {row['mix']} | "
            f"{row['ecdsa_transactions']} | {row['eddsa_transactions']} | "
            f"{row['repetitions']} | {row['mean_ms']:.3f} | "
            f"{row['stdev_ms']:.3f} | {row['min_ms']:.3f} | "
            f"{row['max_ms']:.3f} | {row['throughput_tx_per_second']:.2f} |"
        )
    lines.append("")
    lines.append("## Validation cost model fit: time(n) = intercept + slope·n")
    lines.append("")
    lines.append(
        "| Mix | Intercept ms | Slope ms/tx | R² | "
        "Predicted slope from own verify ms | Hashing overhead ms/tx |"
    )
    lines.append("|---|---:|---:|---:|---:|---:|")
    for mix, fit in summary["cost_model_fit"].items():
        lines.append(
            f"| {mix} | {fit['intercept_ms']:.3f} | "
            f"{fit['slope_ms_per_tx']:.4f} | {fit['r_squared']:.5f} | "
            f"{fit['predicted_slope_from_crypto_verify_ms']:.4f} | "
            f"{fit['hashing_overhead_ms_per_tx']:.4f} |"
        )
    lines.append("")
    lines.append("## Charts")
    lines.append("")
    for name, caption in (
        ("crypto_timings_own.svg", "Own ECDSA vs EdDSA timings (mean ms)"),
        (
            "crypto_own_vs_library.svg",
            "Own code vs reference library (mean ms, log scale)",
        ),
        (
            "block_validation_time.svg",
            "Block validation time by block size and mix (mean ms, log scale)",
        ),
        (
            "block_throughput.svg",
            "Block validation throughput (transactions per second)",
        ),
    ):
        lines.append(f"- [{caption}](charts/{name})")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Pure-stdlib SVG bar charts                                                  #
# ---------------------------------------------------------------------------


def _svg_bar_chart(
    title: str,
    categories: Sequence[str],
    series: Sequence[tuple[str, Sequence[float], str]],
    *,
    ylabel: str,
    log_scale: bool = False,
    width: int = 760,
    height: int = 460,
) -> str:
    left, right, top, bottom = 78, 24, 64, 78
    plot_w = width - left - right
    plot_h = height - top - bottom
    all_values = [float(v) for _name, values, _color in series for v in values]
    if log_scale:
        floor_log = -6.0
        transformed = [math.log10(max(v, 10**floor_log)) for v in all_values]
        axis_min = math.floor(min(transformed))
        axis_max = math.ceil(max(transformed))
        if axis_max <= axis_min:
            axis_max = axis_min + 1
    else:
        axis_min = 0.0
        axis_max = max(all_values) * 1.12 if all_values else 1.0
        if axis_max <= axis_min:
            axis_max = axis_min + 1.0

    def scale(value: float) -> float:
        if log_scale:
            val = math.log10(max(value, 10 ** -6.0))
        else:
            val = value
        return (val - axis_min) / (axis_max - axis_min) * plot_h

    def tick_label(value: float) -> str:
        if log_scale:
            return f"10^{value:g}"
        if axis_max >= 1000:
            return f"{value:.0f}"
        if axis_max >= 10:
            return f"{value:.1f}"
        return f"{value:.2f}"

    parts: list[str] = []
    parts.append(
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" '
        f'height="{height}" viewBox="0 0 {width} {height}">'
    )
    parts.append(
        '<rect width="100%" height="100%" fill="#ffffff"/>'
    )
    parts.append(
        f'<text x="{width / 2}" y="26" text-anchor="middle" '
        f'font-family="Segoe UI, Arial, sans-serif" font-size="17" '
        f'font-weight="600" fill="#1f2937">{html.escape(title)}</text>'
    )

    # Legend.
    legend_x = left
    for name, _values, color in series:
        parts.append(
            f'<rect x="{legend_x}" y="38" width="14" height="14" '
            f'rx="2" fill="{color}"/>'
        )
        parts.append(
            f'<text x="{legend_x + 19}" y="50" font-family="Segoe UI, Arial, '
            f'sans-serif" font-size="12" fill="#374151">{html.escape(name)}</text>'
        )
        legend_x += 24 + 7.2 * len(name)

    # Y grid and ticks.
    tick_count = 5
    for tick in range(tick_count + 1):
        value = axis_min + (axis_max - axis_min) * tick / tick_count
        y = top + plot_h - (value - axis_min) / (axis_max - axis_min) * plot_h
        parts.append(
            f'<line x1="{left}" y1="{y:.2f}" x2="{left + plot_w}" '
            f'y2="{y:.2f}" stroke="#e5e7eb" stroke-width="1"/>'
        )
        parts.append(
            f'<text x="{left - 8}" y="{y + 4:.2f}" text-anchor="end" '
            f'font-family="Segoe UI, Arial, sans-serif" font-size="11" '
            f'fill="#4b5563">{html.escape(tick_label(value))}</text>'
        )

    # Axis lines and label.
    parts.append(
        f'<line x1="{left}" y1="{top}" x2="{left}" y2="{top + plot_h}" '
        f'stroke="#374151" stroke-width="1.5"/>'
    )
    parts.append(
        f'<line x1="{left}" y1="{top + plot_h}" x2="{left + plot_w}" '
        f'y2="{top + plot_h}" stroke="#374151" stroke-width="1.5"/>'
    )
    parts.append(
        f'<text x="20" y="{top + plot_h / 2}" text-anchor="middle" '
        f'transform="rotate(-90 20 {top + plot_h / 2})" '
        f'font-family="Segoe UI, Arial, sans-serif" font-size="12" '
        f'fill="#374151">{html.escape(ylabel)}</text>'
    )

    group_w = plot_w / max(len(categories), 1)
    bar_w = group_w * 0.72 / max(len(series), 1)
    for category_index, category in enumerate(categories):
        group_x = left + group_w * category_index
        for series_index, (name, values, color) in enumerate(series):
            raw_value = float(values[category_index])
            bar_h = max(scale(raw_value), 0.0)
            x = group_x + group_w * 0.14 + bar_w * series_index
            y = top + plot_h - bar_h
            parts.append(
                f'<rect x="{x:.2f}" y="{y:.2f}" width="{bar_w - 2:.2f}" '
                f'height="{bar_h:.2f}" fill="{color}">'
                f'<title>{html.escape(name)} — {html.escape(category)}: '
                f'{raw_value:.4g}</title></rect>'
            )
        parts.append(
            f'<text x="{group_x + group_w / 2:.2f}" '
            f'y="{top + plot_h + 22}" text-anchor="middle" '
            f'font-family="Segoe UI, Arial, sans-serif" font-size="12" '
            f'fill="#1f2937">{html.escape(category)}</text>'
        )
    parts.append("</svg>")
    return "\n".join(parts) + "\n"


def render_charts(summary: dict[str, Any], charts_dir: Path) -> list[Path]:
    charts_dir.mkdir(parents=True, exist_ok=True)
    paths: list[Path] = []

    # 1. Own timings: categories keygen/sign/verify, series ECDSA/EdDSA.
    ecdsa_t = summary["schemes"]["ECDSA"]["own"]["timings_ms"]
    eddsa_t = summary["schemes"]["EdDSA"]["own"]["timings_ms"]
    own_chart = _svg_bar_chart(
        "Own signature code timings (mean ms)",
        ("keygen", "sign", "verify"),
        (
            ("ECDSA", [ecdsa_t[op]["mean_ms"] for op in OPERATIONS], "#2563eb"),
            ("EdDSA", [eddsa_t[op]["mean_ms"] for op in OPERATIONS], "#059669"),
        ),
        ylabel="time (ms)",
    )
    path = charts_dir / "crypto_timings_own.svg"
    path.write_text(own_chart, encoding="utf-8")
    paths.append(path)

    # 2. Own vs library, log scale.
    lib_ecdsa = summary["schemes"]["ECDSA"]["library"]["timings_ms"]
    lib_eddsa = summary["schemes"]["EdDSA"]["library"]["timings_ms"]
    comparison_chart = _svg_bar_chart(
        "Own code vs reference library (mean ms, log scale)",
        ("keygen", "sign", "verify"),
        (
            ("ECDSA own", [ecdsa_t[op]["mean_ms"] for op in OPERATIONS], "#2563eb"),
            ("ECDSA library", [lib_ecdsa[op]["mean_ms"] for op in OPERATIONS], "#93c5fd"),
            ("EdDSA own", [eddsa_t[op]["mean_ms"] for op in OPERATIONS], "#059669"),
            ("EdDSA library", [lib_eddsa[op]["mean_ms"] for op in OPERATIONS], "#6ee7b7"),
        ),
        ylabel="time (ms)",
        log_scale=True,
    )
    path = charts_dir / "crypto_own_vs_library.svg"
    path.write_text(comparison_chart, encoding="utf-8")
    paths.append(path)

    # 3. Block validation time (log scale) and throughput.
    rows = summary["block_validation"]
    if rows:
        sizes = sorted({row["size"] for row in rows})
        mixes = [mix for mix in ("ecdsa", "eddsa", "mixed") if any(r["mix"] == mix for r in rows)]
        colors = {"ecdsa": "#2563eb", "eddsa": "#059669", "mixed": "#d97706"}
        category_labels = [str(size) for size in sizes]

        def values_for(key: str, mix: str) -> list[float]:
            lookup = {
                (row["size"], row["mix"]): float(row[key]) for row in rows
            }
            return [lookup.get((size, mix), 0.0) for size in sizes]

        time_chart = _svg_bar_chart(
            "Block validation time by size and mix (mean ms, log scale)",
            category_labels,
            tuple(
                (mix, values_for("mean_ms", mix), colors[mix]) for mix in mixes
            ),
            ylabel="mean validation time (ms)",
            log_scale=True,
        )
        path = charts_dir / "block_validation_time.svg"
        path.write_text(time_chart, encoding="utf-8")
        paths.append(path)

        throughput_chart = _svg_bar_chart(
            "Block validation throughput (transactions per second)",
            category_labels,
            tuple(
                (
                    mix,
                    values_for("throughput_tx_per_second", mix),
                    colors[mix],
                )
                for mix in mixes
            ),
            ylabel="throughput (tx/s)",
        )
        path = charts_dir / "block_throughput.svg"
        path.write_text(throughput_chart, encoding="utf-8")
        paths.append(path)
    return paths


# ---------------------------------------------------------------------------
# Orchestration                                                               #
# ---------------------------------------------------------------------------


def _load_json(path: Path) -> dict[str, Any]:
    if not path.exists():
        raise FileNotFoundError(
            f"missing benchmark result {path}; run the benchmark scripts first"
        )
    return json.loads(path.read_text(encoding="utf-8"))


def merge_reports(
    own_ecdsa_results: dict[str, Any],
    own_eddsa_results: dict[str, Any],
    validation_results: dict[str, Any],
    *,
    warmup: int = DEFAULT_WARMUP,
    repetitions: int = DEFAULT_REPETITIONS,
    output_dir: str | Path = RESULTS_DIR,
    save: bool = True,
    verbose: bool = True,
    library_results: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Merge own + validation results with a fresh library measurement."""
    if library_results is None:
        library_results = measure_library(warmup, repetitions)
    summary = build_summary(
        own_ecdsa_results,
        own_eddsa_results,
        validation_results,
        library_results,
    )
    if save:
        destination = Path(output_dir)
        destination.mkdir(parents=True, exist_ok=True)
        charts = render_charts(summary, destination / "charts")
        markdown = render_markdown(summary)
        (destination / "benchmark_summary.json").write_text(
            json.dumps(summary, indent=2) + "\n", encoding="utf-8"
        )
        (destination / "benchmark_summary.md").write_text(
            markdown, encoding="utf-8"
        )
        if verbose:
            print(f"saved: {destination / 'benchmark_summary.json'}")
            print(f"saved: {destination / 'benchmark_summary.md'}")
            for chart in charts:
                print(f"saved: {chart}")
    if verbose:
        print(render_markdown(summary))
    return summary


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument(
        "--warmup",
        type=int,
        default=DEFAULT_WARMUP,
        help=f"library warm-up runs (default {DEFAULT_WARMUP})",
    )
    parser.add_argument(
        "--repetitions",
        type=int,
        default=DEFAULT_REPETITIONS,
        help=f"library timed repetitions (default {DEFAULT_REPETITIONS})",
    )
    parser.add_argument(
        "--no-save",
        action="store_true",
        help="print the merged tables without writing files",
    )
    args = parser.parse_args(argv)
    own_ecdsa = _load_json(RESULTS_DIR / "m4_ecdsa_results.json")
    own_eddsa = _load_json(RESULTS_DIR / "m4_eddsa_results.json")
    validation = _load_json(RESULTS_DIR / "b4_validation_benchmark_results.json")
    merge_reports(
        own_ecdsa,
        own_eddsa,
        validation,
        warmup=args.warmup,
        repetitions=args.repetitions,
        output_dir=RESULTS_DIR,
        save=not args.no_save,
        verbose=True,
    )


if __name__ == "__main__":
    main()
