"""
test_merge_benchmarks.py -- tests for merge_benchmarks.py (final tables,
own-vs-library comparison, cost model fit and SVG charts).

Run with:  python -m unittest tests.test_merge_benchmarks -v
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from benchmarks import merge_benchmarks


def _summary(mean: float, stdev: float = 1.0, samples=None) -> dict:
    samples = [mean] if samples is None else samples
    return {
        "mean_ms": mean,
        "median_ms": mean,
        "stdev_ms": stdev,
        "min_ms": min(samples),
        "max_ms": max(samples),
        "samples_ms": samples,
    }


def _own_report(scheme: str, keygen: float, sign: float, verify: float) -> dict:
    return {
        "algorithm": scheme,
        "curve": "secp256k1" if scheme == "ECDSA" else "Ed25519",
        "hash": "SHA-256" if scheme == "ECDSA" else "SHA-512",
        "warmup_runs": 1,
        "repetitions": 2,
        "sizes": {
            "private_key_bytes": 32,
            "public_key_bytes": 33 if scheme == "ECDSA" else 32,
            "signature_bytes": 64,
        },
        "timings_ms": {
            "keygen": _summary(keygen),
            "sign": _summary(sign),
            "verify": _summary(verify),
        },
        "checks": {"deterministic_signature": True},
    }


def _validation_report() -> dict:
    blocks = []
    for size in (10, 100):
        for mix, slope in (("ecdsa", 2.0), ("eddsa", 3.0), ("mixed", 2.5)):
            mean = 5.0 + slope * size
            counts = {
                "ecdsa": size if mix == "ecdsa" else size // 2 if mix == "mixed" else 0,
                "eddsa": size if mix == "eddsa" else size // 2 if mix == "mixed" else 0,
            }
            blocks.append(
                {
                    "size": size,
                    "mix": mix,
                    "scheme_counts": counts,
                    "warmup_runs": 1,
                    "repetitions": 2,
                    "validation_time_ms": _summary(mean, samples=[mean - 0.5, mean + 0.5]),
                    "throughput_tx_per_second": size * 1000.0 / mean,
                    "checks": {"valid_block_accepted": True},
                }
            )
    return {
        "warmup_runs": 1,
        "repetitions": {"10": 2, "100": 2},
        "mixes": ["ecdsa", "eddsa", "mixed"],
        "blocks": blocks,
    }


class TestLibraryMeasurement(unittest.TestCase):
    def test_library_timings_and_cross_checks(self):
        results = merge_benchmarks.measure_library(warmup=0, repetitions=2)
        self.assertEqual(
            results["message_hex"], merge_benchmarks.BENCHMARK_MESSAGE.hex()
        )
        self.assertIn("cryptography", results["library"])
        for scheme in ("ECDSA", "EdDSA"):
            scheme_result = results[scheme]
            for operation in ("keygen", "sign", "verify"):
                summary = scheme_result["timings_ms"][operation]
                self.assertGreaterEqual(summary["mean_ms"], 0)
                self.assertEqual(len(summary["samples_ms"]), 2)
            self.assertTrue(all(scheme_result["checks"].values()))
        self.assertEqual(results["ECDSA"]["sizes"]["signature_bytes"], 64)
        self.assertEqual(results["EdDSA"]["sizes"]["public_key_bytes"], 32)


class TestMergeReports(unittest.TestCase):
    def setUp(self):
        self.ecdsa = _own_report("ECDSA", keygen=40.0, sign=45.0, verify=85.0)
        self.eddsa = _own_report("EdDSA", keygen=90.0, sign=160.0, verify=165.0)
        self.validation = _validation_report()
        self.library = merge_benchmarks.measure_library(warmup=0, repetitions=1)

    def test_summary_tables_and_cost_model(self):
        summary = merge_benchmarks.build_summary(
            self.ecdsa, self.eddsa, self.validation, self.library
        )
        self.assertEqual(len(summary["sizes_table"]), 2)
        self.assertEqual(len(summary["timings_table_ms"]), 4)
        self.assertEqual(set(summary["schemes"]), {"ECDSA", "EdDSA"})
        self.assertEqual(
            summary["schemes"]["ECDSA"]["own"]["timings_ms"]["verify"]["mean_ms"],
            85.0,
        )
        self.assertEqual(len(summary["block_validation"]), 6)
        self.assertIn("ecdsa", summary["cost_model_fit"])
        fit = summary["cost_model_fit"]["ecdsa"]
        self.assertAlmostEqual(fit["slope_ms_per_tx"], 2.0, places=4)
        self.assertAlmostEqual(fit["intercept_ms"], 5.0, places=4)
        self.assertAlmostEqual(fit["predicted_slope_from_crypto_verify_ms"], 85.0)
        self.assertAlmostEqual(fit["r_squared"], 1.0, places=6)

        markdown = merge_benchmarks.render_markdown(summary)
        self.assertIn("## Key and signature sizes", markdown)
        self.assertIn("## Block validation (B4)", markdown)
        self.assertIn("crypto_timings_own.svg", markdown)
        self.assertIn("| ECDSA | own |", markdown)

    def test_merge_writes_json_markdown_and_svg_charts(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            summary = merge_benchmarks.merge_reports(
                self.ecdsa,
                self.eddsa,
                self.validation,
                output_dir=output,
                save=True,
                verbose=False,
                library_results=self.library,
            )
            json_path = output / "benchmark_summary.json"
            md_path = output / "benchmark_summary.md"
            self.assertTrue(json_path.exists())
            self.assertTrue(md_path.exists())
            loaded = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(loaded["generated_by"], "merge_benchmarks.py")
            self.assertEqual(loaded["sizes_table"], summary["sizes_table"])
            charts = sorted((output / "charts").glob("*.svg"))
            self.assertEqual(len(charts), 4)
            for chart in charts:
                text = chart.read_text(encoding="utf-8")
                self.assertTrue(text.startswith("<svg"))
                self.assertIn("</svg>", text)
                self.assertGreater(len(text), 200)


if __name__ == "__main__":
    unittest.main(verbosity=2)
