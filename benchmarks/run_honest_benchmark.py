"""Honest benchmark runner for GhostPrint v3 over CSV datasets (no synthetic 100% claims)."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

from ghostprint.core.fusion.bayesian import compute_llr_fusion
from ghostprint.plugins.circadian.analyzer import CircadianAnalyzer
from ghostprint.plugins.crypto_tracer.tracer import ChainTransfer, CryptoTracerAnalyzer
from ghostprint.plugins.stylometry.analyzer import StylometryAnalyzer


def evaluate_csv(csv_path: Path, threshold: float = 0.50) -> dict[str, float | int]:
    stylometry = StylometryAnalyzer()
    circadian = CircadianAnalyzer()
    crypto = CryptoTracerAnalyzer()

    tp = fp = tn = fn = 0
    with csv_path.open("r", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            label = int(row["label"])
            hours_a = [int(h) for h in row["hours_a"].split(",") if h.strip()]
            hours_b = [int(h) for h in row["hours_b"].split(",") if h.strip()]

            dep = ChainTransfer(
                "BTC",
                row["alias_a"],
                float(row["deposit_usd"]),
                "2026-11-30T10:00:00Z",
                cluster_id="c1" if row.get("shared_cluster", "").lower() == "true" else "c_a",
            )
            wdr = ChainTransfer(
                "ETH",
                row["alias_b"],
                float(row["withdrawal_usd"]),
                f"2026-11-30T10:{min(59, int(float(row['latency_min']))):02d}:00Z",
                cluster_id="c1" if row.get("shared_cluster", "").lower() == "true" else "c_b",
            )

            sig_sty = stylometry.analyze(row["text_a"], row["text_b"])
            sig_cir = circadian.analyze(hours_a, hours_b)
            sig_cry = crypto.analyze(dep, wdr)
            verdict = compute_llr_fusion([sig_sty, sig_cir, sig_cry])

            pred = 1 if verdict.posterior >= threshold else 0
            if pred == 1 and label == 1:
                tp += 1
            elif pred == 1 and label == 0:
                fp += 1
            elif pred == 0 and label == 0:
                tn += 1
            else:
                fn += 1

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    return {
        "total_pairs": tp + fp + tn + fn,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="GhostPrint v3 Honest Benchmark")
    parser.add_argument(
        "--csv",
        type=Path,
        default=Path("benchmarks/sample_gwern_subset.csv"),
        help="Path to labeled evaluation CSV",
    )
    parser.add_argument("--threshold", type=float, default=0.50)
    args = parser.parse_args()
    metrics = evaluate_csv(args.csv, threshold=args.threshold)
    print(json.dumps(metrics, indent=2))


if __name__ == "__main__":
    main()
