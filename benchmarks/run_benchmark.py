"""Python mirror of the 500-pair GhostPrint cross-market vendor attribution benchmark."""

from __future__ import annotations

import csv
import json
import math
import re
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from forensics.bayesian_fusion import SIGNAL_WEIGHTS, compute_bayesian_fusion  # noqa: E402


def _stylometry_score(text_a: str, text_b: str) -> float:
    tokens_a = set(re.findall(r"[a-z0-9]+", text_a.lower()))
    tokens_b = set(re.findall(r"[a-z0-9]+", text_b.lower()))
    if not tokens_a or not tokens_b:
        return 0.0
    jaccard = len(tokens_a & tokens_b) / len(tokens_a | tokens_b)
    return min(1.0, round(jaccard * 1.45, 4))


def _crypto_score(deposit_usd: float, withdrawal_usd: float, latency_min: float, shared_cluster: bool) -> float:
    if deposit_usd <= 0:
        return 0.0
    fee_ratio = abs(deposit_usd - withdrawal_usd) / deposit_usd
    value_sim = max(0.0, 1.0 - fee_ratio * 4.0)
    time_sim = max(0.0, 1.0 - latency_min / 180.0)
    cluster_bonus = 0.25 if shared_cluster else 0.0
    return min(1.0, round(0.45 * value_sim + 0.30 * time_sim + cluster_bonus, 4))


def _circadian_score(hours_a: str, hours_b: str) -> float:
    ha = [int(x) for x in hours_a.split(",") if x.strip()]
    hb = [int(x) for x in hours_b.split(",") if x.strip()]
    if not ha or not hb:
        return 0.0
    mean_a = math.atan2(sum(math.sin(2 * math.pi * h / 24) for h in ha), sum(math.cos(2 * math.pi * h / 24) for h in ha))
    mean_b = math.atan2(sum(math.sin(2 * math.pi * h / 24) for h in hb), sum(math.cos(2 * math.pi * h / 24) for h in hb))
    diff_rad = abs(mean_a - mean_b)
    diff_rad = min(diff_rad, 2 * math.pi - diff_rad)
    diff_hours = diff_rad * 24 / (2 * math.pi)
    return max(0.0, min(1.0, round(1.0 - diff_hours / 8.0, 4)))


def _roc_auc(labels: list[int], scores: list[float]) -> float:
    paired = sorted(zip(scores, labels), key=lambda x: x[0], reverse=True)
    total_pos = sum(labels)
    total_neg = len(labels) - total_pos
    if total_pos == 0 or total_neg == 0:
        return 0.0
    tp = fp = 0
    prev_tpr = prev_fpr = auc = 0.0
    for idx, (score, label) in enumerate(paired):
        if label == 1:
            tp += 1
        else:
            fp += 1
        if idx == len(paired) - 1 or paired[idx + 1][0] != score:
            tpr = tp / total_pos
            fpr = fp / total_neg
            auc += (fpr - prev_fpr) * (tpr + prev_tpr) / 2.0
            prev_tpr, prev_fpr = tpr, fpr
    return round(auc, 4)


def run_benchmark() -> dict:
    csv_path = REPO_ROOT / "benchmarks" / "gwern_dnm_500_pairs.csv"
    t0 = time.perf_counter()

    labels: list[int] = []
    posteriors: list[float] = []
    preds: list[int] = []
    per_signal: dict[str, list[float]] = {k: [] for k in SIGNAL_WEIGHTS}

    with csv_path.open("r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            label = int(row["label"])
            same_prnu = row["prnu_seed_a"] == row["prnu_seed_b"]
            scores = {
                "crypto": _crypto_score(
                    float(row["deposit_usd"]),
                    float(row["withdrawal_usd"]),
                    float(row["latency_min"]),
                    row["shared_cluster"] == "true",
                ),
                "stylometry": _stylometry_score(row["text_a"], row["text_b"]),
                "prnu": 0.94 if same_prnu else 0.08,
                "pdqExif": 0.80 if same_prnu else 0.15,
                "gnn": float(row["gnn_score"]),
                "circadian": _circadian_score(row["hours_a"], row["hours_b"]),
                "logistics": float(row["logistics_score"]),
                "opsec": float(row["opsec_score"]),
            }
            for k, v in scores.items():
                per_signal[k].append(v)

            fusion = compute_bayesian_fusion(scores)
            pred = 1 if (fusion.corroboration_status == "HIGH_CORROBORATED" and fusion.bayesian_posterior >= 75.0) else 0
            labels.append(label)
            posteriors.append(fusion.bayesian_posterior)
            preds.append(pred)

    tp = sum(1 for y, p in zip(labels, preds) if y == 1 and p == 1)
    fp = sum(1 for y, p in zip(labels, preds) if y == 0 and p == 1)
    tn = sum(1 for y, p in zip(labels, preds) if y == 0 and p == 0)
    fn = sum(1 for y, p in zip(labels, preds) if y == 1 and p == 0)

    precision = round(tp / (tp + fp), 4) if (tp + fp) else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) else 0.0
    f1 = round(2 * precision * recall / (precision + recall), 4) if (precision + recall) else 0.0
    fpr = round(fp / (fp + tn), 4) if (fp + tn) else 0.0
    fp_95 = sum(1 for y, s in zip(labels, posteriors) if y == 0 and s >= 95.0)
    fpr_95 = round(fp_95 / (fp + tn), 4) if (fp + tn) else 0.0

    report = {
        "totalPairsEvaluated": len(labels),
        "confusionMatrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "metrics": {
            "precision": precision,
            "recall": recall,
            "f1Score": f1,
            "rocAuc": _roc_auc(labels, posteriors),
            "falsePositiveRate": fpr,
            "fprAt95Confidence": fpr_95,
            "totalRuntimeMs": round((time.perf_counter() - t0) * 1000.0, 2),
        },
        "ablationRocAuc": {k: _roc_auc(labels, vals) for k, vals in per_signal.items()},
    }
    return report


if __name__ == "__main__":
    print(json.dumps(run_benchmark(), indent=2))
