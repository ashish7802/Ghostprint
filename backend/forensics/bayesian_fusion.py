"""GhostPrint v2 — Gate 4 Server-Side Bayesian 8-Signal Attribution Scorer.

Exact weights from Figure 3 (summing to 1.00) with a non-negotiable 48.0%
anti-false-positive cap whenever fewer than two independent signal categories
corroborate the attribution.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Dict, List

SIGNAL_WEIGHTS: Dict[str, float] = {
    "crypto": 0.22,
    "stylometry": 0.18,
    "prnu": 0.16,
    "pdqExif": 0.12,
    "gnn": 0.12,
    "circadian": 0.08,
    "logistics": 0.07,
    "opsec": 0.05,
}

SIGNAL_CATEGORIES: Dict[str, str] = {
    "crypto": "financial",
    "stylometry": "linguistic",
    "prnu": "visual_hardware",
    "pdqExif": "visual_hardware",
    "gnn": "structural",
    "circadian": "temporal_spatial",
    "logistics": "temporal_spatial",
    "opsec": "cryptographic_opsec",
}

CORROBORATION_THRESHOLD = 0.55
SINGLE_CATEGORY_MAX_POSTERIOR = 48.0


@dataclass(frozen=True)
class BayesianFusionOutput:
    weighted_composite: float
    bayesian_posterior: float
    corroborating_signals: int
    corroborating_categories: int
    corroboration_status: str
    contributions: List[Dict[str, float | str]]


def compute_bayesian_fusion(scores: Dict[str, float], prior: float = 0.08) -> BayesianFusionOutput:
    """Compute exact 8-signal Bayesian posterior with hard 48% single-signal cap."""
    prior_odds = prior / (1.0 - prior)
    log_odds = math.log(prior_odds)

    weighted_sum = 0.0
    corroborating_signals = 0
    corroborating_categories = set()
    contributions: List[Dict[str, float | str]] = []

    for key, weight in SIGNAL_WEIGHTS.items():
        score = max(0.0, min(1.0, float(scores.get(key, 0.0))))
        weighted_sum += score * weight
        contributions.append(
            {
                "key": key,
                "weight": weight,
                "score": score,
                "weighted_contribution": round(score * weight * 100.0, 2),
            }
        )
        if score >= CORROBORATION_THRESHOLD:
            corroborating_signals += 1
            corroborating_categories.add(SIGNAL_CATEGORIES[key])

        centered = score - 0.45
        log_lr = centered * weight * 28.0
        log_odds += log_lr

    raw_posterior = (1.0 / (1.0 + math.exp(-log_odds))) * 100.0
    category_count = len(corroborating_categories)

    if category_count == 0:
        posterior = min(raw_posterior, 25.0)
        status = "INSUFFICIENT"
    elif category_count == 1:
        posterior = min(raw_posterior, SINGLE_CATEGORY_MAX_POSTERIOR)
        status = "SINGLE_SIGNAL_CAPPED"
    elif category_count == 2:
        posterior = min(raw_posterior, 84.0)
        status = "MODERATE_CORROBORATED"
    else:
        posterior = min(raw_posterior, 99.4)
        status = "HIGH_CORROBORATED"

    return BayesianFusionOutput(
        weighted_composite=round(weighted_sum * 100.0, 1),
        bayesian_posterior=round(posterior, 1),
        corroborating_signals=corroborating_signals,
        corroborating_categories=category_count,
        corroboration_status=status,
        contributions=contributions,
    )
