"""Explainable Bayesian LLR fusion and deterministic NetworkX graph-path scoring."""

from __future__ import annotations

import math
from dataclasses import dataclass

import networkx as nx

from ghostprint.plugins.base import SignalCategory, SignalResult

CANONICAL_WEIGHTS: dict[SignalCategory, float] = {
    SignalCategory.CRYPTO: 0.22,
    SignalCategory.STYLOMETRY: 0.18,
    SignalCategory.PRNU: 0.16,
    SignalCategory.PDQ_EXIF: 0.10,
    SignalCategory.GRAPH_PATH: 0.12,
    SignalCategory.CIRCADIAN: 0.08,
    SignalCategory.PGP_OPSEC: 0.08,
    SignalCategory.ONION_OPSEC: 0.06,
}

SINGLE_CATEGORY_POSTERIOR_CAP = 0.48
PRIOR_PROBABILITY = 0.05


@dataclass(frozen=True)
class FusionVerdict:
    posterior: float  # [0.0, 1.0]
    posterior_pct: float
    total_llr: float
    active_categories: int
    single_category_capped: bool
    verdict_label: str
    per_signal_llr: dict[str, float]


def score_graph_paths(
    graph: nx.MultiDiGraph,
    source_node: str,
    target_node: str,
    *,
    cutoff: int = 4,
) -> SignalResult:
    """Deterministic NetworkX multi-hop path scoring (replaces untrained GNN)."""
    if source_node not in graph or target_node not in graph:
        return SignalResult(
            plugin_name="deterministic_graph_path",
            category=SignalCategory.GRAPH_PATH,
            score=0.0,
            explanation="One or both nodes absent from entity graph",
        )

    undirected = graph.to_undirected()
    paths = list(
        nx.all_simple_paths(undirected, source=source_node, target=target_node, cutoff=cutoff)
    )
    if not paths:
        return SignalResult(
            plugin_name="deterministic_graph_path",
            category=SignalCategory.GRAPH_PATH,
            score=0.0,
            explanation="No simple path within 4 hops",
        )

    best_path_score = 0.0
    distinct_signals: set[str] = set()
    for path in paths[:25]:
        hop_product = 1.0
        for u, v in zip(path, path[1:], strict=False):
            edge_dict = undirected.get_edge_data(u, v) or {}
            best_edge = max((float(d.get("score", 0.5)) for d in edge_dict.values()), default=0.5)
            for d in edge_dict.values():
                if "signal_category" in d:
                    distinct_signals.add(str(d["signal_category"]))
            hop_product *= best_edge
        # Decay slightly with path length
        decayed = hop_product * (0.90 ** max(0, len(path) - 2))
        best_path_score = max(best_path_score, decayed)

    diversity_bonus = min(0.15, 0.05 * len(distinct_signals))
    final_score = min(1.0, round(best_path_score + diversity_bonus, 4))
    return SignalResult(
        plugin_name="deterministic_graph_path",
        category=SignalCategory.GRAPH_PATH,
        score=final_score,
        explanation=(
            f"Found {len(paths)} path(s) within {cutoff} hops across "
            f"{len(distinct_signals)} signal category(s)"
        ),
        evidence={"path_count": len(paths), "distinct_signals": sorted(distinct_signals)},
    )


def compute_llr_fusion(
    signals: list[SignalResult],
    *,
    prior: float = PRIOR_PROBABILITY,
) -> FusionVerdict:
    """Fuse multi-modal SignalResults using calibrated LLR with single-category cap."""
    prior_logit = math.log(prior / (1.0 - prior))
    total_llr = 0.0
    per_signal_llr: dict[str, float] = {}
    strong_categories: set[SignalCategory] = set()

    for sig in signals:
        weight = CANONICAL_WEIGHTS.get(sig.category, 0.05) * sig.weight_multiplier * sig.confidence
        clipped = min(0.98, max(0.02, sig.score))
        # Scale LLR so strong multi-signal evidence overcomes prior_logit (~-2.94)
        llr = weight * 8.0 * math.log(clipped / (1.0 - clipped))
        total_llr += llr
        per_signal_llr[sig.category.value] = round(llr, 4)
        if sig.score >= 0.55:
            strong_categories.add(sig.category)

    raw_logit = prior_logit + total_llr
    posterior = 1.0 / (1.0 + math.exp(-raw_logit))

    capped = False
    if len(strong_categories) < 2 and posterior > SINGLE_CATEGORY_POSTERIOR_CAP:
        posterior = SINGLE_CATEGORY_POSTERIOR_CAP
        capped = True

    if posterior >= 0.80:
        label = "HIGH_ATTRIBUTION_CORROBORATED"
    elif posterior >= 0.50:
        label = "MODERATE_INVESTIGATIVE_LEAD"
    else:
        label = "INSUFFICIENT_OR_SINGLE_VECTOR"

    return FusionVerdict(
        posterior=round(posterior, 4),
        posterior_pct=round(posterior * 100.0, 2),
        total_llr=round(total_llr, 4),
        active_categories=len(strong_categories),
        single_category_capped=capped,
        verdict_label=label,
        per_signal_llr=per_signal_llr,
    )
