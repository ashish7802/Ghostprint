"""Explainable Bayesian fusion & deterministic graph-path scoring."""

from ghostprint.core.fusion.bayesian import (
    CANONICAL_WEIGHTS,
    SINGLE_CATEGORY_POSTERIOR_CAP,
    FusionVerdict,
    compute_llr_fusion,
    score_graph_paths,
)

__all__ = [
    "CANONICAL_WEIGHTS",
    "SINGLE_CATEGORY_POSTERIOR_CAP",
    "FusionVerdict",
    "compute_llr_fusion",
    "score_graph_paths",
]
