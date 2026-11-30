"""Permanent regression tests for critical forensic edge cases."""

from __future__ import annotations

from ghostprint.plugins.crypto_tracer.tracer import ChainTransfer, CryptoTracerAnalyzer
from ghostprint.plugins.handle_similarity.analyzer import HandleSimilarityAnalyzer
from ghostprint.plugins.stylometry.analyzer import StylometryAnalyzer


def test_regression_negative_latency_never_scores_positive() -> None:
    dep = ChainTransfer("BTC", "bc1q_a", 1000.0, "2026-11-30T12:00:00Z")
    wdr = ChainTransfer("ETH", "0x_b", 990.0, "2026-11-30T11:59:59Z")
    res = CryptoTracerAnalyzer().analyze(dep, wdr)
    assert res.score == 0.0


def test_regression_generic_handle_never_triggers_high_score() -> None:
    res = HandleSimilarityAnalyzer().analyze("admin", "admin_official")
    assert res.score <= 0.15
    assert res.weight_multiplier <= 0.15


def test_regression_short_text_confidence_bounded() -> None:
    res = StylometryAnalyzer().analyze("hello world", "hello world")
    assert res.confidence < 0.25
