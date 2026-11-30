"""Adversarial & FPR gate tests for Phase 3 Research RFCs (RFC-001 & RFC-002)."""

from __future__ import annotations

from ghostprint.plugins.handle_similarity.analyzer import HandleSimilarityAnalyzer
from ghostprint.plugins.uptime_correlation.analyzer import UptimeCorrelationAnalyzer


def test_rfc001_handle_similarity_adversarial_and_fpr_gate() -> None:
    analyzer = HandleSimilarityAnalyzer()

    positives = [
        ("@Sh4d0wV3nd0r_2025", "ShadowVendor_ops"),
        ("krаken_mаrket", "kraken_market_v2"),  # Cyrillic homoglyphs 'а'
        ("GhostPrint_Labs", "gh0stpr1nt_l4bs"),
    ]
    hard_negatives = [
        ("admin", "admin_2026"),  # Generic role handle
        ("support_ops", "support_v2"),  # Generic role handle
        ("BlueFalcon", "RedDragon"),
        ("NordicExpress", "SouthCargo"),
        ("x1", "x2"),  # Too short
    ]

    tp = sum(1 for a, b in positives if analyzer.analyze(a, b).score >= 0.70)
    fp = sum(1 for a, b in hard_negatives if analyzer.analyze(a, b).score >= 0.70)
    fpr = fp / len(hard_negatives)
    recall = tp / len(positives)

    assert recall == 1.0
    assert fpr <= 0.02


def test_rfc002_uptime_correlation_rejects_always_on_false_positives() -> None:
    analyzer = UptimeCorrelationAnalyzer()

    # True co-hosted pair sharing synchronized outages
    a = [1, 1, 0, 0, 1, 1, 1, 0, 1, 1, 0, 1]
    b = [1, 1, 0, 0, 1, 1, 1, 0, 1, 1, 0, 1]
    res_pos = analyzer.analyze(a, b)
    assert res_pos.score >= 0.95

    # Hard negative: two unrelated always-on 100% uptime services
    always_on_1 = [1] * 24
    always_on_2 = [1] * 24
    res_neg = analyzer.analyze(always_on_1, always_on_2)
    assert res_neg.score == 0.0
