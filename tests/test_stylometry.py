"""Unit tests for Anti-LLM Stylometry & Linguistic DNA plugin."""

from __future__ import annotations

from ghostprint.plugins.stylometry.analyzer import StylometryAnalyzer


def test_stylometry_scores_same_author_higher_than_unrelated() -> None:
    a1 = (
        "Fast EU tracked dispatch via PostNL, double vacuum sealed! "
        "Always check PGP before sending coin.. no exceptions."
    )
    a2 = (
        "Fast EU tracked dispatch via PostNL, double vacuum sealed! "
        "Always verify PGP before sending coin.. zero exceptions."
    )
    b = (
        "Quantum field theory describes subatomic particle interactions using "
        "gauge symmetry groups across Lorentzian manifolds."
    )

    analyzer = StylometryAnalyzer()
    same = analyzer.analyze(a1, a2)
    diff = analyzer.analyze(a1, b)

    assert same.score > diff.score
    assert same.score >= 0.70
    assert same.weight_multiplier == 1.0


def test_anti_llm_guardrail_downgrades_llm_rewritten_text() -> None:
    llm_text_a = (
        "Furthermore, it is important to note that our comprehensive logistics "
        "pipeline will utilize seamless packaging. Additionally, we ensure "
        "paramount operational security for every dispatch. Moreover, in conclusion, "
        "our reliable service remains consistent."
    )
    llm_text_b = (
        "Furthermore, it is important to note that our comprehensive delivery "
        "workflow will utilize seamless stealth. Additionally, we ensure "
        "paramount customer privacy for every order. Moreover, in conclusion, "
        "our reliable platform remains active."
    )

    analyzer = StylometryAnalyzer()
    res = analyzer.analyze(llm_text_a, llm_text_b)

    assert res.evidence["llm_downgraded"] is True
    assert res.weight_multiplier == 0.25
