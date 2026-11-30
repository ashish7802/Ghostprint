"""Unit tests for Bayesian LLR fusion, graph-path scoring, Ed25519 PDF & STIX 2.1."""

from __future__ import annotations

from ghostprint.core.export.dossier import (
    build_stix21_bundle,
    export_signed_pdf_dossier,
    verify_dossier_signature,
)
from ghostprint.core.fusion.bayesian import (
    SINGLE_CATEGORY_POSTERIOR_CAP,
    compute_llr_fusion,
    score_graph_paths,
)
from ghostprint.plugins.base import SignalCategory, SignalResult
from ghostprint.storage.sqlite_store import LocalForensicStore


def test_bayesian_fusion_enforces_single_category_cap() -> None:
    single = [
        SignalResult("crypto", SignalCategory.CRYPTO, 0.98),
        SignalResult("stylometry", SignalCategory.STYLOMETRY, 0.10),
    ]
    verdict = compute_llr_fusion(single)
    assert verdict.single_category_capped is True
    assert verdict.posterior <= SINGLE_CATEGORY_POSTERIOR_CAP


def test_bayesian_fusion_multi_signal_corroboration_and_graph_path() -> None:
    store = LocalForensicStore(":memory:")
    try:
        store.create_case("C-FUS", "Fusion", "AliasA")
        store.add_node("C-FUS", "a", "AliasA", "Alias")
        store.add_node("C-FUS", "w", "bc1q_shared", "Wallet")
        store.add_node("C-FUS", "b", "AliasB", "Alias")
        store.add_edge("C-FUS", "e1", "a", "w", "USES_WALLET", "crypto", 0.92)
        store.add_edge("C-FUS", "e2", "w", "b", "WITHDRAWS_TO", "crypto", 0.90)

        graph_sig = score_graph_paths(store.graph, "a", "b")
        assert graph_sig.score >= 0.75

        verdict = compute_llr_fusion(
            [
                SignalResult("crypto", SignalCategory.CRYPTO, 0.92),
                SignalResult("stylometry", SignalCategory.STYLOMETRY, 0.88),
                SignalResult("prnu", SignalCategory.PRNU, 0.91),
                graph_sig,
            ]
        )
        assert verdict.single_category_capped is False
        assert verdict.posterior >= 0.80
        assert verdict.verdict_label == "HIGH_ATTRIBUTION_CORROBORATED"

        dossier = export_signed_pdf_dossier("C-FUS", "AliasA", verdict, [graph_sig])
        assert dossier.pdf_bytes.startswith(b"%PDF-")
        assert verify_dossier_signature(dossier) is True

        bundle = build_stix21_bundle("C-FUS", "AliasA", verdict, ["bc1q_shared"])
        assert bundle["type"] == "bundle"
        assert len(bundle["objects"]) == 3
    finally:
        store.close()
