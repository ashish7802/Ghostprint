"""Unit tests for Multi-Chain Crypto Attribution plugin."""

from __future__ import annotations

from ghostprint.plugins.crypto_tracer.tracer import (
    ChainTransfer,
    CryptoTracerAnalyzer,
    UtxoOutput,
    UtxoTransaction,
    cluster_common_input_ownership,
    detect_change_output,
    trace_peel_chain,
)


def test_cio_clustering_skips_coinjoin() -> None:
    normal_tx = UtxoTransaction(
        txid="tx1",
        input_addresses=("bc1q_a1", "bc1q_a2"),
        outputs=(UtxoOutput("1Pay", 100_000), UtxoOutput("bc1q_chg", 451_234)),
    )
    coinjoin_tx = UtxoTransaction(
        txid="tx_cj",
        input_addresses=("bc1q_u1", "bc1q_u2", "bc1q_u3", "bc1q_u4"),
        outputs=(
            UtxoOutput("bc1q_o1", 500_000),
            UtxoOutput("bc1q_o2", 500_000),
            UtxoOutput("bc1q_o3", 500_000),
            UtxoOutput("bc1q_o4", 123_456),
        ),
    )
    clusters = cluster_common_input_ownership([normal_tx, coinjoin_tx])
    assert any({"bc1q_a1", "bc1q_a2"} == c for c in clusters.values())
    assert not any("bc1q_u1" in c and "bc1q_u2" in c for c in clusters.values())


def test_change_detection_and_peel_chain() -> None:
    tx1 = UtxoTransaction(
        txid="p1",
        input_addresses=("bc1q_start",),
        outputs=(UtxoOutput("1VendorPay", 1_000_000), UtxoOutput("bc1q_hop1", 8_943_210)),
    )
    tx2 = UtxoTransaction(
        txid="p2",
        input_addresses=("bc1q_hop1",),
        outputs=(UtxoOutput("1VendorPay2", 500_000), UtxoOutput("bc1q_hop2", 8_440_111)),
    )
    assert detect_change_output(tx1) == "bc1q_hop1"
    chain = trace_peel_chain([tx1, tx2], "bc1q_start")
    assert chain == ["bc1q_start", "bc1q_hop1", "bc1q_hop2"]


def test_cross_chain_bridge_correlation_and_negative_latency_rejection() -> None:
    dep = ChainTransfer("ETH", "0xA", 5000.0, "2026-11-30T10:00:00Z", "n1", "c1")
    wdr_ok = ChainTransfer("ARB", "0xB", 4970.0, "2026-11-30T10:08:00Z", "n1", "c1")
    wdr_neg = ChainTransfer("ARB", "0xB", 4970.0, "2026-11-30T09:50:00Z", "n1", "c1")

    analyzer = CryptoTracerAnalyzer()
    res_ok = analyzer.analyze(dep, wdr_ok)
    res_neg = analyzer.analyze(dep, wdr_neg)

    assert res_ok.score >= 0.85
    assert res_neg.score == 0.0
