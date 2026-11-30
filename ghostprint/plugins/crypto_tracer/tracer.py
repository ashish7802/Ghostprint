"""UTXO clustering, change-address detection, peel-chain & cross-chain bridge correlation."""

from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from ghostprint.plugins.base import BaseAnalyzer, SignalCategory, SignalResult


@dataclass(frozen=True)
class UtxoOutput:
    address: str
    amount_sat: int


@dataclass(frozen=True)
class UtxoTransaction:
    txid: str
    input_addresses: tuple[str, ...]
    outputs: tuple[UtxoOutput, ...]


@dataclass(frozen=True)
class ChainTransfer:
    chain: str
    address: str
    amount_usd: float
    timestamp_utc: str
    nonce_pattern: str = ""
    cluster_id: str = ""


def _address_family(addr: str) -> str:
    if addr.startswith("bc1p"):
        return "p2tr"
    if addr.startswith(("bc1q", "ltc1q")):
        return "bech32"
    if addr.startswith(("3", "M")):
        return "p2sh"
    if addr.startswith(("1", "L")):
        return "p2pkh"
    return "other"


def _is_probable_coinjoin(tx: UtxoTransaction) -> bool:
    if len(tx.input_addresses) < 4 or len(tx.outputs) < 3:
        return False
    counts = Counter(out.amount_sat for out in tx.outputs)
    return any(cnt >= 3 for cnt in counts.values())


def cluster_common_input_ownership(txs: list[UtxoTransaction]) -> dict[str, set[str]]:
    """Cluster UTXO addresses using Common-Input-Ownership (excluding CoinJoin txs)."""
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: str, b: str) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    for tx in txs:
        if _is_probable_coinjoin(tx) or len(tx.input_addresses) < 2:
            continue
        first = tx.input_addresses[0]
        for addr in tx.input_addresses[1:]:
            union(first, addr)

    clusters: dict[str, set[str]] = {}
    for addr in parent:
        root = find(addr)
        clusters.setdefault(root, set()).add(addr)
    return clusters


def _is_round_satoshi(sat: int) -> bool:
    # Trailing zeros >= 5 in base 10 (e.g. 0.01 BTC = 1_000_000 sat)
    return sat > 0 and sat % 100_000 == 0


def detect_change_output(tx: UtxoTransaction) -> str | None:
    """Identify the most likely change output address in a 2-output UTXO tx."""
    if len(tx.outputs) != 2 or not tx.input_addresses:
        return None
    input_families = {_address_family(a) for a in tx.input_addresses}
    out0, out1 = tx.outputs[0], tx.outputs[1]
    fam0, fam1 = _address_family(out0.address), _address_family(out1.address)

    # Heuristic 1: Address-type mismatch (change matches input script family)
    if fam0 in input_families and fam1 not in input_families:
        return out0.address
    if fam1 in input_families and fam0 not in input_families:
        return out1.address

    # Heuristic 2: Round-number payment vs non-round change
    r0, r1 = _is_round_satoshi(out0.amount_sat), _is_round_satoshi(out1.amount_sat)
    if r0 and not r1:
        return out1.address
    if r1 and not r0:
        return out0.address
    return None


def trace_peel_chain(txs: list[UtxoTransaction], start_address: str) -> list[str]:
    """Follow sequential 2-output peel-chain hops starting from start_address."""
    by_input: dict[str, list[UtxoTransaction]] = {}
    for tx in txs:
        for inp in tx.input_addresses:
            by_input.setdefault(inp, []).append(tx)

    chain: list[str] = [start_address]
    visited: set[str] = {start_address}
    current = start_address
    while current in by_input:
        next_addr: str | None = None
        for tx in by_input[current]:
            if len(tx.outputs) != 2:
                continue
            change = detect_change_output(tx)
            if change is None:
                # Fallback: larger output is peel continuation
                sorted_outs = sorted(tx.outputs, key=lambda o: o.amount_sat, reverse=True)
                change = sorted_outs[0].address
            if change not in visited:
                next_addr = change
                break
        if next_addr is None:
            break
        visited.add(next_addr)
        chain.append(next_addr)
        current = next_addr
    return chain


def correlate_cross_chain_transfer(
    deposit: ChainTransfer,
    withdrawal: ChainTransfer,
    *,
    max_fee_ratio: float = 0.08,
    max_latency_sec: float = 7200.0,
) -> tuple[float, dict[str, Any]]:
    """Score cross-chain bridge/swap correlation using amount delta and latency."""
    if deposit.amount_usd <= 0 or withdrawal.amount_usd <= 0:
        return 0.0, {"reason": "non_positive_amount"}

    dt_dep = datetime.fromisoformat(deposit.timestamp_utc.replace("Z", "+00:00"))
    dt_wdr = datetime.fromisoformat(withdrawal.timestamp_utc.replace("Z", "+00:00"))
    latency_sec = (dt_wdr - dt_dep).total_seconds()
    if latency_sec < 0 or latency_sec > max_latency_sec:
        return 0.0, {"reason": "invalid_latency", "latency_sec": latency_sec}

    fee_ratio = (deposit.amount_usd - withdrawal.amount_usd) / deposit.amount_usd
    if fee_ratio < -0.005 or fee_ratio > max_fee_ratio:
        return 0.0, {"reason": "fee_delta_out_of_bounds", "fee_ratio": round(fee_ratio, 4)}

    # Tight fee match (peak around 0.1% - 1.5% bridge fee) and exponential time decay
    fee_score = max(0.0, 1.0 - (abs(fee_ratio - 0.005) / max_fee_ratio))
    time_score = math.exp(-latency_sec / 1800.0)
    base_score = 0.45 * fee_score + 0.30 * time_score

    if deposit.cluster_id and deposit.cluster_id == withdrawal.cluster_id:
        base_score += 0.15
    if deposit.nonce_pattern and deposit.nonce_pattern == withdrawal.nonce_pattern:
        base_score += 0.10

    return min(1.0, round(base_score, 4)), {
        "latency_sec": round(latency_sec, 2),
        "fee_ratio": round(fee_ratio, 4),
        "fee_score": round(fee_score, 4),
        "time_score": round(time_score, 4),
    }


class CryptoTracerAnalyzer(BaseAnalyzer):
    """Unified multi-chain & UTXO attribution analyzer."""

    name = "crypto_tracer_analyzer"
    category = SignalCategory.CRYPTO

    def analyze(self, subject_a: Any, subject_b: Any = None, **kwargs: Any) -> SignalResult:
        if isinstance(subject_a, ChainTransfer) and isinstance(subject_b, ChainTransfer):
            score, details = correlate_cross_chain_transfer(subject_a, subject_b)
            return SignalResult(
                plugin_name=self.name,
                category=self.category,
                score=score,
                explanation=(
                    f"Cross-chain bridge correlation {subject_a.chain}->{subject_b.chain}: "
                    f"score={score:.2f}"
                ),
                evidence=details,
            )

        if isinstance(subject_a, list) and all(isinstance(x, UtxoTransaction) for x in subject_a):
            clusters = cluster_common_input_ownership(subject_a)
            largest = max((len(c) for c in clusters.values()), default=0)
            score = min(1.0, 0.25 * max(0, largest - 1)) if largest >= 2 else 0.0
            return SignalResult(
                plugin_name=self.name,
                category=self.category,
                score=round(score, 4),
                explanation=f"UTXO CIO clustering found {len(clusters)} cluster(s)",
                evidence={"cluster_count": len(clusters), "largest_cluster_size": largest},
            )

        raise TypeError("CryptoTracerAnalyzer requires ChainTransfer pair or list[UtxoTransaction]")
