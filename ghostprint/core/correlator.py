"""Shared multi-signal forensic comparison & cross-case actor tracking."""

from __future__ import annotations

from typing import Any

from ghostprint.core.fusion.bayesian import FusionVerdict, compute_llr_fusion, score_graph_paths
from ghostprint.plugins.base import SignalCategory, SignalResult
from ghostprint.plugins.circadian.analyzer import CircadianAnalyzer
from ghostprint.plugins.handle_similarity.analyzer import HandleSimilarityAnalyzer
from ghostprint.plugins.onion_opsec.scanner import OnionOpsecAnalyzer, OnionSnapshot
from ghostprint.plugins.pgp_forensics.parser import PgpForensicsAnalyzer
from ghostprint.plugins.stylometry.analyzer import StylometryAnalyzer
from ghostprint.plugins.uptime_correlation.analyzer import UptimeCorrelationAnalyzer
from ghostprint.storage.sqlite_store import LocalForensicStore


def compare_case_profiles(
    case_a: dict[str, Any],
    case_b: dict[str, Any],
    *,
    store: LocalForensicStore | None = None,
) -> tuple[list[SignalResult], FusionVerdict]:
    """Run all applicable forensic analyzers between two stored case profiles."""
    meta_a: dict[str, Any] = case_a.get("metadata", {})
    meta_b: dict[str, Any] = case_b.get("metadata", {})
    signals: list[SignalResult] = []

    alias_a = str(meta_a.get("vendor_handle") or case_a.get("primary_alias") or "")
    alias_b = str(meta_b.get("vendor_handle") or case_b.get("primary_alias") or "")
    if alias_a and alias_b:
        signals.append(HandleSimilarityAnalyzer().analyze(alias_a, alias_b))

    pgp_a = meta_a.get("pgp_blocks") or []
    pgp_b = meta_b.get("pgp_blocks") or []
    if pgp_a and pgp_b:
        signals.append(PgpForensicsAnalyzer().analyze(str(pgp_a[0]), str(pgp_b[0])))
    else:
        fps_a = set(meta_a.get("pgp_fingerprints") or [])
        fps_b = set(meta_b.get("pgp_fingerprints") or [])
        if fps_a and fps_b:
            overlap = fps_a & fps_b
            signals.append(
                SignalResult(
                    "pgp_fingerprint_set",
                    SignalCategory.PGP_OPSEC,
                    score=1.0 if overlap else 0.0,
                    explanation=(
                        f"Shared PGP fingerprint(s): {sorted(overlap)}"
                        if overlap
                        else "No shared PGP fingerprints"
                    ),
                )
            )

    text_a = str(meta_a.get("clean_text") or "")
    text_b = str(meta_b.get("clean_text") or "")
    if len(text_a) >= 20 and len(text_b) >= 20:
        signals.append(StylometryAnalyzer().analyze(text_a, text_b))

    ts_a = list(meta_a.get("timestamps_utc") or [])
    ts_b = list(meta_b.get("timestamps_utc") or [])
    if ts_a and ts_b:
        signals.append(CircadianAnalyzer().analyze(ts_a, ts_b))

    wallets_a = set(meta_a.get("btc_addresses") or []) | set(meta_a.get("eth_addresses") or [])
    wallets_b = set(meta_b.get("btc_addresses") or []) | set(meta_b.get("eth_addresses") or [])
    if wallets_a and wallets_b:
        shared_w = wallets_a & wallets_b
        signals.append(
            SignalResult(
                "wallet_overlap",
                SignalCategory.CRYPTO,
                score=1.0 if shared_w else 0.0,
                explanation=(
                    f"Shared wallet(s): {sorted(shared_w)}" if shared_w else "No shared wallets"
                ),
            )
        )

    dqt_a = {
        str(m.get("dqt_sha256")) for m in (meta_a.get("media_hashes") or []) if m.get("dqt_sha256")
    }
    dqt_b = {
        str(m.get("dqt_sha256")) for m in (meta_b.get("media_hashes") or []) if m.get("dqt_sha256")
    }
    if dqt_a and dqt_b:
        shared_dqt = dqt_a & dqt_b
        signals.append(
            SignalResult(
                "media_dqt_overlap",
                SignalCategory.PDQ_EXIF,
                score=0.75 if shared_dqt else 0.0,
                explanation=("Shared JPEG DQT fingerprint" if shared_dqt else "No shared JPEG DQT"),
            )
        )

    opsec_a = meta_a.get("onion_snapshot")
    opsec_b = meta_b.get("onion_snapshot")
    if isinstance(opsec_a, dict) and isinstance(opsec_b, dict):
        snap_a = OnionSnapshot(
            host=str(opsec_a.get("host", "")),
            headers={
                "server": str(opsec_a.get("server", "")),
                "etag": str(opsec_a.get("etag", "")),
            },
            favicon_hash=opsec_a.get("favicon_hash"),
            clock_skew_sec=opsec_a.get("clock_skew_sec"),
        )
        snap_b = OnionSnapshot(
            host=str(opsec_b.get("host", "")),
            headers={
                "server": str(opsec_b.get("server", "")),
                "etag": str(opsec_b.get("etag", "")),
            },
            favicon_hash=opsec_b.get("favicon_hash"),
            clock_skew_sec=opsec_b.get("clock_skew_sec"),
        )
        signals.append(OnionOpsecAnalyzer().analyze(snap_a, snap_b))

    up_a = meta_a.get("uptime_vector")
    up_b = meta_b.get("uptime_vector")
    if isinstance(up_a, list) and isinstance(up_b, list):
        signals.append(UptimeCorrelationAnalyzer().analyze(up_a, up_b))

    if store is not None:
        n_a = f"{case_a['case_id']}:root"
        n_b = f"{case_b['case_id']}:root"
        if n_a in store.graph and n_b in store.graph:
            signals.append(score_graph_paths(store.graph, n_a, n_b))

    verdict = compute_llr_fusion(signals)
    return signals, verdict
