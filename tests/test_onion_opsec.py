"""Unit tests for Onion OPSEC & Clearnet Pivot Scanner."""

from __future__ import annotations

from datetime import UTC, datetime

from ghostprint.plugins.onion_opsec.scanner import (
    OnionOpsecAnalyzer,
    OnionSnapshot,
    compute_clock_skew_seconds,
    detect_server_status_leak,
    shodan_favicon_hash,
)


def test_shodan_favicon_hash_deterministic() -> None:
    h1 = shodan_favicon_hash(b"\x00\x01\x02\x03favicon-bytes")
    h2 = shodan_favicon_hash(b"\x00\x01\x02\x03favicon-bytes")
    h3 = shodan_favicon_hash(b"different-favicon")
    assert isinstance(h1, int)
    assert h1 == h2
    assert h1 != h3


def test_clock_skew_and_server_status_leak() -> None:
    ref = datetime(2026, 11, 30, 12, 0, 0, tzinfo=UTC)
    skew = compute_clock_skew_seconds("Mon, 30 Nov 2026 12:00:42 GMT", reference_utc=ref)
    assert skew == 42.0

    leaks = detect_server_status_leak(
        "<html><body>Apache Server Status for 127.0.0.1</body></html>"
    )
    assert leaks == ["apache_server_status"]


def test_onion_opsec_analyzer_detects_clearnet_mirror() -> None:
    onion = OnionSnapshot(
        host="abc123.onion",
        headers={"server": "nginx/1.24.0 (Ubuntu)", "etag": '"654321-1a2b"'},
        favicon_hash=123456789,
        tls_cert_sha256="deadbeef" * 8,
        clock_skew_sec=42.0,
    )
    clearnet = OnionSnapshot(
        host="203.0.113.10",
        headers={"server": "nginx/1.24.0 (Ubuntu)", "etag": '"654321-1a2b"'},
        favicon_hash=123456789,
        tls_cert_sha256="deadbeef" * 8,
        clock_skew_sec=41.5,
    )
    unrelated = OnionSnapshot(
        host="198.51.100.5",
        headers={"server": "Apache/2.4"},
        favicon_hash=-999,
        clock_skew_sec=0.0,
    )

    analyzer = OnionOpsecAnalyzer()
    res_match = analyzer.analyze(onion, clearnet)
    res_diff = analyzer.analyze(onion, unrelated)

    assert res_match.score >= 0.90
    assert "tls_cert_sha256_match" in res_match.evidence["matched_signals"]
    assert "correlated_clock_skew" in res_match.evidence["matched_signals"]
    assert res_diff.score == 0.0
