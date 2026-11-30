"""Passive Onion OPSEC & Clearnet Pivot Scanner."""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any

from ghostprint.network.tor_client import TorConfig, TorHttpClient
from ghostprint.plugins.base import (
    BaseAnalyzer,
    BaseCollector,
    EvidenceArtifact,
    SignalCategory,
    SignalResult,
)


def _murmurhash3_x86_32(data: bytes, seed: int = 0) -> int:
    """Pure-Python 32-bit MurmurHash3 (x86) returning signed 32-bit int."""
    c1 = 0xCC9E2D51
    c2 = 0x1B873593
    length = len(data)
    h1 = seed & 0xFFFFFFFF
    rounded_end = length & 0xFFFFFFFC

    for i in range(0, rounded_end, 4):
        k1 = (
            data[i]
            | (data[i + 1] << 8)
            | (data[i + 2] << 16)
            | (data[i + 3] << 24)
        )
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF

    k1 = 0
    tail = length & 0x03
    if tail == 3:
        k1 ^= data[rounded_end + 2] << 16
    if tail >= 2:
        k1 ^= data[rounded_end + 1] << 8
    if tail >= 1:
        k1 ^= data[rounded_end]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1

    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16

    if h1 & 0x80000000:
        return h1 - 0x100000000
    return h1


def shodan_favicon_hash(favicon_bytes: bytes) -> int:
    """Compute Shodan-compatible MurmurHash3 of base64-encoded favicon."""
    b64 = base64.encodebytes(favicon_bytes)  # includes 76-char newlines, matching Shodan
    return _murmurhash3_x86_32(b64, seed=0)


def compute_clock_skew_seconds(
    http_date_header: str,
    reference_utc: datetime | None = None,
) -> float | None:
    """Compute server clock drift (server_time - reference_utc) in seconds."""
    if not http_date_header.strip():
        return None
    try:
        server_dt = parsedate_to_datetime(http_date_header.strip())
    except (TypeError, ValueError):
        return None
    if server_dt.tzinfo is None:
        server_dt = server_dt.replace(tzinfo=UTC)
    ref = reference_utc or datetime.now(UTC)
    return (server_dt.astimezone(UTC) - ref.astimezone(UTC)).total_seconds()


_APACHE_STATUS_RE = re.compile(r"Apache Server Status for|Total accesses:\s*\d+", re.IGNORECASE)
_NGINX_STATUS_RE = re.compile(r"Active connections:\s*\d+", re.IGNORECASE)


def detect_server_status_leak(body: str) -> list[str]:
    """Detect passive Apache mod_status or Nginx stub_status leaks in HTML/text."""
    leaks: list[str] = []
    if _APACHE_STATUS_RE.search(body):
        leaks.append("apache_server_status")
    if _NGINX_STATUS_RE.search(body):
        leaks.append("nginx_stub_status")
    return leaks


@dataclass(frozen=True)
class OnionSnapshot:
    """Passive OPSEC fingerprint snapshot of an onion or clearnet mirror."""

    host: str
    headers: dict[str, str] = field(default_factory=dict)
    favicon_hash: int | None = None
    tls_jarm_or_ja4: str = ""
    tls_cert_sha256: str = ""
    ssh_host_key_fp: str = ""
    clock_skew_sec: float | None = None
    status_leaks: tuple[str, ...] = ()


class OnionOpsecCollector(BaseCollector):
    """Collect passive HTTP/favicon/server-status OPSEC metadata strictly over Tor."""

    name = "onion_opsec_collector"

    def __init__(self, tor_config: TorConfig | None = None) -> None:
        self.tor_config = tor_config or TorConfig(tor_only=True)

    def collect(self, target: str, **kwargs: Any) -> list[EvidenceArtifact]:
        base_url = target.rstrip("/")
        if not base_url.startswith(("http://", "https://")):
            base_url = f"http://{base_url}"

        artifacts: list[EvidenceArtifact] = []
        with TorHttpClient(self.tor_config) as client:
            resp = client.get(base_url + "/")
            headers = {k.lower(): v for k, v in resp.headers.items()}
            skew = compute_clock_skew_seconds(headers.get("date", ""))

            favicon_hash: int | None = None
            fav_resp = client.get(base_url + "/favicon.ico")
            if fav_resp.status_code == 200 and fav_resp.content:
                favicon_hash = shodan_favicon_hash(fav_resp.content)

            status_leaks: list[str] = []
            status_resp = client.get(base_url + "/server-status")
            if status_resp.status_code == 200:
                status_leaks = detect_server_status_leak(status_resp.text)

            artifacts.append(
                EvidenceArtifact(
                    artifact_id=f"onion-opsec-{base_url}",
                    source_type="onion_opsec",
                    source_uri=base_url,
                    payload={
                        "host": base_url,
                        "server": headers.get("server", ""),
                        "x_powered_by": headers.get("x-powered-by", ""),
                        "etag": headers.get("etag", ""),
                        "favicon_hash": favicon_hash,
                        "clock_skew_sec": skew,
                        "status_leaks": status_leaks,
                    },
                )
            )
        return artifacts


class OnionOpsecAnalyzer(BaseAnalyzer):
    """Compare two OnionSnapshot records (or against offline Shodan/Censys exports)."""

    name = "onion_opsec_analyzer"
    category = SignalCategory.ONION_OPSEC

    def analyze(self, subject_a: Any, subject_b: Any = None, **kwargs: Any) -> SignalResult:
        if not isinstance(subject_a, OnionSnapshot) or not isinstance(subject_b, OnionSnapshot):
            raise TypeError("OnionOpsecAnalyzer requires two OnionSnapshot instances")

        matched_signals: list[str] = []
        score = 0.0

        if (
            subject_a.tls_cert_sha256
            and subject_a.tls_cert_sha256 == subject_b.tls_cert_sha256
        ):
            score += 0.45
            matched_signals.append("tls_cert_sha256_match")

        if (
            subject_a.ssh_host_key_fp
            and subject_a.ssh_host_key_fp == subject_b.ssh_host_key_fp
        ):
            score += 0.45
            matched_signals.append("ssh_host_key_match")

        if (
            subject_a.favicon_hash is not None
            and subject_a.favicon_hash == subject_b.favicon_hash
        ):
            score += 0.25
            matched_signals.append(f"favicon_mmh3:{subject_a.favicon_hash}")

        if (
            subject_a.tls_jarm_or_ja4
            and subject_a.tls_jarm_or_ja4 == subject_b.tls_jarm_or_ja4
        ):
            score += 0.15
            matched_signals.append("jarm_ja4_match")

        etag_a = subject_a.headers.get("etag", "")
        etag_b = subject_b.headers.get("etag", "")
        if etag_a and etag_a == etag_b:
            score += 0.20
            matched_signals.append("etag_match")

        srv_a = subject_a.headers.get("server", "")
        srv_b = subject_b.headers.get("server", "")
        if srv_a and srv_a == srv_b:
            score += 0.10
            matched_signals.append("server_banner_match")

        if (
            subject_a.clock_skew_sec is not None
            and subject_b.clock_skew_sec is not None
            and abs(subject_a.clock_skew_sec) >= 5.0
            and abs(subject_a.clock_skew_sec - subject_b.clock_skew_sec) <= 2.0
        ):
            score += 0.25
            matched_signals.append("correlated_clock_skew")

        final_score = min(1.0, round(score, 4))
        return SignalResult(
            plugin_name=self.name,
            category=self.category,
            score=final_score,
            explanation=(
                f"Matched {len(matched_signals)} passive OPSEC indicators: "
                + (", ".join(matched_signals) if matched_signals else "none")
            ),
            evidence={"matched_signals": matched_signals},
        )
