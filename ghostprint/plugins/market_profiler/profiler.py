"""Passive darknet marketplace vendor & buyer listing/profile extractor."""

from __future__ import annotations

import hashlib
import html
import re
from dataclasses import dataclass, field
from typing import Any

from backend.safety_gate.ram_pdq_firewall import inspect_media_in_ram
from ghostprint.network.tor_client import TorConfig, TorHttpClient
from ghostprint.plugins.base import BaseCollector, EvidenceArtifact
from ghostprint.plugins.collectors.iocs import extract_iocs
from ghostprint.plugins.media_forensics.forensics import (
    dqt_fingerprint,
    extract_jpeg_dqt_tables_in_ram,
)
from ghostprint.plugins.pgp_forensics.parser import parse_openpgp_ascii_armor

_TAG_RE = re.compile(r"<[^>]+>")
_VENDOR_RE = re.compile(
    r"(?:Vendor|Seller|Merchant)\s*[:\-]\s*@?([a-zA-Z0-9_\-]{3,32})", re.IGNORECASE
)
_BUYER_RE = re.compile(
    r"(?:Buyer|Reviewer|Feedback by)\s*[:\-]\s*@?([a-zA-Z0-9_\-]{3,32})", re.IGNORECASE
)
_CORRIDOR_RE = re.compile(
    r"(?:Ships?\s*from|Origin|Dispatch)\s*[:\-]\s*([A-Za-z0-9 ,/\->]{2,48})", re.IGNORECASE
)
_ISO_TS_RE = re.compile(
    r"\b(20\d{2}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?(?:Z|[+-]\d{2}:?\d{2})?)\b"
)
_LTC_RE = re.compile(r"\b(ltc1[ac-hj-np-z02-9]{25,62}|[LM][a-km-zA-HJ-NP-Z1-9]{26,33})\b")
_IMG_SRC_RE = re.compile(r'<img[^>]+src=["\']([^"\']+)["\']', re.IGNORECASE)


@dataclass(frozen=True)
class MarketProfile:
    """Normalized passive profile extracted from a darknet market page."""

    vendor_handle: str
    buyer_handles: tuple[str, ...]
    shipping_corridors: tuple[str, ...]
    btc_addresses: tuple[str, ...]
    eth_addresses: tuple[str, ...]
    xmr_addresses: tuple[str, ...]
    ltc_addresses: tuple[str, ...]
    pgp_fingerprints: tuple[str, ...]
    pgp_blocks: tuple[str, ...]
    timestamps_utc: tuple[str, ...]
    image_urls: tuple[str, ...]
    clean_text: str
    media_hashes: tuple[dict[str, Any], ...] = field(default_factory=tuple)


def _strip_html(raw_html: str) -> str:
    no_scripts = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", raw_html, flags=re.DOTALL | re.I)
    with_newlines = re.sub(
        r"(?:<br\s*/?>|</(?:p|div|li|tr|h[1-6]|pre)>)", "\n", no_scripts, flags=re.I
    )
    text = _TAG_RE.sub(" ", with_newlines)
    lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in html.unescape(text).splitlines()]
    return "\n".join(ln for ln in lines if ln)


def parse_market_listing_html(
    raw_html: str,
    *,
    media_buffers: list[bytearray] | None = None,
    pdq_blocklist: list[str] | None = None,
) -> MarketProfile:
    """Extract vendor, buyer handles, PGP, corridors, crypto, timestamps, and RAM-safe media."""
    clean_text = _strip_html(raw_html)
    iocs = extract_iocs(clean_text)

    vendor_match = _VENDOR_RE.search(clean_text)
    vendor_handle = vendor_match.group(1) if vendor_match else ""

    buyers = tuple(sorted({m for m in _BUYER_RE.findall(clean_text) if "*" not in m}))
    corridors = tuple(sorted({m.strip() for m in _CORRIDOR_RE.findall(clean_text)}))
    timestamps = tuple(sorted(set(_ISO_TS_RE.findall(clean_text))))
    ltc = tuple(sorted(set(_LTC_RE.findall(clean_text))))
    img_urls = tuple(_IMG_SRC_RE.findall(raw_html))

    pgp_fps: list[str] = []
    for block in iocs.pgp_blocks:
        prof = parse_openpgp_ascii_armor(block)
        if prof.primary_fingerprint:
            pgp_fps.append(prof.primary_fingerprint)

    media_hashes: list[dict[str, Any]] = []
    for buf in media_buffers or []:
        verdict = inspect_media_in_ram(buf, pdq_blocklist or [])
        if verdict.disposition == "DROPPED_IN_RAM":
            media_hashes.append({"disposition": "DROPPED_IN_RAM", "pdq": verdict.pdq_hash_hex})
            continue
        dqt_fp = dqt_fingerprint(extract_jpeg_dqt_tables_in_ram(bytes(buf)))
        media_hashes.append(
            {
                "disposition": "PASSED_SEALED",
                "pdq": verdict.pdq_hash_hex,
                "dqt_sha256": dqt_fp,
                "sha256": verdict.payload_sha256,
            }
        )

    return MarketProfile(
        vendor_handle=vendor_handle,
        buyer_handles=buyers,
        shipping_corridors=corridors,
        btc_addresses=iocs.btc_addresses,
        eth_addresses=iocs.eth_addresses,
        xmr_addresses=iocs.xmr_addresses,
        ltc_addresses=ltc,
        pgp_fingerprints=tuple(sorted(set(pgp_fps))),
        pgp_blocks=iocs.pgp_blocks,
        timestamps_utc=timestamps,
        image_urls=img_urls,
        clean_text=clean_text,
        media_hashes=tuple(media_hashes),
    )


class MarketProfilerCollector(BaseCollector):
    """Passive darknet marketplace collector (Tor-only or offline HTML)."""

    name = "market_profiler_collector"

    def __init__(self, tor_config: TorConfig | None = None) -> None:
        self.tor_config = tor_config or TorConfig(tor_only=True)

    def collect(self, target: str, **kwargs: Any) -> list[EvidenceArtifact]:
        raw_html: str | None = kwargs.get("raw_html")
        pdq_blocklist: list[str] = list(kwargs.get("pdq_blocklist", []))
        media_buffers: list[bytearray] = list(kwargs.get("media_buffers", []))

        if raw_html is None:
            with TorHttpClient(self.tor_config) as client:
                raw_html = client.get(target).text

        profile = parse_market_listing_html(
            raw_html,
            media_buffers=media_buffers,
            pdq_blocklist=pdq_blocklist,
        )
        sha = hashlib.sha256(raw_html.encode("utf-8", errors="replace")).hexdigest()
        return [
            EvidenceArtifact(
                artifact_id=f"market-profile-{sha[:12]}",
                source_type="darknet_market",
                source_uri=target,
                sha256=sha,
                payload={
                    "vendor_handle": profile.vendor_handle,
                    "buyer_handles": list(profile.buyer_handles),
                    "shipping_corridors": list(profile.shipping_corridors),
                    "btc_addresses": list(profile.btc_addresses),
                    "eth_addresses": list(profile.eth_addresses),
                    "xmr_addresses": list(profile.xmr_addresses),
                    "ltc_addresses": list(profile.ltc_addresses),
                    "pgp_fingerprints": list(profile.pgp_fingerprints),
                    "pgp_blocks": list(profile.pgp_blocks),
                    "timestamps_utc": list(profile.timestamps_utc),
                    "image_urls": list(profile.image_urls),
                    "clean_text": profile.clean_text,
                    "media_hashes": list(profile.media_hashes),
                },
            )
        ]
