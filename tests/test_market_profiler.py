"""Unit tests for darknet market_profiler plugin."""

from __future__ import annotations

import base64
import io
import os

from PIL import Image

from ghostprint.plugins.market_profiler.profiler import (
    MarketProfilerCollector,
    parse_market_listing_html,
)


def _sample_pgp_block() -> str:
    pub_body = b"\x04" + (1700000000).to_bytes(4, "big") + b"\x01" + b"\xaa" * 16
    pkt = bytes([0xC0 | 6, len(pub_body)]) + pub_body
    b64 = base64.encodebytes(pkt).decode("ascii")
    return f"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n{b64}-----END PGP PUBLIC KEY BLOCK-----"


def _make_jpeg_bytearray() -> bytearray:
    buf = io.BytesIO()
    Image.new("RGB", (32, 32), color=(40, 80, 120)).save(buf, format="JPEG", quality=85)
    return bytearray(buf.getvalue())


def test_parse_market_listing_extracts_all_vendor_and_buyer_signals() -> None:
    os.environ["GHOSTPRINT_ENV"] = "unit_test_no_media"
    pgp = _sample_pgp_block()
    html_doc = f"""
    <html>
      <body>
        <h1>Vendor: ShadowCraft_EU</h1>
        <p>Ships from: NL -> EU</p>
        <p>Listing updated: 2026-11-20T14:22:00Z</p>
        <p>BTC: bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4</p>
        <p>ETH: 0x1234567890abcdef1234567890abcdef12345678</p>
        <img src="/images/product1.jpg" />
        <pre>{pgp}</pre>
        <div class="review">Buyer: NordicBuyer99 | 2026-11-21T16:05:00Z | Fast stealth!</div>
        <div class="review">Buyer: b***r | 2026-11-22T18:00:00Z | Masked handle</div>
      </body>
    </html>
    """
    jpeg_buf = _make_jpeg_bytearray()
    profile = parse_market_listing_html(html_doc, media_buffers=[jpeg_buf])

    assert profile.vendor_handle == "ShadowCraft_EU"
    assert profile.buyer_handles == ("NordicBuyer99",)
    assert "NL -> EU" in profile.shipping_corridors
    assert "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4" in profile.btc_addresses
    assert "0x1234567890abcdef1234567890abcdef12345678" in profile.eth_addresses
    assert len(profile.pgp_fingerprints) == 1
    assert len(profile.timestamps_utc) == 3
    assert profile.image_urls == ("/images/product1.jpg",)
    assert len(profile.media_hashes) == 1
    assert profile.media_hashes[0]["disposition"] == "PASSED_SEALED"
    assert profile.media_hashes[0]["dqt_sha256"] != ""


def test_market_profiler_collector_offline_html() -> None:
    col = MarketProfilerCollector()
    arts = col.collect("http://abc.onion/listing/1", raw_html="<p>Vendor: AlphaOps</p>")
    assert len(arts) == 1
    assert arts[0].payload["vendor_handle"] == "AlphaOps"
