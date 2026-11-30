"""Unit tests for Passive Leak-Site, Paste & Telegram Collectors."""

from __future__ import annotations

import json

from ghostprint.plugins.collectors.iocs import extract_iocs, ingest_iocs_to_store
from ghostprint.plugins.collectors.watchers import (
    RansomwareLeakCollector,
    TelegramChannelCollector,
)
from ghostprint.storage.sqlite_store import LocalForensicStore


def test_ioc_extraction_and_store_ingestion() -> None:
    onion = "a" * 56 + ".onion"
    btc = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
    eth = "0x1234567890abcdef1234567890abcdef12345678"
    text = f"Contact @shadow_ops or ops@example.org at http://{onion} pay {btc} or {eth}"

    iocs = extract_iocs(text)
    assert onion in iocs.onion_urls
    assert btc in iocs.btc_addresses
    assert eth in iocs.eth_addresses
    assert "ops@example.org" in iocs.emails
    assert "shadow_ops" in iocs.handles

    store = LocalForensicStore(":memory:")
    try:
        store.create_case("C1", "Leak", "ShadowOps")
        store.add_node("C1", "src", "LeakPost", "Artifact")
        added = ingest_iocs_to_store(store, "C1", "src", iocs)
        assert added == 5
        assert store.graph.number_of_edges() == 5
    finally:
        store.close()


def test_leak_and_telegram_collectors_offline_parsing() -> None:
    onion = "b" * 56 + ".onion"
    leak_col = RansomwareLeakCollector()
    artifacts = leak_col.collect(f"http://{onion}", raw_content=f"Mirror: {onion} @leak_admin")
    assert len(artifacts) == 1
    assert onion in artifacts[0].payload["onion_urls"]

    tg_col = TelegramChannelCollector()
    tg_json = json.dumps({"messages": [{"text": "Send ETH to 0x" + "ab" * 20}]})
    tg_artifacts = tg_col.collect("t.me/public_chan", raw_json=tg_json)
    assert len(tg_artifacts) == 1
    assert ("0x" + "ab" * 20) in tg_artifacts[0].payload["eth_addresses"]
