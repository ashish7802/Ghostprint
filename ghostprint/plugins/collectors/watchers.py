"""Modular passive watchers for .onion leak sites, pastes, and Telegram exports."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from ghostprint.network.tor_client import TorConfig, TorHttpClient
from ghostprint.plugins.base import BaseCollector, EvidenceArtifact
from ghostprint.plugins.collectors.iocs import extract_iocs


def _make_artifact(source_type: str, target: str, text: str) -> EvidenceArtifact:
    iocs = extract_iocs(text)
    sha = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()
    return EvidenceArtifact(
        artifact_id=f"{source_type}-{sha[:12]}",
        source_type=source_type,
        source_uri=target,
        sha256=sha,
        payload={
            "onion_urls": list(iocs.onion_urls),
            "btc_addresses": list(iocs.btc_addresses),
            "eth_addresses": list(iocs.eth_addresses),
            "xmr_addresses": list(iocs.xmr_addresses),
            "emails": list(iocs.emails),
            "handles": list(iocs.handles),
            "pgp_block_count": len(iocs.pgp_blocks),
        },
    )


class RansomwareLeakCollector(BaseCollector):
    """Passive parser/fetcher for ransomware .onion leak sites (HTML/JSON)."""

    name = "ransomware_leak_collector"

    def __init__(self, tor_config: TorConfig | None = None) -> None:
        self.tor_config = tor_config or TorConfig(tor_only=True)

    def collect(self, target: str, **kwargs: Any) -> list[EvidenceArtifact]:
        raw_content: str | None = kwargs.get("raw_content")
        if raw_content is None:
            with TorHttpClient(self.tor_config) as client:
                raw_content = client.get(target).text
        return [_make_artifact("ransomware_leak", target, raw_content)]


class PasteCollector(BaseCollector):
    """Passive collector for public paste & breach indexers over Tor."""

    name = "paste_collector"

    def __init__(self, tor_config: TorConfig | None = None) -> None:
        self.tor_config = tor_config or TorConfig(tor_only=True)

    def collect(self, target: str, **kwargs: Any) -> list[EvidenceArtifact]:
        raw_content: str | None = kwargs.get("raw_content")
        if raw_content is None:
            with TorHttpClient(self.tor_config) as client:
                raw_content = client.get(target).text
        return [_make_artifact("paste_dump", target, raw_content)]


class TelegramChannelCollector(BaseCollector):
    """Opt-in collector for public Telegram cybercrime channel JSON exports."""

    name = "telegram_channel_collector"

    def collect(self, target: str, **kwargs: Any) -> list[EvidenceArtifact]:
        raw_json: str | None = kwargs.get("raw_json")
        if raw_json is None:
            raise ValueError(
                "TelegramChannelCollector requires opt-in 'raw_json' export or Telethon session"
            )
        data = json.loads(raw_json)
        messages = data.get("messages", []) if isinstance(data, dict) else []
        combined = "\n".join(
            str(m.get("text", "")) for m in messages if isinstance(m, dict)
        )
        return [_make_artifact("telegram_public", target, combined)]
