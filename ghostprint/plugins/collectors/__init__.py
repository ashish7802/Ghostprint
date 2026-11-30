"""Passive Leak-Site, Paste & Telegram Collectors plugin."""

from ghostprint.plugins.collectors.iocs import ExtractedIocs, extract_iocs, ingest_iocs_to_store
from ghostprint.plugins.collectors.watchers import (
    PasteCollector,
    RansomwareLeakCollector,
    TelegramChannelCollector,
)

__all__ = [
    "ExtractedIocs",
    "PasteCollector",
    "RansomwareLeakCollector",
    "TelegramChannelCollector",
    "extract_iocs",
    "ingest_iocs_to_store",
]
