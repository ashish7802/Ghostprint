"""Deterministic IOC extraction and graph ingestion."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from ghostprint.storage.sqlite_store import LocalForensicStore

_ONION_V3_RE = re.compile(r"\b([a-z2-7]{56}\.onion)\b", re.IGNORECASE)
_BTC_RE = re.compile(r"\b(bc1[ac-hj-np-z02-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
_ETH_RE = re.compile(r"\b(0x[a-fA-F0-9]{40})\b")
_XMR_RE = re.compile(r"\b(4[0-9AB][1-9A-HJ-NP-Za-km-z]{93})\b")
_EMAIL_RE = re.compile(r"\b([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b")
_HANDLE_RE = re.compile(r"(?<!\w)@([a-zA-Z0-9_]{4,32})\b")
_PGP_BLOCK_RE = re.compile(
    r"-----BEGIN PGP PUBLIC KEY BLOCK-----.*?-----END PGP PUBLIC KEY BLOCK-----",
    re.DOTALL,
)


@dataclass(frozen=True)
class ExtractedIocs:
    onion_urls: tuple[str, ...]
    btc_addresses: tuple[str, ...]
    eth_addresses: tuple[str, ...]
    xmr_addresses: tuple[str, ...]
    emails: tuple[str, ...]
    handles: tuple[str, ...]
    pgp_blocks: tuple[str, ...]


def extract_iocs(text: str) -> ExtractedIocs:
    """Extract normalized IOCs from raw leak-site, paste, or Telegram text."""
    return ExtractedIocs(
        onion_urls=tuple(sorted({m.lower() for m in _ONION_V3_RE.findall(text)})),
        btc_addresses=tuple(sorted(set(_BTC_RE.findall(text)))),
        eth_addresses=tuple(sorted({m.lower() for m in _ETH_RE.findall(text)})),
        xmr_addresses=tuple(sorted(set(_XMR_RE.findall(text)))),
        emails=tuple(sorted({m.lower() for m in _EMAIL_RE.findall(text)})),
        handles=tuple(sorted({m.lower() for m in _HANDLE_RE.findall(text)})),
        pgp_blocks=tuple(_PGP_BLOCK_RE.findall(text)),
    )


def ingest_iocs_to_store(
    store: LocalForensicStore,
    case_id: str,
    source_node_id: str,
    iocs: ExtractedIocs,
) -> int:
    """Insert extracted IOCs as nodes & edges into LocalForensicStore."""
    added = 0
    mapping: list[tuple[str, str, str, tuple[str, ...]]] = [
        ("OnionService", "HOSTS_ONION", "onion_opsec", iocs.onion_urls),
        ("Wallet", "USES_WALLET", "crypto", iocs.btc_addresses),
        ("Wallet", "USES_WALLET", "crypto", iocs.eth_addresses),
        ("Wallet", "USES_WALLET", "crypto", iocs.xmr_addresses),
        ("Email", "USES_EMAIL", "pgp_opsec", iocs.emails),
        ("Alias", "USES_HANDLE", "pgp_opsec", iocs.handles),
    ]
    for node_type, relation, sig_cat, values in mapping:
        for val in values:
            nid = hashlib.sha256(f"{node_type}:{val}".encode()).hexdigest()[:16]
            eid = hashlib.sha256(f"{source_node_id}:{relation}:{nid}".encode()).hexdigest()[:16]
            store.add_node(case_id, nid, val, node_type)
            store.add_edge(case_id, eid, source_node_id, nid, relation, sig_cat, 0.75)
            added += 1
    return added
