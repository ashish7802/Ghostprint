# Research Brief: Passive Leak-Site, Paste & Telegram Collectors

## 1. Methodology
Modular `BaseCollector` watchers that passively ingest public ransomware `.onion` leak sites (HTML/JSON), public paste/breach indexers, and opt-in public Telegram cybercrime channel exports:
- **Zero-Exploit Passive Ingestion:** Only fetches public HTTP/onion pages over `TorHttpClient` (`socks5h://127.0.0.1:9050`) or parses user-supplied offline dumps.
- **Deterministic IOC Extraction:** Regex + checksum/format extraction for Tor v3 `.onion` addresses (56 base32 chars), BTC (`1...`, `3...`, `bc1...`), ETH (`0x...`), Monero (`4...` 95 chars), emails, `@handles`, and PGP ASCII-armored blocks, wired directly into `LocalForensicStore`.

## 2. Edge Cases & False-Positive Scenarios
- **Random Hex / Base58 Collisions:** 40-char hex strings in stack traces or commit hashes can resemble ETH addresses (`0x...`); IOC extraction marks confidence and requires context or graph corroboration.
- **56-char Onion v3 vs 16-char Deprecated v2:** Only 56-character base32 `[a-z2-7]{56}.onion` addresses are valid Tor v3 services.
