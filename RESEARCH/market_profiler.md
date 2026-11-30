# Research Brief: Darknet Marketplace Vendor & Buyer Profiler (`market_profiler`)

## 1. Methodology
Passively parses darknet marketplace vendor profiles, product listings, and buyer feedback pages (HTML/text dumps or Tor-fetched pages via `TorHttpClient`):
- **Actor & Corridor Extraction:** Identifies vendor handles, buyer review handles, shipping origin/destination corridors (e.g., `Ships from: NL -> Worldwide/EU`), and accepted cryptocurrency addresses (`BTC`, `XMR`, `ETH`, `LTC`).
- **Cryptographic & Temporal Extraction:** Extracts ASCII-armored OpenPGP public key blocks (`-----BEGIN PGP PUBLIC KEY BLOCK-----`), PGP signed messages, and ISO/market listing/review timestamps for downstream `pgp_forensics` and `circadian` analysis.
- **RAM-Only Media Safety:** Any product photo bytes fetched or provided in-memory are routed through `inspect_media_in_ram()` (Meta PDQ gate) *before* JPEG DQT (`extract_jpeg_dqt_tables_in_ram`) or PRNU extraction. Zero bytes are written to disk on blocklist hits.

## 2. Edge Cases & False-Positive Scenarios
- **HTML Boilerplate & Shared Market Templates:** Strip HTML tags cleanly before feeding listing descriptions to `stylometry` so shared marketplace CSS/HTML wrappers do not inflate authorship similarity.
- **Buyer Anonymization (`b***r`):** Markets often mask buyer handles; masked handles are skipped or flagged rather than passed to `handle_similarity`.
