# RFC-004: Monero Decoy & Churn Timing Heuristics (Statistical Only)

## 1. Methodology
Analyzes statistical output-age distributions and churn-interval timing (time between consecutive same-wallet spends) as a weak probabilistic corroborator. Explicitly does **not** claim to break Monero ring signatures or RingCT Pedersen commitments.

## 2. False-Positive Failure Modes
- Wallet software defaults (e.g., Feather/Monero-GUI decoy selection gamma distribution) create identical ring-age curves across all users of that wallet version.
- **Gate Cap:** Strictly capped at `score <= 0.35` and `weight_multiplier = 0.25`.
