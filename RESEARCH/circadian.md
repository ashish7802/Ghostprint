# Research Brief: Circadian & Operational Rhythm Analyzer

## 1. Methodology
Aggregates UTC timestamps from forum posts, PGP signatures, market listings, and blockchain transactions into a 24-hour activity histogram:
1. **Sleep-Window Estimation:** Finds the contiguous 6-hour window with minimum normalized activity (circularly wrapped across midnight UTC). Assuming typical local sleep centered around 04:00 local time (01:00–07:00), the probable UTC offset is `offset = (4 - sleep_mid_utc)` normalized to `[-12, +12]`.
2. **Circular Concentration (Mean Resultant Length `R`):** Measures how tightly peaked vs uniform the 24-hour distribution is.
3. **Pairwise Comparison:** Combines 24-hour histogram cosine similarity with inferred UTC offset agreement.

## 2. Edge Cases & False-Positive Scenarios
- **Automated Bots / Scheduled Market Scripts:** 24/7 bots produce near-uniform histograms (`R < 0.15`), making sleep-window timezone inference unreliable; confidence is scaled by `R` and sample count.
- **Insufficient Samples (< 8 timestamps):** Small samples have high variance; confidence is scaled down proportionally (`min(1.0, n / 12.0)`).
