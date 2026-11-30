# Research Brief: Multi-Chain Crypto Attribution

## 1. Methodology
Replaces linear toy scoring with standard UTXO and cross-chain attribution heuristics:
1. **Common-Input-Ownership (CIO) Clustering:** Inputs spent together in a non-CoinJoin UTXO transaction are clustered via Disjoint-Set Union (Union-Find).
2. **Change-Address Detection:** Identifies likely change outputs using (a) script/address-type matching (`bc1q` vs `1...`/`3...`) and (b) round-number payment vs high-precision remainder outputs.
3. **Peel-Chain Tracking:** Traces sequential 2-output transactions where a small payment is peeled off and the larger remainder continues to a fresh change address.
4. **Cross-Chain Bridge / Swap Correlation:** Matches `(deposit, withdrawal)` pairs across BTC/ETH/TRX/ARB by requiring non-negative latency (`dt >= 0`), plausible fee slippage (`0% <= fee_pct <= 8%`), and tight time-window decay.

## 2. Edge Cases & False-Positive Scenarios
- **CoinJoin / PayJoin Transactions:** Naive CIO clustering falsely merges unrelated users in Wasabi/Whirlpool CoinJoin transactions. Our heuristic skips CIO merging when a transaction has `>= 4` inputs and `>= 3` equal-value outputs.
- **Negative Latency:** A withdrawal occurring *before* a deposit (`dt < 0`) is physically impossible for a bridge transfer and must score `0.0`.
- **Popular Round Amounts:** Many unrelated users bridge exact `$1,000` or `$5,000` amounts; amount + timing alone without cluster/nonce corroboration is bounded below `0.80`.
