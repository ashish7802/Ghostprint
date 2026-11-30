# Research Brief: Explainable Bayesian Fusion & Court-Ready Export

## 1. Methodology
1. **Calibrated Log-Likelihood Ratio (LLR) Fusion:**
   - Converts each `SignalResult.score` $s_i \in [0, 1]$ into a bounded LLR: $\text{LLR}_i = w_i \cdot m_i \cdot \ln\left(\frac{\text{clip}(s_i, 0.02, 0.98)}{1 - \text{clip}(s_i, 0.02, 0.98)}\right)$, where $w_i$ is the canonical category weight and $m_i \in [0, 1]$ is the plugin's `weight_multiplier` (e.g., `0.25` when Anti-LLM triggers).
   - Posterior probability: $P(H_1 \mid E) = \sigma(\text{logit}(\pi_0) + \sum_i \text{LLR}_i)$ with conservative prior $\pi_0 = 0.05$.
2. **Single-Category Confidence Cap:** If fewer than 2 distinct signal categories achieve `score >= 0.55`, the posterior is hard-capped at `0.48` (`48.0%`) so no single heuristic can ever declare attribution alone.
3. **Deterministic Graph-Path Scoring:** Replaces untrained GNNs with exact NetworkX simple-path scoring (`cutoff=4`), rewarding multi-signal corroborated paths between two entities.
4. **Court-Ready Export:** Ed25519-signed ReportLab PDF dossier + STIX 2.1 JSON bundle.

## 2. Edge Cases & False-Positive Scenarios
- **Missing Signals:** Unobserved signals contribute `LLR = 0` (neutral) rather than penalizing or inflating the posterior.
- **Zero-Path Disconnected Entities:** Graph-path score returns `0.0` cleanly when no path exists in NetworkX.
