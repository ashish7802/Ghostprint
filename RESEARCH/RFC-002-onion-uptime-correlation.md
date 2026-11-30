# RFC-002: Passive Tor v3 `.onion` Service Availability Correlation

## 1. Mathematical Formulation
If two `.onion` mirrors (or a `.onion` and clearnet mirror) are hosted on the same physical/VM infrastructure, reboots, ISP outages, and maintenance windows cause synchronized downtime.
Given aligned binary availability vectors $X, Y \in \{0, 1\}^T$ (1=up, 0=down) over $T$ passive polling intervals:
- Compute **Downtime Jaccard** $J_{\text{down}} = \frac{|D_X \cap D_Y|}{|D_X \cup D_Y|}$ where $D_X = \{t : X_t = 0\}$.
- Compute **Matthews Correlation Coefficient (Phi)** $\phi \in [-1, 1]$ over $(X, Y)$.
- Score: $0.5 \cdot J_{\text{down}} + 0.5 \cdot \max(0, \phi)$ when $|D_X| \ge 2$ and $|D_Y| \ge 2$.

## 2. Legal Safety
Strictly passive HTTP HEAD/GET reachability checks over `TorHttpClient` (`socks5h://127.0.0.1:9050`); zero traffic-analysis attacks or active probing.

## 3. Exact False-Positive Failure Modes
- **Always-On 100% Uptime Services:** Two unrelated services with 0–1 downtime intervals would trivially match on uptime! **Mitigation:** Require at least 2 observed downtime intervals in *both* series (`|D_X| >= 2` and `|D_Y| >= 2`); otherwise return `score = 0.0` (insufficient variance).
- **Tor Network-Wide Outages:** If Tor directory consensus is disrupted locally, all `.onion` targets appear down simultaneously. **Mitigation:** Exclude intervals where a known-good reference `.onion` (control probe) was also unreachable.
