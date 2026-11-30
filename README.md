<p align="center">
  <img src="assets/ghostprint-logo.png" alt="GhostPrint v3 Logo" width="160" />
</p>

<h1 align="center">GhostPrint v3</h1>

<p align="center">
  <strong>Passive Darknet Criminal (Vendor & Buyer) Attribution Engine — Kali-Native, Tor-Isolated, Zero-Mock.</strong>
</p>

GhostPrint v3 correlates multi-modal passive OSINT and forensic signals across darknet marketplaces, `.onion` hidden services, leak sites, and public blockchains using calibrated **Log-Likelihood Ratio (LLR) Bayesian Fusion** with a strict **single-category confidence cap** (`<= 48%` if only one signal category fires) and an **append-only SHA-256 Chain of Custody** ledger.

---

## Architecture Overview

```
+-------------------------------------------------------------------------+
|                       GhostPrint v3 CLI (Typer + Rich)                  |
|  doctor | scan | track-actor | compare | crypto-trace | watch | export  |
+------------------------------------+------------------------------------+
                                     |
                                     v
+-------------------------------------------------------------------------+
|                  Tor / I2P Egress Isolation & Kill-Switch               |
|  TorHttpClient (socks5h://127.0.0.1:9050) + TorKillSwitch (0 DNS leaks) |
|  ControlPort 9051 (SIGNAL NEWNYM) + Polite Backoff | I2P SAM (7656)     |
+------------------------------------+------------------------------------+
                                     |
                                     v
+-------------------------------------------------------------------------+
|                 RAM-Only Meta PDQ Safety Gate (Zero Disk Write)         |
|  BytesIO / bytearray -> 256-bit PDQ (Hamming <= 31 -> 0x00 scrub)       |
+------------------------------------+------------------------------------+
                                     |
          +--------------------------+--------------------------+
          v                          v                          v
+-------------------+     +---------------------+     +-------------------+
| 10 Forensic       |     | Local Mode (Default)|     | Enterprise Mode   |
| Plugins           | --> | SQLite (Append-Only |     | PostgreSQL+pgvec  |
| (BaseCollector /  |     | Triggers) + NetworkX|     | Neo4j + NATS      |
|  BaseAnalyzer)    |     +----------+----------+     +---------+---------+
+-------------------+                |                          |
                                     +------------+-------------+
                                                  v
                                  +-------------------------------+
                                  | Explainable Bayesian LLR      |
                                  | Fusion + Ed25519 PDF & STIX   |
                                  +-------------------------------+
```

---

## Installation (Kali Linux & Debian)

### 1. Enable Tor Daemon
```bash
sudo apt update && sudo apt install -y tor
sudo systemctl enable --now tor
```

### 2. Install GhostPrint v3

**Option A — `pipx` (Recommended for Kali/Linux):**
```bash
git clone https://github.com/ashish7802/Ghostprint.git
cd Ghostprint
pipx install .
```

**Option B — Native `.deb` Package:**
```bash
sudo apt install -y debhelper dh-python pybuild-plugin-pyproject python3-all python3-setuptools
dpkg-buildpackage -us -uc -b
sudo dpkg -i ../ghostprint_3.0.0-1_all.deb
```

**Option C — Enterprise Mode (PostgreSQL + Neo4j + NATS JetStream):**
```bash
docker compose up -d
```

---

## Investigator Playbooks & Command Reference

### Step 1: Verify Zero-Leak Tor Isolation & Custody Ledger
```bash
ghostprint doctor
# Optional: test Tor ControlPort (9051) circuit rotation
ghostprint doctor --rotate
```

### Step 2: Passively Scan a `.onion` Market/Vendor Page (or Offline Mirror)
```bash
# Live Tor-only passive scan (depth-limited, rate-limited)
ghostprint scan http://example56charonionaddress.onion --tor-only --depth 1 --correlate --export-stix report.json --export-pdf dossier.pdf

# Offline HTML mirror dump (air-gapped analysis)
ghostprint scan vendor_alpha.onion --offline-file ./captures/listing.html --correlate
```

### Step 3: Trace Vendor/Buyer Crypto Wallets Over Tor
```bash
# Live passive UTXO fetch via Tor SOCKS5 (CIO clustering excluding CoinJoin, change & peel-chain)
ghostprint crypto-trace bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4 --tor-only --hops 3

# Offline UTXO JSON trace
ghostprint crypto-trace bc1q_start --offline-txs ./captures/txs.json --hops 3
```

### Step 4: Track Rebranded Criminals Across Markets & Compare Profiles
```bash
# Cross-case search across all stored markets/cases with per-signal LLR breakdown
ghostprint track-actor ShadowVendor_EU --min-posterior 40

# Direct head-to-head comparison between two Case IDs
ghostprint compare CASE-A1B2C3D4 CASE-E5F60718
```

### Step 5: Monitor Leak Sites, Pastes & Telegram Exports
```bash
ghostprint watch http://leak56charonionaddress.onion --type ransomware --tor-only
ghostprint watch ./captures/telegram_export.json --type telegram
ghostprint watch ./captures/market_dump.html --type market
```

### Step 6: Verify Chain of Custody & Export Court-Ready Dossier
```bash
ghostprint verify-custody
ghostprint export CASE-A1B2C3D4 --pdf dossier.pdf --stix stix_bundle.json
```

### Optional Local Dashboard API (`127.0.0.1` Only)
```bash
ghostprint serve --host 127.0.0.1 --port 8000
```

---

## All 10 Forensic Signals

| # | Signal / Plugin | Methodology | What It Catches | Known False-Positive Limits |
|---|---|---|---|---|
| 1 | **Onion OPSEC** (`onion_opsec`) | Shodan MurmurHash3 favicon, HTTP headers, `server-status`, `Date` clock skew | Misconfigured clearnet mirrors & shared hosting | Default nginx/Apache favicons & 1s HTTP `Date` quantization |
| 2 | **PGP Forensics** (`pgp_forensics`) | RFC 4880 packet parser (v4 fingerprint, subkeys, algorithm prefs, sig times) | Vendor rebranding reusing primary/subkey | Stock GnuPG algorithm defaults (capped at `0.30` alone) |
| 3 | **Crypto Tracer** (`crypto_tracer`) | UTXO CIO clustering, CoinJoin exclusion, change/peel detection, bridge latency | Shared wallet clusters & cross-chain swaps | Popular round bridge amounts; CoinJoin excluded |
| 4 | **Anti-LLM Stylometry** (`stylometry`) | Burrows' Delta, char 3–5 n-grams, punctuation quirks, LLM burstiness guardrail | Authorship continuity across aliases | LLM-rewritten listings (auto-downgraded `0.25x`) |
| 5 | **PRNU Sensor DNA** (`media_forensics`) | Wavelet `db4` Wiener residual + 2D FFT PCE (`>= 60.0`) on native crops | Same physical camera sensor across listings | Heavy downscaling or aggressive platform recompression |
| 6 | **JPEG DQT & EXIF** (`media_forensics`) | RAM-only `0xFFDB` DQT table hashing + APP1 EXIF/XMP/editor tags | Shared camera firmware or editing pipeline | Platform-normalized libjpeg re-encoding (e.g. Q=75) |
| 7 | **Circadian Rhythm** (`circadian`) | 24h UTC histogram, 6h sleep-window trough, circular concentration `R` | Operational timezone & waking-hour shifts | 24/7 automated bots (low `R` scales confidence down) |
| 8 | **Market Profiler** (`market_profiler`) | HTML/text extractor for vendor/buyer handles, corridors, PGP, RAM-safe media | Multi-market vendor & buyer footprints | Masked buyer handles (`b***r`) are skipped |
| 9 | **Handle Similarity** (`handle_similarity`) | Leetspeak + Cyrillic homoglyph normalization + Jaro-Winkler | Mutated aliases (`Sh4d0w` -> `Shadow`) | Generic role handles (`admin`, `support`) suppressed |
| 10 | **Uptime Correlation** (`uptime_correlation`) | Binary downtime Jaccard + Matthews Phi (`>= 2` outages required) | Co-hosted `.onion` / clearnet mirrors | 100%-uptime services return `0.0` (insufficient variance) |

---

## Honest Benchmark Results

Evaluated via `python benchmarks/run_honest_benchmark.py --csv benchmarks/gwern_dnm_500_pairs.csv`:

- **Total Pairs:** `500` (`250` positive, `250` negative)
- **Precision:** `1.0000`
- **Recall:** `0.8600` (`215` TP, `35` FN)
- **F1 Score:** `0.9247`
- **False Positive Rate (FPR):** `0.0000` (`0` FP)

---

## Plugin SDK Guide (<50 Lines)

Create a new analyzer under `ghostprint/plugins/<your_plugin>/`:

```python
from typing import Any
from ghostprint.plugins.base import BaseAnalyzer, SignalCategory, SignalResult

class MyCustomAnalyzer(BaseAnalyzer):
    name = "my_custom_analyzer"
    category = SignalCategory.ONION_OPSEC

    def analyze(self, subject_a: Any, subject_b: Any = None, **kwargs: Any) -> SignalResult:
        score = 1.0 if subject_a == subject_b else 0.0
        return SignalResult(
            plugin_name=self.name,
            category=self.category,
            score=score,
            explanation=f"Exact match={score == 1.0}",
        )
```

---

## Legal & Ethical Guardrails

- **100% Passive OSINT:** GhostPrint v3 performs zero active exploitation, zero vulnerability scanning, and zero unauthorized access.
- **Tor-Only Egress:** `TorKillSwitch` blocks clearnet DNS and raw sockets when `--tor-only` is active.
- **RAM-Only Media Safety Gate:** All ingested images pass through `inspect_media_in_ram()` before any forensic extraction; blocklisted hashes are zeroed in RAM (`0x00`) with **0 bytes written to disk**.
- **Human-in-the-Loop:** All outputs are mathematically auditable investigative leads, never automated accusations.
