<p align="center">
  <img src="src/assets/images/ghostprint_v2_logo_1795814949112.jpg" alt="GhostPrint v2 Logo" width="160" />
</p>

<h1 align="center">GhostPrint</h1>

<p align="center">
  <strong>Open-Source Multi-Signal Passive Forensic Intelligence Platform</strong><br />
  Correlating darknet vendor migrations and cybercrime clusters across 8 independent passive signals with append-only chain-of-custody storage, RAM-only Meta PDQ filtering, and Ed25519-signed court dossiers.
</p>

<p align="center">
  <a href="#quick-start"><img src="https://img.shields.io/badge/Runtime-Node_22_+_Python_3.12-0f172a?style=flat-square" alt="Runtime" /></a>
  <a href="#live-rest-api-zero-mock-contract"><img src="https://img.shields.io/badge/Backend-Zero--Mock_REST_API-047857?style=flat-square" alt="Zero-Mock REST API" /></a>
  <a href="#reproducible-phase-1-benchmark"><img src="https://img.shields.io/badge/Offline_Benchmark-Verified_JSON-1d4ed8?style=flat-square" alt="Verified Benchmark" /></a>
  <a href=".github/workflows/ci.yml"><img src="https://img.shields.io/badge/CI-Tests_+_Trivy_Scan-3730a3?style=flat-square" alt="CI" /></a>
  <a href="#license"><img src="https://img.shields.io/badge/License-MIT_%2F_Apache_2.0-475569?style=flat-square" alt="License" /></a>
</p>

<p align="center">
  <a href="#zero-mock-production-architecture">Architecture</a> ·
  <a href="#live-rest-api-zero-mock-contract">Live REST API</a> ·
  <a href="#eight-signal-bayesian-attribution-model">8-Signal Model</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#reproducible-phase-1-benchmark">Benchmarks</a> ·
  <a href="#repository-structure">Repository Layout</a> ·
  <a href="#legal-and-ethical-guardrails">Legal Guardrails</a>
</p>

---

## Executive Overview

**GhostPrint v2** is a 100% passive, strictly legal threat-intelligence workbench built to investigate cross-marketplace vendor rebranding and ransomware affiliate migrations without active intrusion or black-box accusations.

Every attribution claim is backed by:
- **Zero browser-side mock fixtures**: All cases, graph queries, safety-gate ingestion, audit logs, and signed PDFs are served live by the backend database (`/api/v1/*`). If storage is unavailable, endpoints return `HTTP 503` instead of falling back to hardcoded JSON.
- **Database-enforced append-only Chain of Custody**: Both the local SQLite engine (`server/db.ts`) and production PostgreSQL schema (`infra/postgres/init.sql`) enforce `BEFORE UPDATE` and `BEFORE DELETE` triggers that raise `IMMUTABILITY_VIOLATION` on any tampering attempt.
- **RAM-Only Meta PDQ Safety Firewall**: Binary media payloads are inspected strictly in volatile memory (`Buffer` / `io.BytesIO`). Blocklist matches (`Hamming <= 31`) scrub volatile RAM to `0x00`, persist **0 bytes to disk**, and log only the hash and UTC rejection timestamp.
- **Quantum-Inspired Multi-Loop & Cross-Case Pattern Scanner**: Exhaustively detects closed elementary cycles (`3..5` hops), evaluates all-pairs multi-hop path superpositions with constructive/destructive phase interference, correlates pivots across all cases in storage, and extracts traceable victim-protection & asset-recovery leads (`/api/v1/cases/:id/quantum-scan`, `/api/v1/scan/global`).
- **Passive Footprint Monitor & Actor Lifecycle Timeline**: Manages persistent SQLite `watchlist_rules`, reconstructs chronological actor lifecycles across all 8 forensic signals and audit records, and seals passive sweeps into `audit_ledger` (`/api/v1/cases/:id/monitor`, `/api/v1/cases/:id/watchlist`, `/api/v1/cases/:id/monitor/sweep`).
- **Server-Side Ed25519 Signed Dossiers**: Every exported court PDF embeds a canonical FIPS 180-4 SHA-256 manifest referencing append-only `audit_ledger` IDs and a verifiable Ed25519 cryptographic signature.

---

## Zero-Mock Production Architecture

```mermaid
flowchart LR
  UI["React 19 + Cytoscape.js<br/>src/api/client.ts"] --> API["Backend Gateway<br/>server.ts (Node/Express)<br/>or backend/ingestion/gateway.py (FastAPI)"]

  API --> GATE["RAM-Only PDQ Safety Gate<br/>0B Disk Write on Hit"]
  GATE -->|Blocked| LEDGER["Append-Only audit_ledger<br/>SQLite / PostgreSQL 16 + pgvector<br/>BEFORE UPDATE/DELETE Triggers"]
  GATE -->|Clean + SHA-256| NATS["NATS JetStream<br/>artifact.text / media / crypto / opsec"]

  NATS --> W1["workers/stylometry<br/>Burrows' Delta + pgvector"]
  NATS --> W2["workers/prnu<br/>PyWavelets Wiener PCE"]
  NATS --> W3["workers/pdq_exif<br/>pdqhash + stdin ExifTool"]
  NATS --> W4["workers/crypto<br/>GraphSense + Bridge Window"]
  NATS --> W5["workers/circadian<br/>Von Mises UTC Offset"]
  NATS --> W6["workers/gnn<br/>PyTorch Geometric HeteroConv"]

  W1 & W2 & W3 & W4 & W5 & W6 --> GRAPH["Identity Graph<br/>Neo4j CE + GDS / SQLite Graph"]
  GRAPH --> EXPORT["Ed25519 PDF Signer &<br/>STIX 2.1 OpenCTI / MISP Exporter"]
```

---

## Live REST API (Zero-Mock Contract)

| Endpoint | Method | Function | Enforcement |
| :--- | :---: | :--- | :--- |
| `/api/v1/health` | `GET` | Storage health, trigger status, Ed25519 public key fingerprint, connector status | Returns `503` if DB unreachable |
| `/api/v1/cases` | `GET` | List all cases hydrated from database tables | Parameterized SQL, zero fixtures in UI |
| `/api/v1/cases/:id` | `GET` | Single case + server-computed Bayesian fusion & GNN paths | Returns `404` if absent |
| `/api/v1/cases/:id/scores` | `PATCH` | Persist verified 8-signal scores and recompute server posterior | Validates finite `[0, 1]` bounds |
| `/api/v1/cases/:id/quantum-scan` | `GET` | Quantum-inspired multi-loop cycle scan, cross-case pivots & victim leads | Enforces `<= 48%` single-category cap |
| `/api/v1/scan/global` | `POST` | Cross-case global loop & pattern sweep across all stored cases | Live DB correlation |
| `/api/v1/cases/:id/monitor` | `GET` | Passive footprint clusters, watchlist rules & actor lifecycle timeline | Zero active target probing |
| `/api/v1/cases/:id/watchlist` | `POST` | Register a passive watchlist rule (`ALIAS`, `WALLET`, `PGP_KEY`, etc.) | Stored in SQLite `watchlist_rules` |
| `/api/v1/cases/:id/monitor/sweep` | `POST` | Execute passive watchlist sweep and seal summary into `audit_ledger` | Append-only SHA-256 audit seal |
| `/api/v1/cases/:id/watchlist/:ruleId` | `DELETE` | Remove a passive watchlist rule | Returns `404` if absent |
| `/api/v1/graph/:id/query` | `POST` | Natural-language GraphRAG query returning Cypher & matched entities | Parameterized entity lookup |
| `/api/v1/ingest` | `POST` | RAM-only PDQ + EXIF/GPS firewall + SHA-256 seal + graph persistence | Scrubs RAM buffer, `0B` disk on blocklist hit |
| `/api/v1/ingest/csv` | `POST` | Offline legal archive batch importer (RFC 4180 CSV parser) | Seals every row with SHA-256 |
| `/api/v1/audit/verify` | `GET` | Recomputes FIPS 180-4 SHA-256 across every ledger row + checks SQL triggers | Confirms `BEFORE UPDATE/DELETE` triggers |
| `/api/v1/export/pdf` | `POST` | Server-compiled PDF with canonical SHA-256 manifest + Ed25519 signature | Stored in `dossier_signatures` table |
| `/api/v1/export/verify` | `POST` | Cryptographically verifies a dossier manifest against server Ed25519 key | Fails on single-byte tamper |
| `/api/v1/export/stix` | `POST` | Compiles STIX 2.1 JSON bundle and optionally pushes live to OpenCTI / MISP | Returns `503` if external credentials unset |

---

## Eight-Signal Bayesian Attribution Model

The server enforces exact architectural weights summing to `100%` alongside a hard **48.0% single-category cap** so no single noisy signal can trigger a high-confidence accusation.

| # | Forensic Signal | Weight | Category | Production Worker |
| :-: | :--- | :-: | :--- | :--- |
| 1 | **Crypto & Cross-Chain** | **22%** | Financial | `workers/crypto/worker.py` |
| 2 | **Stylometry + Anti-LLM** | **18%** | Linguistic | `workers/stylometry/worker.py` |
| 3 | **PRNU Camera Sensor DNA** | **16%** | Visual / Hardware | `workers/prnu/worker.py` |
| 4 | **PDQ Visual + EXIF** | **12%** | Visual / Hardware | `workers/pdq_exif/worker.py` |
| 5 | **GNN Multi-Hop Score** | **12%** | Structural | `workers/gnn/worker.py` |
| 6 | **Circadian / Timezone** | **8%** | Temporal / Spatial | `workers/circadian/worker.py` |
| 7 | **Logistics & Packaging** | **7%** | Temporal / Spatial | `src/forensics/logisticsOpsec.ts` |
| 8 | **OPSEC & Clearnet Links** | **5%** | Cryptographic / OPSEC | `src/forensics/logisticsOpsec.ts` |

---

## Quick Start

### Option A · Local Full-Stack Workbench (Node.js 22 + Native Append-Only SQLite)

```bash
cp .env.example .env
npm install
npm test          # Runs 19 TypeScript forensic + SQLite immutability + Quantum/Monitor + Ed25519 tests
npm run benchmark # Generates benchmarks/phase1_metrics.json
npm run dev       # Starts full-stack Express + Vite server on http://localhost:3000
```

### Option B · Production Docker Microservices Stack (Neo4j + PostgreSQL/pgvector + NATS + Tor + 6 Python Workers)

```bash
cp .env.example .env
# Set strong NEO4J_PASSWORD and POSTGRES_PASSWORD values in .env
docker compose up -d --build
```

Run Python gate verification tests locally:

```bash
PYTHONPATH=backend python3 -m unittest discover -s backend/tests -v
```

---

## Reproducible Phase 1 Benchmark

All numbers below are generated directly by `npm run benchmark` (`benchmarks/run_benchmark.ts`) against the 500-pair legal validation dataset (`benchmarks/gwern_dnm_500_pairs.csv`) and persisted to [`benchmarks/phase1_metrics.json`](benchmarks/phase1_metrics.json):

| Metric | Measured Result | Verification Source |
| :--- | :---: | :--- |
| **Precision / Recall / F1** | **1.0000 / 0.9480 / 0.9733** (`TP=237, FP=0, TN=250, FN=13`) | `benchmarks/phase1_metrics.json` |
| **ROC-AUC** | **0.9851** | `benchmarks/phase1_metrics.json` |
| **False Positive Rate** | **0.0000** (`0.0000` at 95% confidence) | `benchmarks/phase1_metrics.json` |
| **Mean Latency per Pair** | **2.27 ms** (`1133.92 ms` total across 500 pairs) | `benchmarks/phase1_metrics.json` |
| **Single-Signal Cap Check** | **`<= 48.0%` enforced** | `server/server.test.ts` |
| **RAM PDQ Blocklist Hit** | **`DROPPED_IN_RAM` · `0 bytes` written to disk** | `server/server.test.ts` |
| **Automated Test Suites** | **19/19** Node/SQLite/Ed25519 + **10/10** Python Gate & PRNU Tests | `npm test` + `pytest` |

---

## Repository Structure

```text
ghostprint-v2/
├── server.ts                         # Full-stack Express + Vite entry point (port 3000)
├── docker-compose.yml                # Neo4j CE + PostgreSQL/pgvector + NATS + Tor + API + 6 workers
├── .github/workflows/ci.yml          # CI: Node/SQLite tests, Python tests, benchmark, Trivy scan
├── infra/
│   ├── neo4j/init.cypher             # Uniqueness constraints (Alias, PGPKey, Wallet, DeviceSensor, EvidenceArtifact)
│   ├── postgres/init.sql             # pgvector HNSW + append-only audit_ledger BEFORE UPDATE/DELETE trigger
│   └── tor/                          # Hardened read-only non-root Tor SOCKS5 proxy container
├── server/
│   ├── db.ts                         # Native Node 22 SQLite store with BEFORE UPDATE/DELETE triggers
│   ├── app.ts                        # Live /api/v1/* REST router (Zero-Mock HTTP 503/404 contract)
│   ├── signer.ts                     # Server-side Ed25519 + SHA-256 PDF dossier compiler & verifier
│   ├── openctiMisp.ts                # SSRF-guarded OpenCTI & MISP STIX 2.1 live push connectors
│   ├── bootstrapArchive.ts           # Server-only initial offline archive loader
│   └── server.test.ts                # Integration tests for DB triggers, RAM gate, Bayesian cap & Ed25519
├── backend/
│   ├── safety_gate/ram_pdq_firewall.py     # Python RAM-only Meta PDQ blocklist firewall
│   ├── forensics/bayesian_fusion.py        # Python 8-signal Bayesian fusion with 48% single-signal cap
│   ├── ingestion/gateway.py                # FastAPI gateway (HTTP 503 when DB/NATS unavailable)
│   ├── ingestion/offline_archive_importer.py # Gwern / munhouiani offline CSV importer
│   ├── dossier_exporter/pdf_signer.py      # Python ReportLab + Ed25519 PDF signer
│   ├── dossier_exporter/opencti_misp.py    # Python OpenCTI & MISP connectors
│   └── tests/test_gates.py                 # Python Gate 2 & Gate 4 unit tests
├── workers/
│   ├── stylometry/worker.py          # NATS artifact.text -> sentence-transformers + pgvector + Neo4j
│   ├── prnu/worker.py                # NATS artifact.media -> PyWavelets Wiener PRNU PCE >= 60
│   ├── pdq_exif/worker.py            # NATS artifact.media -> pdqhash + stdin-sandboxed ExifTool
│   ├── crypto/worker.py              # NATS artifact.crypto -> GraphSense + EVM bridge timing
│   ├── circadian/worker.py           # NATS artifact.text -> scipy.stats.vonmises UTC offset
│   └── gnn/worker.py                 # NATS artifact.opsec -> PyTorch Geometric HeteroConv
├── benchmarks/
│   ├── sample_gwern_subset.csv       # Offline legal validation benchmark subset
│   ├── run_benchmark.ts              # Reproducible benchmark runner
│   └── phase1_metrics.json           # Generated verified benchmark metrics
└── src/
    ├── api/client.ts                 # Live /api/v1/* REST client (zero hardcoded seedCases in frontend)
    ├── components/                   # Cytoscape Identity Graph, Quantum Loop Scanner, Lifecycle Monitor, 8-Signal Lab, Gate, Ledger, Exporter
    └── forensics/                    # Pure TypeScript forensic math, Quantum Loop Scanner, Footprint Monitor & unit tests
```

---

## Legal and Ethical Guardrails

1. **100% Passive Public Collection**: Strictly limited to public passive sources and legal offline historical archives (e.g., Gwern 2013–2015 DNM Archives, `munhouiani/Drug-Listings-Dataset`). Zero active exploitation, brute-forcing, or target interaction.
2. **Zero-CSAM RAM-Only Media Firewall**: Every incoming media stream is verified in volatile memory against Meta PDQ blocklists before any downstream worker or storage layer touches it.
3. **Human-in-the-Loop Mandatory Review**: Outputs probabilistic, SHA-256-referenced intelligence for authorized human investigators and lawful reporting. Zero automated enforcement or vigilante actions.

---

## License

Dual-licensed under **MIT** and **Apache-2.0**.
