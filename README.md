<div align="center">

<img src="src/assets/images/ghostprint_v2_logo_1795814949112.jpg" alt="GhostPrint v2 Logo" width="148" height="148" style="border-radius: 20px;" />

# GhostPrint v2

### An Open-Source, 100% Passive & Legal Multi-Signal Forensic Platform for Dark Web Threat Intelligence and Cybercrime Attribution

[![License: MIT / Apache-2.0](https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-1d4ed8.svg)](#license)
[![Collection Policy: 100% Passive OSINT](https://img.shields.io/badge/OSINT-100%25%20Passive%20%26%20Legal-0f766e.svg)](#core-legal--ethical-guardrails)
[![Forensic Model: 8 Signals](https://img.shields.io/badge/Forensic%20Fabric-8%20Independent%20Signals-0f172a.svg)](#the-8-signal-attribution-model)
[![Interop: STIX 2.1 OpenCTI / MISP](https://img.shields.io/badge/Interop-STIX%202.1%20%7C%20OpenCTI%20%7C%20MISP-334155.svg)](#one-click-law-enforcement--cert-export)
[![Safety Gate: RAM-Only Meta PDQ](https://img.shields.io/badge/Safety%20Gate-RAM--Only%20PDQ%20(0B%20Disk)-b91c1c.svg)](#stage-2--ram-only-safety-firewall--chain-of-custody)

[Overview](#-executive-vision) • [Architecture](#-end-to-end-five-layer-architecture) • [8-Signal Model](#-the-8-signal-attribution-model) • [Quick Start](#-quick-start) • [Roadmap](#-24-week-phased-implementation-roadmap) • [Legal Guardrails](#-core-legal--ethical-guardrails) • [References](#-primary-open-source--academic-references)

</div>

---

## Executive Vision

Conventional dark web threat monitoring breaks at a critical juncture: when an illicit marketplace is seized by law enforcement or exit-scams, criminal vendors, ransomware affiliates, and initial access brokers immediately register new handles across alternative `.onion` platforms or public Telegram channels. Keyword matching and handle tracking collapse the moment an actor migrates identities—while active intrusion techniques or attempts to compromise Tor introduce unacceptable legal risk.

**GhostPrint v2** solves this structural problem by upgrading from a 5-signal baseline to an **8-signal passive OSINT forensic fabric**. It ingests strictly publicly reachable artifacts—offline legal archives, public Telegram channels, paste mirrors, and public blockchain ledgers—and synthesizes independent cryptographic, hardware-sensor, visual, linguistic, temporal, financial, and supply-chain signals into a unified, explainable identity graph with verifiable chain-of-custody tracking.

> **Zero Root Exposure · Zero Disk Writes for Blocked Media · Zero Black-Box Accusations · Human-in-the-Loop Only**

---

## Six Core Forensic Upgrades

| # | Capability | Technical Foundation | Investigative Impact |
| :- | :--- | :--- | :--- |
| **01** | **PRNU Camera Sensor DNA** | High-pass Photo Response Non-Uniformity noise residual (`W = I − Denoise(I)`) & Peak-to-Correlation Energy (PCE) in volatile RAM | Links product photos across disparate darknet storefronts to a single physical silicon camera sensor—even after EXIF stripping and cropping. |
| **02** | **Heterogeneous GNN Multi-Hop AI** | Neo4j Community Edition + Graph Data Science exported into PyTorch Geometric (`HeteroConv`) + Neo4j GraphRAG natural-language Cypher queries | Uncovers 2-hop and 3-hop operational ties (shared fulfillment windows, sub-tier swap hops, shared sensors) invisible to single-signal scoring. |
| **03** | **Cross-Chain Crypto & Bridge Timing** | GraphSense & TagPacks UTXO/account clustering (BTC, ETH, TRX) + cross-chain value & bridge settlement latency correlation | Traces funds across heterogeneous blockchains and DeFi liquidity pools (informed by arXiv 2025 benchmarks up to **99.65%** deposits / **92.78%** withdrawals). |
| **04** | **Anti-LLM & Cross-Lingual Stylometry** | Burrows' Delta function-word z-scores + Unicode character 3-gram cadence + script-agnostic syntactic & punctuation rhythm | Preserves authorship attribution signals even when threat actors paraphrase prose using LLMs or translate across Cyrillic/Latin languages. |
| **05** | **Supply-Chain & Logistics Taxonomy** | Tactical NLP parser over public buyer reviews & vendor policies | Extracts median transit windows, postal corridors, stealth packaging methods, and batch drop schedules to link fronts sharing physical hubs. |
| **06** | **One-Click Law Enforcement & CERT Export** | Standardized STIX 2.1 JSON packages (`OpenCTI` / `MISP`) + cryptographically sealed (FIPS 180-4 SHA-256) court-ready PDF dossiers | Eliminates intelligence silos and delivers court-admissible evidentiary bundles with immutable chain-of-custody manifests. |

---

## End-to-End Five-Layer Architecture

GhostPrint v2 executes a strictly passive, event-driven lifecycle from isolated collection to court-ready evidence:

```mermaid
flowchart LR
    subgraph S1["1. Isolated Ingestion (Docker + Tor SOCKS5)"]
        A1["Tor / .onion Passive Mirrors"]
        A2["Telegram & Paste (Telethon Public)"]
        A3["Offline Legal Archives (Gwern / CSV)"]
    end

    subgraph S2["2. Safety & Event Bus"]
        B1["RAM-Only Safety Firewall\nMeta PDQ 256-bit (0B Disk Drop)\n+ UTC & SHA-256 Seal"]
        B2["NATS JetStream Bus\nartifact.text | .media | .crypto | .opsec"]
    end

    subgraph S3["3. Eight Parallel Forensic Workers"]
        W1["Stylometry + Anti-LLM"]
        W2["PRNU Sensor DNA"]
        W3["PDQ Visual + EXIF"]
        W4["Cross-Chain Crypto"]
        W5["Circadian / Timezone"]
        W6["Logistics NLP"]
        W7["OPSEC & PGP Pivot"]
        W8["PyG GNN Link Predictor"]
    end

    subgraph S4["4. Unified Data Layer"]
        D1["Neo4j Community Edition\nBolt/Cypher Identity Graph"]
        D2["PostgreSQL + pgvector\nEmbeddings, PDQ & Append-Only Audit"]
        D3["Bayesian Multi-Signal Scorer\nMulti-Vector Corroboration Guardrail"]
    end

    subgraph S5["5. Output & Intel"]
        O1["Analyst UI\nReact + Cytoscape.js + GraphRAG"]
        O2["OpenCTI / MISP\nSTIX 2.1 JSON Bundles"]
        O3["Court Dossier\nSHA-256 Signed PDF"]
    end

    A1 & A2 & A3 -->|Local Docker Bridge TLS/HTTP| B1
    B1 -->|Verified Artifacts| B2
    B2 -->|Async Pub/Sub| W1 & W2 & W3 & W4 & W5 & W6 & W7 & W8
    W1 & W2 & W3 & W4 & W5 & W6 & W7 & W8 -->|Bolt / Cypher| D1
    W1 & W2 & W3 & W4 & W5 & W6 & W7 & W8 -->|SQL / Vectors| D2
    D1 & D2 --> D3
    D3 -->|REST / STIX 2.1| O1 & O2 & O3
```

### Technology Interconnection Matrix

| Source Component | Target Component | Protocol / Format | Exact Data Transferred |
| :--- | :--- | :--- | :--- |
| **Tor / Telegram Collectors** | RAM Safety Firewall | Local Docker Bridge (TLS/HTTP) | Raw public HTML, text posts, and in-memory image byte streams |
| **RAM Safety Firewall** | NATS JetStream Bus | NATS Pub/Sub (JSON) | Clean artifact payloads tagged with UTC timestamp and SHA-256 hash |
| **NATS JetStream Bus** | 8 Forensic Workers | Async Event Streams | Topic-routed text, media hashes, PGP blocks, and wallet addresses |
| **8 Forensic Workers** | Neo4j Community Edition | Bolt Protocol (Cypher) | Nodes (`Alias`, `Market`, `Wallet`, `PGPKey`, `DeviceSensor`, `LogisticsHub`) and weighted similarity edges |
| **8 Forensic Workers** | PostgreSQL + pgvector | SQL / Binary Vectors | 256-bit PDQ hashes, PRNU templates, stylometry embeddings, immutable audit log |
| **Neo4j + pgvector** | PyTorch Geometric GNN | Python Driver / Batch Export | Heterogeneous subgraph tensors for multi-hop link prediction scores |
| **Bayesian Scorer** | FastAPI / React UI & OpenCTI / MISP | REST API / STIX 2.1 JSON | Interactive graph views, explainable evidence drawers, and signed PDF dossiers |

---

## The 8-Signal Attribution Model

Every candidate identity linkage is evaluated across eight independent passive forensic vectors totaling **100%** illustrative composite weight, governed by a **multi-vector Bayesian corroboration guardrail** that caps single-category overlaps below attribution thresholds to eliminate false positives.

| Signal | Weight | Category | NATS Subject | Worker Path | Core Technique |
| :--- | :---: | :--- | :--- | :--- | :--- |
| **Crypto & Cross-Chain** | **22%** | Financial | `artifact.crypto` | `workers/crypto/` | GraphSense UTXO/account clustering + EVM/UTXO bridge value & latency matching |
| **Stylometry + Anti-LLM** | **18%** | Linguistic | `artifact.text` | `workers/stylometry/` | Burrows' Delta + Unicode character 3-gram cadence + cross-lingual syntactic rhythm |
| **PRNU Camera Sensor DNA** | **16%** | Visual / Hardware | `artifact.media` | `workers/prnu/` | Volatile-RAM 2D high-pass noise residual extraction + PCE / NCC correlation |
| **PDQ Visual + EXIF** | **12%** | Visual / Hardware | `artifact.media` | `workers/pdq_exif/` | Meta ThreatExchange 256-bit PDQ Hamming distance + in-memory EXIF APP1 header scan |
| **GNN Multi-Hop Score** | **12%** | Structural | `artifact.opsec` | `workers/gnn/` | PyTorch Geometric heterogeneous GNN multi-hop link prediction over Neo4j subgraphs |
| **Circadian / Timezone** | **8%** | Temporal / Spatial | `artifact.text` | `workers/circadian/` | Von Mises circular UTC density estimation ($\mu, \kappa, \bar{R}$) & sleep-trough offset |
| **Logistics & Packaging** | **7%** | Temporal / Spatial | `artifact.text` | `workers/logistics/` | Tactical NLP extraction of transit days, postal corridors, stealth packaging & drop cycles |
| **OPSEC & Clearnet Links** | **5%** | Cryptographic / OPSEC | `artifact.opsec` | `workers/opsec/` | GnuPG fingerprint & subkey overlap + Sherlock / OnionScan-style handle pivoting |

---

## Interactive Analyst Workstation Modules

This repository ships a complete, runnable React + TypeScript + Cytoscape.js forensic workstation powered by pure deterministic forensic engines:

1. **Identity Graph (`Cytoscape.js` + Neo4j GraphRAG)** — Explore heterogeneous multi-signal graphs (`Alias`, `Market`, `Wallet`, `PGPKey`, `DeviceSensor`, `LogisticsHub`), switch Force/Concentric/Hierarchy layouts, run natural-language GraphRAG queries with live generated Cypher, highlight multi-hop GNN paths, and inspect exact SHA-256 edge provenance in the Explainable Evidence Drawer.
2. **8-Signal Forensic Lab** — Run all eight passive workers live on real uploaded images or benchmark datasets: in-memory PRNU residual visualizer + EXIF APP1 scanner, Unicode cross-lingual stylometry comparator, cross-chain crypto bridge matcher, PyG GNN multi-hop table, Von Mises 24-hour UTC circadian curve, logistics NLP & PGP/OPSEC pivoter, and an interactive Bayesian corroboration calibrator.
3. **Ingestion & RAM Safety Gate** — Test Stage 1–3 passive intake with a synthetic Meta PDQ blocklist vector verifying instant `DROPPED_IN_RAM` rejection (`0 bytes written to disk`) alongside clean artifact UTC + SHA-256 sealing into the live graph and ledger.
4. **Chain of Custody Audit Log** — Append-only evidentiary ledger with one-click FIPS 180-4 SHA-256 integrity re-verification across all stored artifacts.
5. **Dossier & STIX 2.1 Exporter** — One-click export of standardized STIX 2.1 JSON bundles (OpenCTI & MISP profiles) and cryptographically sealed SHA-256 court-ready PDF dossiers (`jsPDF`).
6. **Architecture & 24-Week Roadmap** — Complete interactive specification viewer with Figure 2 guarantees, 7-row Interconnection Matrix, Figure 3 weights & 24-week Gantt schedule, and inspectable infrastructure blueprints (`docker-compose.yml`, `schema.cypher`, `init.sql`, `ram_pdq_filter.py`, `hetero_gnn.py`, `exporter.py`).

---

## Quick Start

### Prerequisites

- **Node.js** `>= 20.x`
- **npm** `>= 10.x`

### 1. Install Dependencies

```bash
npm install
```

### 2. Launch the Analyst Workstation

```bash
npm run dev
```

Open `http://localhost:3000` in your browser. All three deterministic investigation cases—including the **Gwern Darknet Market Archives (2013–2015)** Phase 1 offline legal benchmark—are pre-loaded with zero external API keys required.

### 3. Run the Forensic Engine Unit Test Suite

Verify all 8 forensic algorithms, Bayesian single-signal anti-false-positive guardrails, NIST SHA-256 vectors, RAM-only PDQ zero-disk-write filtering, in-memory EXIF header scanning, cross-lingual stylometry, GNN pathfinding, and STIX 2.1 generation:

```bash
npx tsx --test src/forensics/forensics.test.ts
```

### 4. Type-Check & Production Build

```bash
npm run lint
npm run build
```

---

## Repository Structure

### Active Web Workstation (`src/`)

```text
├── README.md
├── index.html
├── package.json
└── src/
    ├── App.tsx                      # Root forensic workspace shell & live case state
    ├── assets/images/               # Brand mark & static visual assets
    ├── components/
    │   ├── Sidebar.tsx              # Case switcher & 6-module forensic navigation
    │   ├── TopBar.tsx               # Contextual breadcrumb & quick court dossier trigger
    │   ├── IdentityGraphView.tsx    # Cytoscape.js graph, GraphRAG Cypher bar & Evidence Drawer
    │   ├── ForensicLabView.tsx      # All 8 interactive passive forensic worker benches
    │   ├── IngestionGateView.tsx    # Stage 1-3 passive intake & volatile RAM PDQ safety gate
    │   ├── AuditLogView.tsx         # Immutable Chain of Custody ledger & SHA-256 verifier
    │   ├── DossierExportView.tsx    # STIX 2.1 (OpenCTI/MISP) & SHA-256 signed PDF exporter
    │   └── ArchitectureView.tsx     # 5-layer spec, matrix, 24-week Gantt & code blueprints
    ├── data/
    │   ├── seedCases.ts             # Deterministic migration & Gwern 2013-2015 benchmark cases
    │   └── architectureSpec.ts      # Figure 2/3 specs, blueprints, legal rules & references
    ├── forensics/
    │   ├── bayesian.ts              # 8-signal Figure 3 weights & corroboration fusion engine
    │   ├── stylometry.ts            # Burrows' Delta + Unicode char n-grams + anti-LLM cadence
    │   ├── prnuPdq.ts               # RAM PRNU residual/PCE, 256-bit PDQ hash & EXIF scanner
    │   ├── cryptoBridge.ts          # Cross-chain value/timing & GraphSense cluster correlator
    │   ├── circadian.ts             # Von Mises circular UTC curve & timezone offset inference
    │   ├── logisticsOpsec.ts        # Supply-chain NLP taxonomy & PGP/handle OPSEC pivoting
    │   ├── gnnGraphRag.ts           # Heterogeneous multi-hop link predictor & GraphRAG Cypher
    │   ├── stixExporter.ts          # Pure FIPS 180-4 SHA-256 & STIX 2.1 bundle generator
    │   └── forensics.test.ts        # Deterministic node:test verification suite (11 tests)
    └── utils/
        └── pdfDossier.ts            # jsPDF court-ready SHA-256 signed forensic dossier builder
```

### Target Production Microservices Layout (Section 5 Blueprint)

```text
ghostprint-v2/
├── docker-compose.yml               # Isolated non-root Docker + Tor SOCKS5 orchestrator
├── ingestion/                       # Ephemeral public Tor mirror, paste & Telethon collectors
├── safety_gate/                     # Volatile RAM Meta PDQ blocklist filter (0B disk writes)
├── workers/
│   ├── stylometry/                  # Character n-gram & multilingual transformer embeddings
│   ├── prnu/                        # In-memory PRNU camera sensor noise residual extractor
│   ├── pdq_exif/                    # Meta PDQ perceptual hashing & ExifTool metadata parser
│   ├── crypto/                      # GraphSense UTXO/account clustering & bridge timing
│   ├── circadian/                   # Von Mises UTC activity distribution estimator
│   ├── logistics/                   # Tactical NLP parser for packaging & transit metadata
│   ├── opsec/                       # PGP fingerprint & handle reuse pivoting
│   └── gnn/                         # PyTorch Geometric heterogeneous multi-hop predictor
├── storage/
│   ├── neo4j_schema/                # Provenance-enforced Cypher graph definitions
│   └── pgvector_audit/              # PostgreSQL + pgvector indexes & append-only audit rules
└── dossier_exporter/
    ├── pdf_signer/                  # Cryptographic SHA-256 court dossier generator
    ├── stix_opencti/                # STIX 2.1 translation layer for OpenCTI
    └── misp_connector/              # Automated threat intelligence sync for MISP
```

---

## 24-Week Phased Implementation Roadmap

| Phase & Timeline | Core Engineering Deliverables | Legal Validation & Success Metric |
| :--- | :--- | :--- |
| **Phase 1: Offline Legal MVP**<br>*(Weeks 1–6)* | Docker Compose environment, Neo4j graph schema, PostgreSQL/pgvector audit storage, Fast Stylometry engine, UTC circadian analysis, and PGP key parsing. | Benchmark 100% offline using **Gwern Darknet Market Archives (2013–2015)** (~89 historical markets) and **munhouiani/Drug-Listings-Dataset**. Validate baseline precision/recall. |
| **Phase 2: Visual Forensics, PRNU & Cross-Chain Crypto**<br>*(Weeks 7–12)* | RAM-only Meta PDQ safety firewall, ExifTool metadata parsing, PRNU sensor noise processing, and GraphSense cross-chain/bridge matching. | Verify **zero disk writes** for blocked media hashes; validate PRNU sensor clustering precision against controlled synthetic image test sets. |
| **Phase 3: Event Bus, Logistics NLP & GNN AI**<br>*(Weeks 13–18)* | NATS JetStream messaging bus across all workers, Logistics NLP extraction pipeline, and PyTorch Geometric heterogeneous GNN link predictor. | Demonstrate measurable improvement in multi-hop entity discovery compared to single-signal baselines without sacrificing explainability. |
| **Phase 4: Court Dossiers, OpenCTI/MISP & Global Launch**<br>*(Weeks 19–24)* | React/Cytoscape.js Analyst UI, SHA-256 signed PDF export module, and OpenCTI/MISP STIX 2.1 standard connectors. | Release open-source repository under MIT/Apache-2.0; publish evaluation whitepaper; submit demo to Black Hat Arsenal / DEF CON Demo Labs. |

---

## Core Legal & Ethical Guardrails

1. **Strictly Passive OSINT Operations** — Confined exclusively to passive collection from publicly accessible sources. Active network intrusion, credential exploitation, Tor de-anonymization attacks, and direct target interaction are strictly prohibited.
2. **Volatile RAM Safety Filtering** — Every incoming binary media stream is evaluated in volatile memory via 256-bit Meta ThreatExchange PDQ hashing prior to disk persistence. Any payload matching prohibited blocklists is purged immediately from RAM with **0 bytes written to disk**.
3. **Immutable Chain of Custody** — Every permitted artifact is stamped with a UTC timestamp and FIPS 180-4 SHA-256 cryptographic digest recorded in an append-only audit log (`NO UPDATE / NO DELETE` rules) to preserve evidentiary integrity.
4. **Human-in-the-Loop Attribution Model** — GhostPrint v2 generates structured, explainable intelligence solely for authorized human analysts, CERT teams, and lawful proceedings. It performs zero automated enforcement actions or vigilante operations.

---

## Primary Open-Source & Academic References

- **Gwern Darknet Market Archives (2013–2015)** & **munhouiani/Drug-Listings-Dataset**
- **Source Camera Identification with a Robust Device Fingerprint (PRNU)** — PMC
- **Binghamton Digital Data Embedding Lab** — Camera Fingerprint & **ShutterTrace** Open-Source PRNU Tool in Go
- **PyTorch Geometric (PyG)**, **Neo4j Community Edition**, **Neo4j Graph Data Science**, & **Neo4j GraphRAG for Python**
- **GraphSense Cryptoasset Analytics** & **GraphSense TagPacks** (MIT License)
- **Tracing Cross-chain Transactions between EVM-based Blockchains** (arXiv 2025) & **Track and Trace Cross-Chain DeFi** (arXiv 2025)
- **Meta ThreatExchange PDQ Image Hashing** & `pdqhash`
- **Fast Stylometry Python Library** & *Application of Stylometry to DarkWeb Forum User Identification*
- **OpenCTI Platform**, **MISP Threat Sharing**, **OnionScan**, & **HackerDNA OSINT Guide**

---

## License

Dual-licensed under the **MIT License** and **Apache License 2.0**. Built for defensive threat intelligence, academic research, CERT interoperability, and lawful forensic review.
