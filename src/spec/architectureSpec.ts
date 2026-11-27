/**
 * Exact architectural specifications, interconnection matrix, 24-week roadmap,
 * repository layout blueprints, core legal principles, and open-source references
 * from the GhostPrint v2 specification document.
 */

export interface PipelineStageSpec {
  stage: number;
  title: string;
  subtitle: string;
  components: string[];
  protocol: string;
  guarantee: string;
}

export const FIVE_STAGE_PIPELINE: PipelineStageSpec[] = [
  {
    stage: 1,
    title: 'Isolated Ingestion',
    subtitle: 'Docker + Tor SOCKS5',
    components: ['Tor / .onion Crawler (Docker + SOCKS5)', 'Telegram & Paste (Telethon Public Feeds)', 'Offline Legal Datasets (Gwern Archive / CSV)'],
    protocol: 'Local Docker Bridge (TLS/HTTP)',
    guarantee: 'Zero Root Exposure — ephemeral, non-root containers routed strictly over Tor SOCKS5.',
  },
  {
    stage: 2,
    title: 'RAM-Only Safety Firewall',
    subtitle: 'Meta PDQ + Chain-of-Custody Seal',
    components: ['Volatile RAM Inspector (pdqhash 256-bit)', 'Zero-CSAM Blocklist Drop Gate', 'UTC Timestamp + SHA-256 Sealer'],
    protocol: 'In-Memory Buffer -> Append-Only Audit',
    guarantee: 'Zero disk writes for blocked media; permitted artifacts sealed with UTC + SHA-256.',
  },
  {
    stage: 3,
    title: 'Asynchronous Event Bus',
    subtitle: 'NATS JetStream',
    components: ['artifact.text', 'artifact.media', 'artifact.crypto', 'artifact.opsec'],
    protocol: 'NATS Pub/Sub (JSON / Protobuf)',
    guarantee: 'Decouples passive collection from compute workers for horizontal scaling.',
  },
  {
    stage: 4,
    title: '8 Parallel Forensic Workers & Dual Storage',
    subtitle: 'Python / Go Workers + Neo4j & pgvector',
    components: [
      'Stylometry + Anti-LLM & PRNU Sensor DNA',
      'PDQ Visual + EXIF & Cross-Chain Crypto (GraphSense)',
      'Circadian Curves, Logistics NLP, OPSEC/PGP & PyTorch Geometric GNN',
      'Neo4j Community Edition (Bolt/Cypher) + PostgreSQL/pgvector',
    ],
    protocol: 'Bolt Protocol (Cypher) + SQL / Binary Vectors',
    guarantee: 'Zero Black-Box Accusations — every Neo4j edge stores source SHA-256, UTC timestamp, and sub-score.',
  },
  {
    stage: 5,
    title: 'Bayesian Fusion, Analyst UI & Intel Export',
    subtitle: 'Explainable Multi-Vector Corroboration',
    components: ['Bayesian Multi-Signal Scorer', 'FastAPI + React / Cytoscape.js Analyst UI', 'OpenCTI / MISP STIX 2.1 JSON', 'SHA-256 Signed Court PDF Dossier'],
    protocol: 'REST API / STIX 2.1 JSON / Signed PDF',
    guarantee: 'Human-in-the-loop review required; multi-category corroboration eliminates single-signal false positives.',
  },
];

export interface InterconnectionRow {
  source: string;
  target: string;
  protocol: string;
  dataTransferred: string;
}

export const TECHNOLOGY_INTERCONNECTION_MATRIX: InterconnectionRow[] = [
  {
    source: 'Tor / Telegram Collectors',
    target: 'RAM Safety Firewall',
    protocol: 'Local Docker Bridge (TLS/HTTP)',
    dataTransferred: 'Raw public HTML, text posts, and in-memory image byte streams',
  },
  {
    source: 'RAM Safety Firewall',
    target: 'NATS JetStream Bus',
    protocol: 'NATS Pub/Sub (JSON)',
    dataTransferred: 'Clean artifact payloads tagged with UTC timestamp and SHA-256 hash',
  },
  {
    source: 'NATS JetStream Bus',
    target: '8 Forensic Workers',
    protocol: 'Async Event Streams',
    dataTransferred: 'Topic-routed text, media hashes, PGP blocks, and wallet addresses',
  },
  {
    source: '8 Forensic Workers',
    target: 'Neo4j Community Edition',
    protocol: 'Bolt Protocol (Cypher)',
    dataTransferred: 'Nodes (Alias, Market, Wallet, PGPKey, DeviceSensor) and weighted similarity edges',
  },
  {
    source: '8 Forensic Workers',
    target: 'PostgreSQL + pgvector',
    protocol: 'SQL / Binary Vectors',
    dataTransferred: '256-bit PDQ hashes, PRNU templates, stylometry embeddings, immutable audit log',
  },
  {
    source: 'Neo4j + pgvector',
    target: 'PyTorch Geometric GNN',
    protocol: 'Python Driver / Batch Export',
    dataTransferred: 'Heterogeneous subgraph tensors for multi-hop link prediction scores',
  },
  {
    source: 'Bayesian Scorer',
    target: 'FastAPI / React UI & OpenCTI / MISP',
    protocol: 'REST API / STIX 2.1 JSON',
    dataTransferred: 'Interactive graph views, explainable evidence drawers, and signed PDF dossiers',
  },
];

export interface RoadmapPhase {
  phase: string;
  timeline: string;
  startWeek: number;
  endWeek: number;
  deliverables: string;
  validationMetric: string;
  milestones: Array<{ label: string; startWeek: number; endWeek: number }>;
}

export const IMPLEMENTATION_ROADMAP: RoadmapPhase[] = [
  {
    phase: 'Phase 1: Offline Legal MVP',
    timeline: 'Weeks 1–6',
    startWeek: 1,
    endWeek: 6,
    deliverables:
      'Deploy Docker Compose environment, Neo4j graph schema, PostgreSQL/pgvector audit storage, Fast Stylometry engine, UTC circadian analysis, and PGP key parsing.',
    validationMetric:
      'Benchmark offline using historical datasets: Gwern Darknet Market Archives (2013–2015) (~89 historical markets) and munhouiani/Drug-Listings-Dataset. Validate baseline precision/recall on historical vendor sets.',
    milestones: [
      { label: 'P1: Offline Dataset & Neo4j Schema', startWeek: 1, endWeek: 4 },
      { label: 'P1: Stylometry + Timezone + PGP', startWeek: 3, endWeek: 6 },
    ],
  },
  {
    phase: 'Phase 2: Visual Forensics, PRNU & Cross-Chain Crypto',
    timeline: 'Weeks 7–12',
    startWeek: 7,
    endWeek: 12,
    deliverables:
      'Implement RAM-only Meta PDQ safety firewall, ExifTool metadata parsing, PRNU sensor noise processing, and GraphSense cross-chain/bridge matching.',
    validationMetric:
      'Verify zero disk writes for blocked media hashes; validate PRNU sensor clustering precision against controlled synthetic image test sets.',
    milestones: [
      { label: 'P2: RAM PDQ Hash Safety Firewall', startWeek: 7, endWeek: 10 },
      { label: 'P2: PRNU Sensor + Cross-Chain Crypto', startWeek: 9, endWeek: 13 },
    ],
  },
  {
    phase: 'Phase 3: Event Bus, Logistics NLP & GNN AI',
    timeline: 'Weeks 13–18',
    startWeek: 13,
    endWeek: 18,
    deliverables:
      'Integrate NATS JetStream messaging bus across all workers, deploy Logistics NLP extraction pipeline, and train the PyTorch Geometric heterogeneous GNN link predictor.',
    validationMetric:
      'Demonstrate measurable improvement in multi-hop entity discovery compared to single-signal baselines without sacrificing attribution explainability.',
    milestones: [
      { label: 'P3: NATS Event Bus + Logistics NLP', startWeek: 13, endWeek: 16 },
      { label: 'P3: PyTorch Geometric GNN Predictor', startWeek: 15, endWeek: 19 },
    ],
  },
  {
    phase: 'Phase 4: Court Dossiers, OpenCTI/MISP & Global Launch',
    timeline: 'Weeks 19–24',
    startWeek: 19,
    endWeek: 24,
    deliverables:
      'Finalize React/Cytoscape.js web interface, SHA-256 signed PDF export module, and OpenCTI/MISP STIX 2.1 standard connectors.',
    validationMetric:
      'Release public open-source repository under MIT/Apache-2.0 licenses; publish evaluation whitepaper; submit demonstration to Black Hat Arsenal / DEF CON Demo Labs.',
    milestones: [
      { label: 'P4: Signed PDF Dossier & OpenCTI/MISP', startWeek: 19, endWeek: 22 },
      { label: 'P4: Benchmark Paper & Global Release', startWeek: 21, endWeek: 24 },
    ],
  },
];

export interface RepoBlueprintFile {
  path: string;
  description: string;
  language: string;
  content: string;
}

export const REPO_BLUEPRINT_FILES: RepoBlueprintFile[] = [
  {
    path: 'docker-compose.yml',
    description: 'Multi-container non-root isolated orchestrator (Tor SOCKS5, RAM Safety Gate, NATS JetStream, Neo4j, PostgreSQL+pgvector)',
    language: 'yaml',
    content: `version: "3.9"
services:
  tor-socks5:
    image: dperson/torproxy:latest
    read_only: true
    security_opt: ["no-new-privileges:true"]
    networks: [ingestion_net]

  safety-gate:
    build: ./safety_gate
    user: "10001:10001"
    tmpfs:
      - /dev/shm:rw,noexec,nosuid,size=512m
    environment:
      - PDQ_HAMMING_THRESHOLD=31
      - NATS_URL=nats://nats-jetstream:4222
    depends_on: [nats-jetstream]
    networks: [ingestion_net, core_net]

  nats-jetstream:
    image: nats:2.10-alpine
    command: ["-js", "-sd", "/data"]
    networks: [core_net]

  neo4j:
    image: neo4j:5.23-community
    environment:
      - NEO4J_PLUGINS=["graph-data-science"]
    networks: [core_net]

  pgvector:
    image: pgvector/pgvector:pg16
    volumes:
      - ./storage/pgvector_audit/init.sql:/docker-entrypoint-initdb.d/init.sql:ro
    networks: [core_net]

networks:
  ingestion_net:
    internal: false
  core_net:
    internal: true`,
  },
  {
    path: 'storage/neo4j_schema/schema.cypher',
    description: 'Cypher constraints and provenance-enforced identity graph schema for Neo4j Community Edition',
    language: 'cypher',
    content: `// GhostPrint v2 — Zero Black-Box Accusations Graph Schema
CREATE CONSTRAINT alias_id IF NOT EXISTS FOR (a:Alias) REQUIRE a.id IS UNIQUE;
CREATE CONSTRAINT wallet_addr IF NOT EXISTS FOR (w:Wallet) REQUIRE w.address IS UNIQUE;
CREATE CONSTRAINT pgp_fp IF NOT EXISTS FOR (p:PGPKey) REQUIRE p.fingerprint IS UNIQUE;
CREATE CONSTRAINT sensor_id IF NOT EXISTS FOR (s:DeviceSensor) REQUIRE s.templateId IS UNIQUE;
CREATE CONSTRAINT market_id IF NOT EXISTS FOR (m:Market) REQUIRE m.name IS UNIQUE;

// Example provenance-enforced edge write (every edge stores sourceSha256 + utcTimestamp + subScore)
// MERGE (a:Alias {id: $aliasId})
// MERGE (s:DeviceSensor {templateId: $sensorId})
// MERGE (a)-[r:PRNU_SENSOR_DNA]->(s)
// SET r.subScore = $pceProbability,
//     r.sourceSha256 = $artifactSha256,
//     r.utcTimestamp = datetime($utcTimestamp);`,
  },
  {
    path: 'storage/pgvector_audit/init.sql',
    description: 'PostgreSQL + pgvector schema for 256-bit PDQ hashes, PRNU templates, stylometry vectors, and append-only audit log',
    language: 'sql',
    content: `CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS custody_audit_log (
    audit_id            UUID PRIMARY KEY,
    utc_timestamp       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    source_channel      TEXT NOT NULL,
    nats_topic          TEXT NOT NULL,
    sha256_digest       CHAR(64) NOT NULL,
    pdq_hash_256        CHAR(64),
    safety_disposition  TEXT NOT NULL CHECK (safety_disposition IN ('PASSED_SEALED', 'DROPPED_IN_RAM')),
    bytes_written       INTEGER NOT NULL DEFAULT 0
);

-- Enforce append-only immutability on chain-of-custody records
CREATE RULE custody_no_update AS ON UPDATE TO custody_audit_log DO INSTEAD NOTHING;
CREATE RULE custody_no_delete AS ON DELETE TO custody_audit_log DO INSTEAD NOTHING;

CREATE TABLE IF NOT EXISTS forensic_embeddings (
    embedding_id        UUID PRIMARY KEY,
    entity_id           TEXT NOT NULL,
    signal_type         TEXT NOT NULL,
    source_sha256       CHAR(64) NOT NULL,
    vector_data         vector(384) NOT NULL
);`,
  },
  {
    path: 'safety_gate/ram_pdq_filter.py',
    description: 'Volatile RAM Meta ThreatExchange PDQ filter ensuring zero disk writes on blocklist hits',
    language: 'python',
    content: `import hashlib
from datetime import datetime, timezone
import numpy as np
import pdqhash

def inspect_in_ram(image_bytes: bytes, blocklist_hashes: list[np.ndarray], threshold: int = 31) -> dict:
    """Strictly volatile RAM inspection — binary payload never touches disk prior to clearance."""
    utc_now = datetime.now(timezone.utc).isoformat()
    digest = hashlib.sha256(image_bytes).hexdigest()
    pdq_vec, quality = pdqhash.compute(decode_rgb_in_memory(image_bytes))

    for blocked in blocklist_hashes:
        hamming = int(np.count_nonzero(pdq_vec != blocked))
        if hamming <= threshold:
            del image_bytes  # Purge immediately from volatile memory
            return {
                "disposition": "DROPPED_IN_RAM",
                "bytes_written": 0,
                "utc_timestamp": utc_now,
                "sha256_digest": digest,
            }

    return {
        "disposition": "PASSED_SEALED",
        "utc_timestamp": utc_now,
        "sha256_digest": digest,
        "pdq_quality": quality,
    }`,
  },
  {
    path: 'workers/gnn/hetero_gnn.py',
    description: 'PyTorch Geometric (PyG) heterogeneous GNN multi-hop link predictor consuming Neo4j GDS subgraph tensors',
    language: 'python',
    content: `import torch
from torch_geometric.nn import HeteroConv, SAGEConv

class GhostPrintHeteroGNN(torch.nn.Module):
    """Multi-hop link predictor across Alias, Wallet, PGPKey, DeviceSensor, and LogisticsHub nodes."""
    def __init__(self, hidden_channels: int = 64):
        super().__init__()
        self.conv1 = HeteroConv({
            ("Alias", "PRNU_SENSOR_DNA", "DeviceSensor"): SAGEConv((-1, -1), hidden_channels),
            ("Alias", "PAYOUT_WALLET", "Wallet"): SAGEConv((-1, -1), hidden_channels),
            ("Wallet", "BRIDGE_TIMING_HOP", "Wallet"): SAGEConv((-1, -1), hidden_channels),
            ("Alias", "PGP_SUBKEY_SIGNED", "PGPKey"): SAGEConv((-1, -1), hidden_channels),
            ("Alias", "FULFILLMENT_PROFILE", "LogisticsHub"): SAGEConv((-1, -1), hidden_channels),
        }, aggr="sum")

    def forward(self, x_dict, edge_index_dict):
        x_dict = self.conv1(x_dict, edge_index_dict)
        return {k: v.relu() for k, v in x_dict.items()}`,
  },
  {
    path: 'dossier_exporter/stix_opencti/exporter.py',
    description: 'Standardized STIX 2.1 bundle translation layer for one-click OpenCTI & MISP synchronization',
    language: 'python',
    content: `import hashlib
import json
from stix2 import Bundle, Identity, Indicator, Relationship, ThreatActor

def export_stix21_package(case_id: str, aliases: list[str], posterior_pct: float, indicators: list[dict]) -> dict:
    producer = Identity(name="GhostPrint v2 Passive OSINT Engine", identity_class="system")
    actor = ThreatActor(
        name=aliases[0],
        aliases=aliases,
        confidence=int(round(posterior_pct)),
        labels=["ghostprint-v2", "passive-osint", "human-in-the-loop"],
    )
    objs = [producer, actor]
    for ind in indicators:
        stix_ind = Indicator(name=ind["name"], pattern_type="stix", pattern=ind["pattern"])
        objs.append(stix_ind)
        objs.append(Relationship(relationship_type="indicates", source_ref=stix_ind.id, target_ref=actor.id))
    bundle = json.loads(Bundle(objects=objs).serialize())
    bundle["x_ghostprint_bundle_sha256"] = hashlib.sha256(json.dumps(bundle, sort_keys=True).encode()).hexdigest()
    return bundle`,
  },
];

export const REPO_DIRECTORY_TREE = [
  { path: 'ingestion/', note: 'Collector containers for public Tor mirrors, paste sites, and public Telegram channels.' },
  { path: 'safety_gate/', note: 'Volatile RAM filter executing Meta PDQ hashing and safety blocklist validation.' },
  { path: 'workers/stylometry/', note: 'Character n-gram and sentence transformer embedding extraction.' },
  { path: 'workers/prnu/', note: 'In-memory PRNU camera noise residual extractor.' },
  { path: 'workers/pdq_exif/', note: 'Metadata and perceptual hash generation via ExifTool & Meta PDQ.' },
  { path: 'workers/crypto/', note: 'Multi-chain tracking and bridge correlation powered by GraphSense.' },
  { path: 'workers/circadian/', note: 'Von Mises UTC activity timing distribution analysis.' },
  { path: 'workers/logistics/', note: 'Tactical NLP parser for packaging and delivery metadata.' },
  { path: 'workers/opsec/', note: 'PGP fingerprint and handle reuse matching (Sherlock / OnionScan principles).' },
  { path: 'workers/gnn/', note: 'Heterogeneous multi-hop link prediction pipeline leveraging PyTorch Geometric.' },
  { path: 'storage/neo4j_schema/', note: 'Cypher definitions for identity graph entities and provenance-enforced relations.' },
  { path: 'storage/pgvector_audit/', note: 'PostgreSQL schemas for vector indexes and append-only immutable audit logs.' },
  { path: 'dossier_exporter/pdf_signer/', note: 'Cryptographic SHA-256 PDF dossier generation engine.' },
  { path: 'dossier_exporter/stix_opencti/', note: 'STIX 2.1 translation layer for OpenCTI.' },
  { path: 'dossier_exporter/misp_connector/', note: 'Automated threat intelligence sync for MISP.' },
  { path: 'docker-compose.yml', note: 'Multi-container non-root isolated orchestrator configuration.' },
];

export const CORE_LEGAL_PRINCIPLES = [
  {
    index: '01',
    title: 'Strictly Passive OSINT Operations',
    body: 'System activities are strictly confined to passive data collection from publicly accessible data sources (HackerDNA OSINT Guide). The framework prohibits active network intrusion, credentials exploitation, or direct target interaction.',
  },
  {
    index: '02',
    title: 'Volatile RAM Safety Filtering',
    body: 'All incoming binary media must pass through an in-memory Meta ThreatExchange PDQ perceptual hash filter prior to storage. Materials matching illegal content blocklists are dropped instantly from volatile memory with 0 bytes written to disk.',
  },
  {
    index: '03',
    title: 'Immutable Chain of Custody',
    body: 'Every processed artifact is stamped with a UTC timestamp and SHA-256 cryptographic digest, recorded into an append-only audit log to ensure evidentiary integrity for lawful proceedings.',
  },
  {
    index: '04',
    title: 'Human-in-the-Loop Attribution Model',
    body: 'GhostPrint v2 is engineered exclusively to generate structured investigative intelligence for lawful review. It does not perform automated enforcement actions or vigilante operations.',
  },
];

export const OPEN_SOURCE_REFERENCES = [
  'Gwern Darknet Market Archives (2013–2015) — ~89 historical markets',
  'munhouiani/Drug-Listings-Dataset — GitHub',
  'Source Camera Identification with a Robust Device Fingerprint (PRNU) — PMC',
  'Binghamton Digital Data Embedding Lab — Camera Fingerprint',
  'ShutterTrace Open-Source PRNU Tool in Go',
  'PyTorch Geometric (PyG) — GitHub',
  'Neo4j Community Edition, Neo4j Graph Data Science & Neo4j GraphRAG for Python',
  'GraphSense Cryptoasset Analytics & GraphSense TagPacks (MIT License)',
  'Tracing Cross-chain Transactions between EVM-based Blockchains (arXiv 2025) & Track and Trace Cross-Chain DeFi (arXiv 2025)',
  'Meta ThreatExchange (PDQ Image Hashing) — GitHub & pdqhash — PyPI',
  'Fast Stylometry Python Library & Application of Stylometry to DarkWeb Forum User Identification',
  'OpenCTI Platform & MISP Dark Web Threat Intel Interoperability (STIX 2.1)',
  'OnionScan & HackerDNA Free OSINT Tools Guide',
];
