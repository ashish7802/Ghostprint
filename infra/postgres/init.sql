-- GhostPrint v2 — Gate 1 PostgreSQL 16 + pgvector Schema & Immutable Chain-of-Custody Ledger

CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. Append-only Evidentiary Chain-of-Custody Ledger
CREATE TABLE IF NOT EXISTS audit_ledger (
    id                  TEXT PRIMARY KEY,
    case_id             TEXT NOT NULL,
    utc_timestamp       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    source_channel      TEXT NOT NULL,
    artifact_type       TEXT NOT NULL CHECK (artifact_type IN ('text', 'media', 'crypto', 'opsec')),
    nats_topic          TEXT NOT NULL CHECK (nats_topic IN ('artifact.text', 'artifact.media', 'artifact.crypto', 'artifact.opsec')),
    summary             TEXT NOT NULL,
    sha256_digest       CHAR(64) NOT NULL,
    pdq_hash_256        CHAR(64),
    disposition         TEXT NOT NULL CHECK (disposition IN ('PASSED_SEALED', 'DROPPED_IN_RAM')),
    bytes_written_disk  INTEGER NOT NULL CHECK (
        (disposition = 'DROPPED_IN_RAM' AND bytes_written_disk = 0)
        OR (disposition = 'PASSED_SEALED' AND bytes_written_disk >= 0)
    ),
    linked_entity_id    TEXT,
    raw_canonical       TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_ledger_case_utc ON audit_ledger (case_id, utc_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_audit_ledger_sha256 ON audit_ledger (sha256_digest);

-- Enforce strict append-only immutability at the database engine level
CREATE OR REPLACE FUNCTION enforce_audit_ledger_immutability()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'IMMUTABILITY_VIOLATION: audit_ledger is strictly append-only (% forbidden on record %)', TG_OP, OLD.id;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_ledger_immutable ON audit_ledger;
CREATE TRIGGER trg_audit_ledger_immutable
BEFORE UPDATE OR DELETE ON audit_ledger
FOR EACH ROW
EXECUTE FUNCTION enforce_audit_ledger_immutability();

-- 2. Stylometry Multilingual 384-dim Embeddings (pgvector HNSW)
CREATE TABLE IF NOT EXISTS stylometry_vectors (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    case_id         TEXT NOT NULL,
    alias_id        TEXT NOT NULL,
    evidence_sha256 CHAR(64) NOT NULL,
    burrows_z_json  JSONB NOT NULL,
    embedding       vector(384) NOT NULL,
    created_utc     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_stylometry_embedding_hnsw
ON stylometry_vectors USING hnsw (embedding vector_cosine_ops);

-- 3. 256-bit Meta PDQ Perceptual Hash Store (Clean Media Only — Zero Raw Media Storage)
CREATE TABLE IF NOT EXISTS media_pdq_hashes (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    case_id         TEXT NOT NULL,
    entity_id       TEXT NOT NULL,
    evidence_sha256 CHAR(64) NOT NULL,
    pdq_hash_256    BIT(256) NOT NULL,
    prnu_pce        DOUBLE PRECISION,
    exif_stripped   BOOLEAN NOT NULL DEFAULT TRUE,
    created_utc     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 4. Meta PDQ Blocklist (Hashes Only)
CREATE TABLE IF NOT EXISTS pdq_blocklist (
    pdq_hash_256    CHAR(64) PRIMARY KEY,
    source_feed     TEXT NOT NULL,
    added_utc       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 5. Server-Signed Ed25519 Dossier Signatures
CREATE TABLE IF NOT EXISTS dossier_signatures (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    case_id             TEXT NOT NULL,
    generated_utc       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    document_sha256     CHAR(64) NOT NULL,
    ed25519_signature   TEXT NOT NULL,
    public_key_fp       CHAR(64) NOT NULL,
    audit_record_ids    JSONB NOT NULL
);
