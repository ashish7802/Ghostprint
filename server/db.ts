import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { SYNTHETIC_PDQ_BLOCKLIST } from '../src/forensics/prnuPdq';
import type { WatchlistRule } from '../src/forensics/footprintMonitor';
import { sha256Hex } from '../src/forensics/stixExporter';
import type {
  CustodyAuditRecord,
  ForensicCase,
  ForensicEdge,
  ForensicNode,
  SignalScores,
} from '../src/forensics/types';
import { INITIAL_OFFLINE_ARCHIVE_CASES } from './bootstrapArchive';

export interface DossierSignatureRow {
  id: string;
  caseId: string;
  generatedUtc: string;
  documentSha256: string;
  ed25519Signature: string;
  publicKeyFingerprint: string;
  auditRecordIds: string[];
  fileName: string;
}

export class GhostPrintDatabase {
  public readonly db: DatabaseSync;
  public readonly dbPath: string;

  constructor(dbPath = process.env.SQLITE_DB_PATH || './data/ghostprint.db') {
    this.dbPath = dbPath;
    if (dbPath !== ':memory:') {
      const resolved = path.resolve(dbPath);
      fs.mkdirSync(path.dirname(resolved), { recursive: true });
      this.db = new DatabaseSync(resolved);
    } else {
      this.db = new DatabaseSync(':memory:');
    }
    this.initializeSchema();
  }

  private initializeSchema(): void {
    this.db.exec(`
      PRAGMA foreign_keys = ON;
      PRAGMA journal_mode = WAL;

      CREATE TABLE IF NOT EXISTS cases (
        id TEXT PRIMARY KEY,
        code TEXT NOT NULL UNIQUE,
        title TEXT NOT NULL,
        classification TEXT NOT NULL,
        summary TEXT NOT NULL,
        dataset_origin TEXT NOT NULL,
        created_utc TEXT NOT NULL,
        primary_alias TEXT NOT NULL,
        migrated_aliases_json TEXT NOT NULL,
        signal_scores_json TEXT NOT NULL,
        stylometry_pair_json TEXT NOT NULL,
        crypto_sample_json TEXT NOT NULL,
        circadian_hours_json TEXT NOT NULL,
        logistics_reviews_json TEXT NOT NULL,
        opsec_pair_json TEXT NOT NULL,
        prnu_seed_a INTEGER NOT NULL,
        prnu_seed_b INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS graph_nodes (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
        label TEXT NOT NULL,
        type TEXT NOT NULL,
        platform TEXT NOT NULL,
        first_seen_utc TEXT NOT NULL,
        last_seen_utc TEXT NOT NULL,
        source_sha256 TEXT NOT NULL,
        metadata_json TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_graph_nodes_case ON graph_nodes(case_id);

      CREATE TABLE IF NOT EXISTS graph_edges (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
        source TEXT NOT NULL,
        target TEXT NOT NULL,
        relation TEXT NOT NULL,
        signal TEXT NOT NULL,
        sub_score REAL NOT NULL,
        source_sha256 TEXT NOT NULL,
        utc_timestamp TEXT NOT NULL,
        explanation TEXT NOT NULL,
        multi_hop INTEGER NOT NULL DEFAULT 0
      );

      CREATE INDEX IF NOT EXISTS idx_graph_edges_case ON graph_edges(case_id);

      -- Append-only Chain-of-Custody Ledger (mirrors infra/postgres/init.sql)
      CREATE TABLE IF NOT EXISTS audit_ledger (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES cases(id),
        utc_timestamp TEXT NOT NULL,
        source_channel TEXT NOT NULL,
        artifact_type TEXT NOT NULL CHECK (artifact_type IN ('text', 'media', 'crypto', 'opsec')),
        nats_topic TEXT NOT NULL CHECK (nats_topic IN ('artifact.text', 'artifact.media', 'artifact.crypto', 'artifact.opsec')),
        summary TEXT NOT NULL,
        sha256_digest TEXT NOT NULL,
        pdq_hash_256 TEXT,
        disposition TEXT NOT NULL CHECK (disposition IN ('PASSED_SEALED', 'DROPPED_IN_RAM')),
        bytes_written_disk INTEGER NOT NULL CHECK (
          (disposition = 'DROPPED_IN_RAM' AND bytes_written_disk = 0)
          OR (disposition = 'PASSED_SEALED' AND bytes_written_disk >= 0)
        ),
        linked_entity_id TEXT,
        raw_canonical_payload TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_audit_ledger_case_utc ON audit_ledger(case_id, utc_timestamp DESC);

      -- Database-enforced append-only immutability triggers
      CREATE TRIGGER IF NOT EXISTS trg_audit_ledger_no_update
      BEFORE UPDATE ON audit_ledger
      BEGIN
        SELECT RAISE(ABORT, 'IMMUTABILITY_VIOLATION: audit_ledger is strictly append-only (UPDATE forbidden)');
      END;

      CREATE TRIGGER IF NOT EXISTS trg_audit_ledger_no_delete
      BEFORE DELETE ON audit_ledger
      BEGIN
        SELECT RAISE(ABORT, 'IMMUTABILITY_VIOLATION: audit_ledger is strictly append-only (DELETE forbidden)');
      END;

      CREATE TABLE IF NOT EXISTS pdq_blocklist (
        pdq_hash_256 TEXT PRIMARY KEY,
        source_feed TEXT NOT NULL,
        added_utc TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS dossier_signatures (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES cases(id),
        generated_utc TEXT NOT NULL,
        document_sha256 TEXT NOT NULL,
        ed25519_signature TEXT NOT NULL,
        public_key_fp TEXT NOT NULL,
        audit_record_ids_json TEXT NOT NULL,
        file_name TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS watchlist_rules (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
        indicator_type TEXT NOT NULL,
        indicator_value TEXT NOT NULL,
        label TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'PAUSED')),
        created_utc TEXT NOT NULL,
        last_swept_utc TEXT,
        hit_count INTEGER NOT NULL DEFAULT 0
      );

      CREATE INDEX IF NOT EXISTS idx_watchlist_case ON watchlist_rules(case_id);
    `);

    // Ensure Meta PDQ test blocklist hashes exist for RAM-only firewall verification
    const insertBlock = this.db.prepare(`
      INSERT OR IGNORE INTO pdq_blocklist (pdq_hash_256, source_feed, added_utc)
      VALUES (?, ?, ?)
    `);
    const nowUtc = new Date().toISOString();
    for (const hash of SYNTHETIC_PDQ_BLOCKLIST) {
      insertBlock.run(hash, 'Meta ThreatExchange Synthetic Test Vector', nowUtc);
    }
  }

  public bootstrapOfflineArchiveIfEmpty(): number {
    const countRow = this.db.prepare('SELECT COUNT(*) AS cnt FROM cases').get() as { cnt: number };
    if (countRow.cnt > 0) return 0;

    let inserted = 0;
    for (const item of INITIAL_OFFLINE_ARCHIVE_CASES) {
      this.insertCase(item);
      inserted += 1;
    }
    return inserted;
  }

  public insertCase(c: ForensicCase): void {
    const insertCaseStmt = this.db.prepare(`
      INSERT INTO cases (
        id, code, title, classification, summary, dataset_origin, created_utc,
        primary_alias, migrated_aliases_json, signal_scores_json, stylometry_pair_json,
        crypto_sample_json, circadian_hours_json, logistics_reviews_json,
        opsec_pair_json, prnu_seed_a, prnu_seed_b
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    insertCaseStmt.run(
      c.id,
      c.code,
      c.title,
      c.classification,
      c.summary,
      c.datasetOrigin,
      c.createdUtc,
      c.primaryAlias,
      JSON.stringify(c.migratedAliases),
      JSON.stringify(c.signalScores),
      JSON.stringify(c.stylometryPair),
      JSON.stringify(c.cryptoSample),
      JSON.stringify(c.circadianHoursUtc),
      JSON.stringify(c.logisticsReviews),
      JSON.stringify(c.opsecPair),
      c.prnuSeedA,
      c.prnuSeedB
    );

    for (const node of c.nodes) {
      this.insertGraphNode(c.id, node);
    }
    for (const edge of c.edges) {
      this.insertGraphEdge(c.id, edge);
    }
    for (const audit of c.auditLog) {
      this.insertAuditRecord(c.id, audit);
    }
  }

  public insertGraphNode(caseId: string, node: ForensicNode): void {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO graph_nodes
          (id, case_id, label, type, platform, first_seen_utc, last_seen_utc, source_sha256, metadata_json)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        node.id,
        caseId,
        node.label,
        node.type,
        node.platform,
        node.firstSeenUtc,
        node.lastSeenUtc,
        node.sourceSha256,
        JSON.stringify(node.metadata)
      );
  }

  public insertGraphEdge(caseId: string, edge: ForensicEdge): void {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO graph_edges
          (id, case_id, source, target, relation, signal, sub_score, source_sha256, utc_timestamp, explanation, multi_hop)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        edge.id,
        caseId,
        edge.source,
        edge.target,
        edge.relation,
        edge.signal,
        edge.subScore,
        edge.sourceSha256,
        edge.utcTimestamp,
        edge.explanation,
        edge.multiHop ? 1 : 0
      );
  }

  public insertAuditRecord(caseId: string, rec: CustodyAuditRecord): void {
    this.db
      .prepare(
        `INSERT INTO audit_ledger
          (id, case_id, utc_timestamp, source_channel, artifact_type, nats_topic, summary,
           sha256_digest, pdq_hash_256, disposition, bytes_written_disk, linked_entity_id, raw_canonical_payload)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        rec.id,
        caseId,
        rec.utcTimestamp,
        rec.sourceChannel,
        rec.artifactType,
        rec.natsTopic,
        rec.summary,
        rec.sha256Digest,
        rec.pdqHash256 ?? null,
        rec.disposition,
        rec.bytesWrittenToDisk,
        rec.linkedEntityId ?? null,
        rec.rawCanonicalPayload
      );
  }

  public getAllCases(): ForensicCase[] {
    const rows = this.db.prepare('SELECT * FROM cases ORDER BY created_utc DESC').all() as Array<Record<string, unknown>>;
    return rows.map((row) => this.hydrateCase(row));
  }

  public getCaseById(caseId: string): ForensicCase | null {
    const row = this.db.prepare('SELECT * FROM cases WHERE id = ?').get(caseId) as Record<string, unknown> | undefined;
    if (!row) return null;
    return this.hydrateCase(row);
  }

  public updateCaseSignalScores(caseId: string, scores: SignalScores): ForensicCase | null {
    const exists = this.db.prepare('SELECT id FROM cases WHERE id = ?').get(caseId);
    if (!exists) return null;
    this.db
      .prepare('UPDATE cases SET signal_scores_json = ? WHERE id = ?')
      .run(JSON.stringify(scores), caseId);
    return this.getCaseById(caseId);
  }

  public getAuditRecords(caseId?: string): CustodyAuditRecord[] {
    const rows = caseId
      ? (this.db
          .prepare('SELECT * FROM audit_ledger WHERE case_id = ? ORDER BY utc_timestamp DESC, rowid DESC')
          .all(caseId) as Array<Record<string, unknown>>)
      : (this.db
          .prepare('SELECT * FROM audit_ledger ORDER BY utc_timestamp DESC, rowid DESC')
          .all() as Array<Record<string, unknown>>);

    return rows.map((r) => ({
      id: String(r.id),
      utcTimestamp: String(r.utc_timestamp),
      sourceChannel: String(r.source_channel),
      artifactType: r.artifact_type as CustodyAuditRecord['artifactType'],
      natsTopic: r.nats_topic as CustodyAuditRecord['natsTopic'],
      summary: String(r.summary),
      sha256Digest: String(r.sha256_digest),
      pdqHash256: r.pdq_hash_256 ? String(r.pdq_hash_256) : undefined,
      disposition: r.disposition as CustodyAuditRecord['disposition'],
      bytesWrittenToDisk: Number(r.bytes_written_disk),
      linkedEntityId: r.linked_entity_id ? String(r.linked_entity_id) : undefined,
      rawCanonicalPayload: String(r.raw_canonical_payload),
    }));
  }

  public verifyAuditLedgerIntegrity(caseId?: string): {
    totalRecords: number;
    validRecords: number;
    invalidRecordIds: string[];
    immutabilityTriggersActive: boolean;
    verifiedUtc: string;
  } {
    const records = this.getAuditRecords(caseId);
    let validRecords = 0;
    const invalidRecordIds: string[] = [];

    for (const r of records) {
      const recomputed = sha256Hex(`${r.utcTimestamp}|${r.sourceChannel}|${r.rawCanonicalPayload}`);
      if (recomputed === r.sha256Digest) {
        validRecords += 1;
      } else {
        invalidRecordIds.push(r.id);
      }
    }

    const triggers = this.db
      .prepare(
        `SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'audit_ledger'
         AND name IN ('trg_audit_ledger_no_update', 'trg_audit_ledger_no_delete')`
      )
      .all() as Array<{ name: string }>;

    return {
      totalRecords: records.length,
      validRecords,
      invalidRecordIds,
      immutabilityTriggersActive: triggers.length === 2,
      verifiedUtc: new Date().toISOString(),
    };
  }

  public getPdqBlocklist(): string[] {
    const rows = this.db.prepare('SELECT pdq_hash_256 FROM pdq_blocklist').all() as Array<{ pdq_hash_256: string }>;
    return rows.map((r) => r.pdq_hash_256);
  }

  public getWatchlistRules(caseId: string): WatchlistRule[] {
    const rows = this.db
      .prepare('SELECT * FROM watchlist_rules WHERE case_id = ? ORDER BY created_utc DESC')
      .all(caseId) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      caseId: String(r.case_id),
      indicatorType: r.indicator_type as WatchlistRule['indicatorType'],
      indicatorValue: String(r.indicator_value),
      label: String(r.label),
      status: r.status as WatchlistRule['status'],
      createdUtc: String(r.created_utc),
      lastSweptUtc: r.last_swept_utc ? String(r.last_swept_utc) : undefined,
      hitCount: Number(r.hit_count),
    }));
  }

  public insertWatchlistRule(rule: WatchlistRule): void {
    this.db
      .prepare(
        `INSERT INTO watchlist_rules
          (id, case_id, indicator_type, indicator_value, label, status, created_utc, last_swept_utc, hit_count)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        rule.id,
        rule.caseId,
        rule.indicatorType,
        rule.indicatorValue,
        rule.label,
        rule.status,
        rule.createdUtc,
        rule.lastSweptUtc ?? null,
        rule.hitCount
      );
  }

  public updateWatchlistRuleSweep(ruleId: string, sweptUtc: string, hitCount: number): void {
    this.db
      .prepare('UPDATE watchlist_rules SET last_swept_utc = ?, hit_count = ? WHERE id = ?')
      .run(sweptUtc, hitCount, ruleId);
  }

  public deleteWatchlistRule(caseId: string, ruleId: string): boolean {
    const res = this.db
      .prepare('DELETE FROM watchlist_rules WHERE id = ? AND case_id = ?')
      .run(ruleId, caseId);
    return Number(res.changes) > 0;
  }

  public insertDossierSignature(row: DossierSignatureRow): void {
    this.db
      .prepare(
        `INSERT INTO dossier_signatures
          (id, case_id, generated_utc, document_sha256, ed25519_signature, public_key_fp, audit_record_ids_json, file_name)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        row.id,
        row.caseId,
        row.generatedUtc,
        row.documentSha256,
        row.ed25519Signature,
        row.publicKeyFingerprint,
        JSON.stringify(row.auditRecordIds),
        row.fileName
      );
  }

  public getDossierSignatures(caseId: string): DossierSignatureRow[] {
    const rows = this.db
      .prepare('SELECT * FROM dossier_signatures WHERE case_id = ? ORDER BY generated_utc DESC LIMIT 20')
      .all(caseId) as Array<Record<string, unknown>>;

    return rows.map((r) => ({
      id: String(r.id),
      caseId: String(r.case_id),
      generatedUtc: String(r.generated_utc),
      documentSha256: String(r.document_sha256),
      ed25519Signature: String(r.ed25519_signature),
      publicKeyFingerprint: String(r.public_key_fp),
      auditRecordIds: JSON.parse(String(r.audit_record_ids_json)),
      fileName: String(r.file_name),
    }));
  }

  public healthCheck(): { ok: boolean; casesCount: number; auditCount: number; triggersActive: boolean } {
    const casesCount = (this.db.prepare('SELECT COUNT(*) AS cnt FROM cases').get() as { cnt: number }).cnt;
    const auditCount = (this.db.prepare('SELECT COUNT(*) AS cnt FROM audit_ledger').get() as { cnt: number }).cnt;
    const triggers = this.db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'audit_ledger'`
      )
      .get() as { cnt: number };
    return {
      ok: true,
      casesCount,
      auditCount,
      triggersActive: triggers.cnt >= 2,
    };
  }

  public close(): void {
    this.db.close();
  }

  private hydrateCase(row: Record<string, unknown>): ForensicCase {
    const caseId = String(row.id);
    const nodeRows = this.db
      .prepare('SELECT * FROM graph_nodes WHERE case_id = ? ORDER BY rowid ASC')
      .all(caseId) as Array<Record<string, unknown>>;
    const edgeRows = this.db
      .prepare('SELECT * FROM graph_edges WHERE case_id = ? ORDER BY rowid ASC')
      .all(caseId) as Array<Record<string, unknown>>;
    const auditLog = this.getAuditRecords(caseId);

    const nodes: ForensicNode[] = nodeRows.map((n) => ({
      id: String(n.id),
      label: String(n.label),
      type: n.type as ForensicNode['type'],
      platform: String(n.platform),
      firstSeenUtc: String(n.first_seen_utc),
      lastSeenUtc: String(n.last_seen_utc),
      sourceSha256: String(n.source_sha256),
      metadata: JSON.parse(String(n.metadata_json)),
    }));

    const edges: ForensicEdge[] = edgeRows.map((e) => ({
      id: String(e.id),
      source: String(e.source),
      target: String(e.target),
      relation: String(e.relation),
      signal: e.signal as ForensicEdge['signal'],
      subScore: Number(e.sub_score),
      sourceSha256: String(e.source_sha256),
      utcTimestamp: String(e.utc_timestamp),
      explanation: String(e.explanation),
      multiHop: Number(e.multi_hop) === 1 ? true : undefined,
    }));

    return {
      id: caseId,
      code: String(row.code),
      title: String(row.title),
      classification: String(row.classification),
      summary: String(row.summary),
      datasetOrigin: String(row.dataset_origin),
      createdUtc: String(row.created_utc),
      primaryAlias: String(row.primary_alias),
      migratedAliases: JSON.parse(String(row.migrated_aliases_json)),
      signalScores: JSON.parse(String(row.signal_scores_json)),
      nodes,
      edges,
      auditLog,
      stylometryPair: JSON.parse(String(row.stylometry_pair_json)),
      cryptoSample: JSON.parse(String(row.crypto_sample_json)),
      circadianHoursUtc: JSON.parse(String(row.circadian_hours_json)),
      logisticsReviews: JSON.parse(String(row.logistics_reviews_json)),
      opsecPair: JSON.parse(String(row.opsec_pair_json)),
      prnuSeedA: Number(row.prnu_seed_a),
      prnuSeedB: Number(row.prnu_seed_b),
    };
  }
}
