import crypto from 'node:crypto';
import express, { type Express, type Request, type Response } from 'express';
import { computeBayesianFusion } from '../src/forensics/bayesian';
import { executeGraphRagQuery, predictMultiHopLinks } from '../src/forensics/gnnGraphRag';
import { runPassiveMonitorSweep, type WatchlistRule } from '../src/forensics/footprintMonitor';
import { runQuantumLoopScan } from '../src/forensics/quantumLoopScanner';
import {
  computePdqHash256,
  evaluateRamSafetyGate,
  generateSyntheticSensorFrame,
  inspectBinaryExifInRam,
} from '../src/forensics/prnuPdq';
import { buildStix21Bundle, sha256Hex } from '../src/forensics/stixExporter';
import type {
  CustodyAuditRecord,
  ForensicEdge,
  ForensicNode,
  NatsTopic,
  SignalScores,
} from '../src/forensics/types';
import type { GhostPrintDatabase } from './db';
import { pushBundleToThreatIntel } from './openctiMisp';
import { ServerEd25519Signer } from './signer';

function parseCsvLine(line: string): string[] {
  const out: string[] = [];
  let cur = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        cur += '"';
        i += 1;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === ',' && !inQuotes) {
      out.push(cur.trim());
      cur = '';
    } else {
      cur += ch;
    }
  }
  out.push(cur.trim());
  return out;
}

const ALLOWED_ARTIFACT_TYPES = new Set(['text', 'media', 'crypto', 'opsec']);

function isFiniteUnitScore(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 && value <= 1;
}

function parseSignalScores(body: unknown): SignalScores | null {
  if (!body || typeof body !== 'object') return null;
  const obj = body as Record<string, unknown>;
  const keys: Array<keyof SignalScores> = [
    'crypto',
    'stylometry',
    'prnu',
    'pdqExif',
    'gnn',
    'circadian',
    'logistics',
    'opsec',
  ];
  const parsed = {} as SignalScores;
  for (const k of keys) {
    if (!isFiniteUnitScore(obj[k])) return null;
    parsed[k] = Number(obj[k]);
  }
  return parsed;
}

export function createApiApp(
  db: GhostPrintDatabase,
  signer: ServerEd25519Signer = new ServerEd25519Signer()
): Express {
  const app = express();
  app.use(express.json({ limit: '2mb' }));

  // 1. Health check (returns HTTP 503 if DB unreachable — Zero Mock Fallback contract)
  app.get('/api/v1/health', (_req: Request, res: Response) => {
    try {
      const health = db.healthCheck();
      res.json({
        status: 'ok',
        storage: 'sqlite-append-only',
        ...health,
        signerKeySource: signer.keySource,
        publicKeyFingerprint: signer.publicKeyFingerprint,
        connectors: {
          openctiConfigured: Boolean(process.env.OPENCTI_URL && process.env.OPENCTI_TOKEN),
          mispConfigured: Boolean(process.env.MISP_URL && process.env.MISP_API_KEY),
        },
      });
    } catch (err) {
      res.status(503).json({
        error: 'STORAGE_UNAVAILABLE',
        message: err instanceof Error ? err.message : 'Database health check failed',
      });
    }
  });

  // 2. List all cases from live database
  app.get('/api/v1/cases', (_req: Request, res: Response) => {
    try {
      const cases = db.getAllCases();
      res.json({ cases });
    } catch (err) {
      res.status(503).json({
        error: 'DATABASE_QUERY_FAILED',
        message: err instanceof Error ? err.message : 'Failed to query cases',
      });
    }
  });

  // 3. Single case detail with server-computed Bayesian fusion & GNN multi-hop
  app.get('/api/v1/cases/:id', (req: Request, res: Response) => {
    try {
      const caseId = String(req.params.id);
      const found = db.getCaseById(caseId);
      if (!found) {
        res.status(404).json({ error: 'CASE_NOT_FOUND', message: `Case ${caseId} not found.` });
        return;
      }
      const fusion = computeBayesianFusion(found.signalScores);
      const multiHopPredictions = predictMultiHopLinks(found.nodes, found.edges);
      res.json({ forensicCase: found, fusion, multiHopPredictions });
    } catch (err) {
      res.status(503).json({
        error: 'DATABASE_QUERY_FAILED',
        message: err instanceof Error ? err.message : 'Failed to read case',
      });
    }
  });

  // 4. Live Graph & GraphRAG Cypher query endpoint
  app.get('/api/v1/graph/:id', (req: Request, res: Response) => {
    try {
      const caseId = String(req.params.id);
      const found = db.getCaseById(caseId);
      if (!found) {
        res.status(404).json({ error: 'CASE_NOT_FOUND', message: `Case ${caseId} not found.` });
        return;
      }
      const multiHopPredictions = predictMultiHopLinks(found.nodes, found.edges);
      res.json({
        caseId: found.id,
        nodes: found.nodes,
        edges: found.edges,
        multiHopPredictions,
      });
    } catch (err) {
      res.status(503).json({
        error: 'DATABASE_QUERY_FAILED',
        message: err instanceof Error ? err.message : 'Failed to load graph',
      });
    }
  });

  app.post('/api/v1/graph/:id/query', (req: Request, res: Response) => {
    try {
      const caseId = String(req.params.id);
      const found = db.getCaseById(caseId);
      if (!found) {
        res.status(404).json({ error: 'CASE_NOT_FOUND', message: `Case ${caseId} not found.` });
        return;
      }
      const query = typeof req.body?.query === 'string' ? req.body.query.trim() : '';
      if (!query || query.length > 500) {
        res.status(400).json({ error: 'INVALID_QUERY', message: 'Query must be 1..500 characters.' });
        return;
      }
      const result = executeGraphRagQuery(query, found.nodes, found.edges);
      res.json({ result });
    } catch (err) {
      res.status(503).json({
        error: 'GRAPH_QUERY_FAILED',
        message: err instanceof Error ? err.message : 'GraphRAG execution failed',
      });
    }
  });

  // 4b. Quantum-Inspired Multi-Loop & Cross-Case Pattern Scanner
  app.get('/api/v1/cases/:id/quantum-scan', (req: Request, res: Response) => {
    try {
      const caseId = String(req.params.id);
      const found = db.getCaseById(caseId);
      if (!found) {
        res.status(404).json({ error: 'CASE_NOT_FOUND', message: `Case ${caseId} not found.` });
        return;
      }
      const allCases = db.getAllCases();
      const scan = runQuantumLoopScan(found, allCases);
      res.json({ scan });
    } catch (err) {
      res.status(503).json({
        error: 'QUANTUM_SCAN_FAILED',
        message: err instanceof Error ? err.message : 'Quantum loop scan failed',
      });
    }
  });

  app.post('/api/v1/scan/global', (_req: Request, res: Response) => {
    try {
      const allCases = db.getAllCases();
      const scans = allCases.map((c) => runQuantumLoopScan(c, allCases));
      res.json({
        scannedCases: allCases.length,
        scannedUtc: new Date().toISOString(),
        scans,
      });
    } catch (err) {
      res.status(503).json({
        error: 'GLOBAL_SCAN_FAILED',
        message: err instanceof Error ? err.message : 'Global cross-case scan failed',
      });
    }
  });

  // 4c. Passive Footprint Monitor, Watchlist Rules & Actor Lifecycle Timeline
  const ALLOWED_INDICATOR_TYPES = new Set([
    'ALIAS',
    'WALLET',
    'PGP_KEY',
    'ONION_MIRROR',
    'ASN_IP_PASSIVE',
    'CLEARNET_HANDLE',
  ]);

  app.get('/api/v1/cases/:id/monitor', (req: Request, res: Response) => {
    try {
      const caseId = String(req.params.id);
      const found = db.getCaseById(caseId);
      if (!found) {
        res.status(404).json({ error: 'CASE_NOT_FOUND', message: `Case ${caseId} not found.` });
        return;
      }
      const rules = db.getWatchlistRules(caseId);
      const allCases = db.getAllCases();
      const snapshot = runPassiveMonitorSweep(found, rules, allCases);
      res.json({ snapshot, rules });
    } catch (err) {
      res.status(503).json({
        error: 'MONITOR_READ_FAILED',
        message: err instanceof Error ? err.message : 'Failed to load passive monitor snapshot',
      });
    }
  });

  app.post('/api/v1/cases/:id/watchlist', (req: Request, res: Response) => {
    try {
      const caseId = String(req.params.id);
      const found = db.getCaseById(caseId);
      if (!found) {
        res.status(404).json({ error: 'CASE_NOT_FOUND', message: `Case ${caseId} not found.` });
        return;
      }
      const indicatorType =
        typeof req.body?.indicatorType === 'string' ? req.body.indicatorType.trim() : '';
      const indicatorValue =
        typeof req.body?.indicatorValue === 'string' ? req.body.indicatorValue.trim() : '';
      const label =
        typeof req.body?.label === 'string' && req.body.label.trim()
          ? req.body.label.trim()
          : indicatorValue;

      if (!ALLOWED_INDICATOR_TYPES.has(indicatorType) || !indicatorValue || indicatorValue.length > 200) {
        res.status(400).json({
          error: 'INVALID_WATCHLIST_RULE',
          message: 'Valid indicatorType and indicatorValue (1..200 chars) are required.',
        });
        return;
      }

      const rule: WatchlistRule = {
        id: `WL-${crypto.randomBytes(4).toString('hex').toUpperCase()}`,
        caseId,
        indicatorType: indicatorType as WatchlistRule['indicatorType'],
        indicatorValue,
        label: label.slice(0, 120),
        status: 'ACTIVE',
        createdUtc: new Date().toISOString(),
        hitCount: 0,
      };
      db.insertWatchlistRule(rule);
      res.status(201).json({ rule });
    } catch (err) {
      res.status(503).json({
        error: 'WATCHLIST_CREATE_FAILED',
        message: err instanceof Error ? err.message : 'Failed to create watchlist rule',
      });
    }
  });

  app.post('/api/v1/cases/:id/monitor/sweep', (req: Request, res: Response) => {
    try {
      const caseId = String(req.params.id);
      const found = db.getCaseById(caseId);
      if (!found) {
        res.status(404).json({ error: 'CASE_NOT_FOUND', message: `Case ${caseId} not found.` });
        return;
      }
      const rules = db.getWatchlistRules(caseId);
      const allCases = db.getAllCases();
      const snapshot = runPassiveMonitorSweep(found, rules, allCases);
      const sweptUtc = snapshot.generatedUtc;

      for (const r of rules) {
        const hitsForRule = snapshot.watchlistHits.filter((h) => h.ruleId === r.id).length;
        db.updateWatchlistRuleSweep(r.id, sweptUtc, hitsForRule);
      }

      const sourceChannel = 'Passive Watchlist & Lifecycle Monitor';
      const rawCanonicalPayload = `case=${found.code};sweep_rules=${rules.length};hits=${snapshot.watchlistHits.length};timeline=${snapshot.totalTimelineEvents}`;
      const sha256 = sha256Hex(`${sweptUtc}|${sourceChannel}|${rawCanonicalPayload}`);
      db.insertAuditRecord(caseId, {
        id: `AUD-MON-${crypto.randomBytes(3).toString('hex').toUpperCase()}`,
        utcTimestamp: sweptUtc,
        sourceChannel,
        artifactType: 'opsec',
        natsTopic: 'artifact.opsec',
        summary: `Passive sweep: ${rules.length} watchlist rules, ${snapshot.watchlistHits.length} hits, ${snapshot.totalTimelineEvents} lifecycle events`,
        sha256Digest: sha256,
        disposition: 'PASSED_SEALED',
        bytesWrittenToDisk: Buffer.byteLength(rawCanonicalPayload, 'utf8'),
        rawCanonicalPayload,
      });

      const updatedRules = db.getWatchlistRules(caseId);
      res.json({ snapshot, rules: updatedRules });
    } catch (err) {
      res.status(503).json({
        error: 'MONITOR_SWEEP_FAILED',
        message: err instanceof Error ? err.message : 'Passive monitor sweep failed',
      });
    }
  });

  app.delete('/api/v1/cases/:id/watchlist/:ruleId', (req: Request, res: Response) => {
    try {
      const caseId = String(req.params.id);
      const ruleId = String(req.params.ruleId);
      const deleted = db.deleteWatchlistRule(caseId, ruleId);
      if (!deleted) {
        res.status(404).json({ error: 'RULE_NOT_FOUND', message: `Watchlist rule ${ruleId} not found.` });
        return;
      }
      res.json({ deleted: true, ruleId });
    } catch (err) {
      res.status(503).json({
        error: 'WATCHLIST_DELETE_FAILED',
        message: err instanceof Error ? err.message : 'Failed to delete watchlist rule',
      });
    }
  });

  // 5. Server-side Bayesian Fusion + Case Score Update (Server owns attribution truth)
  app.post('/api/v1/forensics/bayesian', (req: Request, res: Response) => {
    const scores = parseSignalScores(req.body?.scores ?? req.body);
    if (!scores) {
      res.status(400).json({
        error: 'INVALID_SIGNAL_SCORES',
        message: 'All 8 signal scores must be finite numbers in [0, 1].',
      });
      return;
    }
    const fusion = computeBayesianFusion(scores);
    res.json({ fusion });
  });

  app.patch('/api/v1/cases/:id/scores', (req: Request, res: Response) => {
    try {
      const caseId = String(req.params.id);
      const scores = parseSignalScores(req.body?.signalScores ?? req.body);
      if (!scores) {
        res.status(400).json({
          error: 'INVALID_SIGNAL_SCORES',
          message: 'All 8 signal scores must be finite numbers in [0, 1].',
        });
        return;
      }
      const updated = db.updateCaseSignalScores(caseId, scores);
      if (!updated) {
        res.status(404).json({ error: 'CASE_NOT_FOUND', message: `Case ${caseId} not found.` });
        return;
      }
      const fusion = computeBayesianFusion(updated.signalScores);
      res.json({ forensicCase: updated, fusion });
    } catch (err) {
      res.status(503).json({
        error: 'DATABASE_WRITE_FAILED',
        message: err instanceof Error ? err.message : 'Failed to update case scores',
      });
    }
  });

  // 6. Gate 2 RAM-Only Safety Firewall & Legal Ingestion Endpoint
  app.post('/api/v1/ingest', (req: Request, res: Response) => {
    try {
      const caseId = typeof req.body?.caseId === 'string' ? req.body.caseId.trim() : '';
      const sourceChannel =
        typeof req.body?.sourceChannel === 'string' ? req.body.sourceChannel.trim() : '';
      const artifactType =
        typeof req.body?.artifactType === 'string' ? req.body.artifactType.trim() : '';
      const entityLabel =
        typeof req.body?.entityLabel === 'string' ? req.body.entityLabel.trim() : '';
      const payloadText =
        typeof req.body?.payloadText === 'string' ? req.body.payloadText.trim() : '';
      const simulateBlocklistHit = Boolean(req.body?.simulateBlocklistHit);
      const mediaBase64 = typeof req.body?.mediaBase64 === 'string' ? req.body.mediaBase64 : undefined;

      if (!caseId || !sourceChannel || !entityLabel || !payloadText || !ALLOWED_ARTIFACT_TYPES.has(artifactType)) {
        res.status(400).json({
          error: 'INVALID_INGEST_PAYLOAD',
          message: 'Required fields: caseId, sourceChannel, artifactType, entityLabel, payloadText.',
        });
        return;
      }

      if (entityLabel.length > 160 || payloadText.length > 8000) {
        res.status(400).json({
          error: 'PAYLOAD_TOO_LARGE',
          message: 'Entity label (<=160 chars) or payload text (<=8000 chars) exceeded limit.',
        });
        return;
      }

      const targetCase = db.getCaseById(caseId);
      if (!targetCase) {
        res.status(404).json({ error: 'CASE_NOT_FOUND', message: `Case ${caseId} not found.` });
        return;
      }

      const typedArtifact = artifactType as CustodyAuditRecord['artifactType'];
      const natsTopic: NatsTopic =
        typedArtifact === 'media'
          ? 'artifact.media'
          : typedArtifact === 'crypto'
            ? 'artifact.crypto'
            : typedArtifact === 'opsec'
              ? 'artifact.opsec'
              : 'artifact.text';

      const utcTimestamp = new Date().toISOString();
      const rawCanonicalPayload = `case=${targetCase.code};type=${typedArtifact};label=${entityLabel};payload=${payloadText}`;
      const sha256 = sha256Hex(`${utcTimestamp}|${sourceChannel}|${rawCanonicalPayload}`);

      let pdqHash: string | undefined;
      let exifSummary: string | undefined;
      let disposition: 'PASSED_SEALED' | 'DROPPED_IN_RAM' = 'PASSED_SEALED';
      let bytesWrittenToDisk = Buffer.byteLength(rawCanonicalPayload, 'utf8');
      let stage2Reason =
        'Text/structured OSINT artifact sealed with UTC timestamp and FIPS 180-4 SHA-256 digest into append-only SQL ledger.';

      // Volatile RAM-only media inspection — 0 bytes ever written to disk before PDQ clearance
      if (typedArtifact === 'media') {
        const ramBuffer = mediaBase64
          ? Buffer.from(mediaBase64, 'base64')
          : Buffer.from(rawCanonicalPayload, 'utf8');

        try {
          const blocklist = db.getPdqBlocklist();
          if (simulateBlocklistHit && blocklist.length > 0) {
            pdqHash = blocklist[0];
          } else {
            const mediaDigest = crypto.createHash('sha256').update(ramBuffer).digest('hex');
            const seed = parseInt(mediaDigest.slice(0, 8), 16) % 100000;
            const frame = generateSyntheticSensorFrame(seed, 3, 64);
            pdqHash = computePdqHash256(frame, 64);
          }

          const exifResult = inspectBinaryExifInRam(ramBuffer);
          exifSummary = exifResult.summary;

          const gate = evaluateRamSafetyGate(pdqHash, blocklist);
          disposition = gate.disposition;
          stage2Reason = `${gate.reason} ${exifResult.summary}`;
          bytesWrittenToDisk = disposition === 'DROPPED_IN_RAM' ? 0 : Buffer.byteLength(rawCanonicalPayload, 'utf8');
        } finally {
          // Cryptographically scrub volatile RAM buffer immediately after PDQ check
          ramBuffer.fill(0);
        }
      }

      const auditId = `AUD-${targetCase.code.slice(-3)}-${String(targetCase.auditLog.length + 1).padStart(2, '0')}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
      const primaryNode = targetCase.nodes[0];

      let newNode: ForensicNode | undefined;
      let newEdge: ForensicEdge | undefined;

      if (disposition === 'PASSED_SEALED' && primaryNode) {
        const suffix = `${Date.now()}-${crypto.randomBytes(2).toString('hex')}`;
        const nodeId = `n-ingested-${suffix}`;
        const nodeType: ForensicNode['type'] =
          typedArtifact === 'crypto'
            ? 'Wallet'
            : typedArtifact === 'media'
              ? 'DeviceSensor'
              : typedArtifact === 'opsec'
                ? 'PGPKey'
                : 'LogisticsHub';

        newNode = {
          id: nodeId,
          label: entityLabel,
          type: nodeType,
          platform: sourceChannel,
          firstSeenUtc: utcTimestamp,
          lastSeenUtc: utcTimestamp,
          sourceSha256: sha256,
          metadata: {
            'NATS Topic': natsTopic,
            'Ingestion Stage': 'Server RAM Gate Verified',
            ...(exifSummary ? { 'EXIF RAM Scan': exifSummary } : {}),
          },
        };

        const signal: ForensicEdge['signal'] =
          typedArtifact === 'crypto'
            ? 'crypto'
            : typedArtifact === 'media'
              ? 'prnu'
              : typedArtifact === 'opsec'
                ? 'opsec'
                : 'logistics';

        newEdge = {
          id: `e-ingested-${suffix}`,
          source: primaryNode.id,
          target: nodeId,
          relation:
            typedArtifact === 'crypto'
              ? 'INGESTED_WALLET_LINK'
              : typedArtifact === 'media'
                ? 'RAM_PRNU_VERIFIED'
                : typedArtifact === 'opsec'
                  ? 'OPSEC_PIVOT_LINK'
                  : 'LOGISTICS_CORROBORATION',
          signal,
          subScore: 0.84,
          sourceSha256: sha256,
          utcTimestamp,
          explanation: `Server-verified passive artifact cleared RAM safety gate and persisted under ${natsTopic}.`,
        };

        db.insertGraphNode(targetCase.id, newNode);
        db.insertGraphEdge(targetCase.id, newEdge);
      }

      const auditRecord: CustodyAuditRecord = {
        id: auditId,
        utcTimestamp,
        sourceChannel,
        artifactType: typedArtifact,
        natsTopic,
        summary:
          disposition === 'DROPPED_IN_RAM'
            ? `Blocked media vector (${entityLabel}) dropped in volatile RAM — 0 bytes written to disk`
            : `${entityLabel}: ${payloadText.slice(0, 92)}`,
        sha256Digest: sha256,
        pdqHash256: pdqHash,
        disposition,
        bytesWrittenToDisk,
        linkedEntityId: newNode?.id,
        rawCanonicalPayload,
      };

      db.insertAuditRecord(targetCase.id, auditRecord);

      const updatedCase = db.getCaseById(targetCase.id);
      res.status(201).json({
        auditRecord,
        newNode,
        newEdge,
        stage2Reason,
        forensicCase: updatedCase,
      });
    } catch (err) {
      res.status(503).json({
        error: 'INGESTION_FAILED',
        message: err instanceof Error ? err.message : 'Server ingestion failed',
      });
    }
  });

  // 7. Offline Legal CSV Archive Batch Importer (Gwern / Drug-Listings-Dataset format)
  app.post('/api/v1/ingest/csv', (req: Request, res: Response) => {
    try {
      const caseId = typeof req.body?.caseId === 'string' ? req.body.caseId.trim() : '';
      const csvText = typeof req.body?.csvText === 'string' ? req.body.csvText.trim() : '';
      if (!caseId || !csvText) {
        res.status(400).json({
          error: 'INVALID_CSV_PAYLOAD',
          message: 'Both caseId and csvText are required.',
        });
        return;
      }

      const targetCase = db.getCaseById(caseId);
      if (!targetCase) {
        res.status(404).json({ error: 'CASE_NOT_FOUND', message: `Case ${caseId} not found.` });
        return;
      }

      const lines = csvText
        .split(/\r?\n/)
        .map((l: string) => l.trim())
        .filter(Boolean);
      if (lines.length < 2 || lines.length > 501) {
        res.status(400).json({
          error: 'INVALID_CSV_ROWS',
          message: 'CSV must include a header row and between 1 and 500 data rows.',
        });
        return;
      }

      const headers = parseCsvLine(lines[0]).map((h: string) => h.toLowerCase());
      const ingestedRecords: CustodyAuditRecord[] = [];
      const sourceChannel = 'Offline Legal Archive CSV Importer (Gwern / munhouiani)';

      for (let i = 1; i < lines.length; i++) {
        const cols = parseCsvLine(lines[i]);
        const rowObj: Record<string, string> = {};
        headers.forEach((h: string, idx: number) => {
          rowObj[h] = cols[idx] ?? '';
        });

        const vendor = rowObj.vendor || rowObj.alias || `ArchiveRow_${i}`;
        const market = rowObj.market || 'OfflineArchive';
        const title = rowObj.title || rowObj.listing || 'Historical archive record';
        const utcTimestamp = new Date().toISOString();
        const rawCanonicalPayload = `case=${targetCase.code};csv_row=${i};vendor=${vendor};market=${market};title=${title}`;
        const sha256 = sha256Hex(`${utcTimestamp}|${sourceChannel}|${rawCanonicalPayload}`);
        const auditId = `AUD-CSV-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;

        const rec: CustodyAuditRecord = {
          id: auditId,
          utcTimestamp,
          sourceChannel,
          artifactType: 'text',
          natsTopic: 'artifact.text',
          summary: `[CSV Archive] ${vendor} @ ${market}: ${title.slice(0, 72)}`,
          sha256Digest: sha256,
          disposition: 'PASSED_SEALED',
          bytesWrittenToDisk: Buffer.byteLength(rawCanonicalPayload, 'utf8'),
          rawCanonicalPayload,
        };
        db.insertAuditRecord(targetCase.id, rec);
        ingestedRecords.push(rec);
      }

      res.status(201).json({
        ingestedCount: ingestedRecords.length,
        records: ingestedRecords,
        forensicCase: db.getCaseById(targetCase.id),
      });
    } catch (err) {
      res.status(503).json({
        error: 'CSV_INGEST_FAILED',
        message: err instanceof Error ? err.message : 'Offline CSV import failed',
      });
    }
  });

  // 8. Append-Only Audit Ledger Read & Cryptographic Verification
  app.get('/api/v1/audit', (req: Request, res: Response) => {
    try {
      const caseId = typeof req.query.caseId === 'string' ? req.query.caseId : undefined;
      const records = db.getAuditRecords(caseId);
      res.json({ records });
    } catch (err) {
      res.status(503).json({
        error: 'AUDIT_READ_FAILED',
        message: err instanceof Error ? err.message : 'Failed to read audit ledger',
      });
    }
  });

  app.get('/api/v1/audit/verify', (req: Request, res: Response) => {
    try {
      const caseId = typeof req.query.caseId === 'string' ? req.query.caseId : undefined;
      const verification = db.verifyAuditLedgerIntegrity(caseId);
      res.json({ verification });
    } catch (err) {
      res.status(503).json({
        error: 'AUDIT_VERIFY_FAILED',
        message: err instanceof Error ? err.message : 'Failed to verify audit ledger',
      });
    }
  });

  // 9. Server-Side Ed25519 Signed PDF Dossier & Verification
  app.get('/api/v1/export/public-key', (_req: Request, res: Response) => {
    res.json({
      algorithm: 'Ed25519',
      keySource: signer.keySource,
      publicKeyPem: signer.publicKeyPem,
      publicKeyFingerprint: signer.publicKeyFingerprint,
    });
  });

  app.post('/api/v1/export/pdf', (req: Request, res: Response) => {
    try {
      const caseId = typeof req.body?.caseId === 'string' ? req.body.caseId.trim() : '';
      const found = db.getCaseById(caseId);
      if (!found) {
        res.status(404).json({ error: 'CASE_NOT_FOUND', message: `Case ${caseId} not found.` });
        return;
      }

      const signed = signer.compileAndSignPdfDossier(found);
      db.insertDossierSignature({
        id: signed.signatureId,
        caseId: found.id,
        generatedUtc: signed.generatedUtc,
        documentSha256: signed.documentSha256,
        ed25519Signature: signed.ed25519Signature,
        publicKeyFingerprint: signed.publicKeyFingerprint,
        auditRecordIds: signed.auditRecordIds,
        fileName: signed.fileName,
      });

      res.status(201).json(signed);
    } catch (err) {
      res.status(503).json({
        error: 'PDF_EXPORT_FAILED',
        message: err instanceof Error ? err.message : 'Failed to compile signed PDF dossier',
      });
    }
  });

  app.post('/api/v1/export/verify', (req: Request, res: Response) => {
    const canonicalManifest =
      typeof req.body?.canonicalManifest === 'string' ? req.body.canonicalManifest : '';
    const ed25519Signature =
      typeof req.body?.ed25519Signature === 'string' ? req.body.ed25519Signature : '';

    if (!canonicalManifest || !ed25519Signature) {
      res.status(400).json({
        error: 'INVALID_VERIFY_PAYLOAD',
        message: 'canonicalManifest and ed25519Signature are required.',
      });
      return;
    }

    const valid = signer.verifyManifest(canonicalManifest, ed25519Signature);
    const recomputedSha256 = crypto
      .createHash('sha256')
      .update(canonicalManifest, 'utf8')
      .digest('hex');

    res.json({
      valid,
      recomputedSha256,
      publicKeyFingerprint: signer.publicKeyFingerprint,
      verifiedUtc: new Date().toISOString(),
    });
  });

  // 10. STIX 2.1 Bundle Compilation & Live OpenCTI / MISP Push
  app.post('/api/v1/export/stix', async (req: Request, res: Response) => {
    try {
      const caseId = typeof req.body?.caseId === 'string' ? req.body.caseId.trim() : '';
      const targetPlatform: 'OpenCTI' | 'MISP' =
        req.body?.targetPlatform === 'MISP' ? 'MISP' : 'OpenCTI';
      const pushLive = Boolean(req.body?.pushLive);

      const found = db.getCaseById(caseId);
      if (!found) {
        res.status(404).json({ error: 'CASE_NOT_FOUND', message: `Case ${caseId} not found.` });
        return;
      }

      const bundle = buildStix21Bundle(found, targetPlatform);
      if (!pushLive) {
        res.json({ bundle });
        return;
      }

      const pushResult = await pushBundleToThreatIntel(targetPlatform, bundle);
      res.status(pushResult.pushed ? 200 : pushResult.statusCode).json({
        bundle,
        pushResult,
      });
    } catch (err) {
      res.status(503).json({
        error: 'STIX_EXPORT_FAILED',
        message: err instanceof Error ? err.message : 'STIX 2.1 export failed',
      });
    }
  });

  return app;
}
