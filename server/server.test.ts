import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import { createApiApp } from './app';
import { GhostPrintDatabase } from './db';
import { ServerEd25519Signer } from './signer';

async function startTestServer() {
  const db = new GhostPrintDatabase(':memory:');
  db.bootstrapOfflineArchiveIfEmpty();
  const signer = new ServerEd25519Signer();
  const app = createApiApp(db, signer);

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  assert(address && typeof address === 'object');
  const baseUrl = `http://127.0.0.1:${address.port}`;

  return {
    db,
    signer,
    baseUrl,
    close: async () => {
      await new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve()))
      );
      db.close();
    },
  };
}

test('Gate 1: audit_ledger SQL triggers strictly forbid UPDATE and DELETE', async () => {
  const db = new GhostPrintDatabase(':memory:');
  db.bootstrapOfflineArchiveIfEmpty();

  assert.throws(
    () => {
      db.db.exec('DELETE FROM audit_ledger;');
    },
    /IMMUTABILITY_VIOLATION/,
    'DELETE FROM audit_ledger must fail via BEFORE DELETE trigger'
  );

  assert.throws(
    () => {
      db.db.exec("UPDATE audit_ledger SET summary = 'tampered' WHERE id = 'AUD-041-01';");
    },
    /IMMUTABILITY_VIOLATION/,
    'UPDATE audit_ledger must fail via BEFORE UPDATE trigger'
  );

  db.close();
});

test('Gate 2: RAM-only PDQ blocklist hit writes 0 bytes to disk and adds no graph entity', async () => {
  const ctx = await startTestServer();
  try {
    const beforeRes = await fetch(`${ctx.baseUrl}/api/v1/cases/case-vespera-kestrel`);
    const beforeData = (await beforeRes.json()) as { forensicCase: { nodes: unknown[] } };
    const beforeNodes = beforeData.forensicCase.nodes.length;

    const ingestRes = await fetch(`${ctx.baseUrl}/api/v1/ingest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        caseId: 'case-vespera-kestrel',
        sourceChannel: 'Public Telegram Channel (Telethon Collector)',
        artifactType: 'media',
        entityLabel: 'Blocked Test Vector',
        payloadText: 'Synthetic blocklist test image',
        simulateBlocklistHit: true,
      }),
    });

    assert.equal(ingestRes.status, 201);
    const body = (await ingestRes.json()) as {
      auditRecord: { disposition: string; bytesWrittenToDisk: number };
      newNode?: unknown;
      forensicCase: { nodes: unknown[] };
    };

    assert.equal(body.auditRecord.disposition, 'DROPPED_IN_RAM');
    assert.equal(body.auditRecord.bytesWrittenToDisk, 0);
    assert.equal(body.newNode, undefined);
    assert.equal(body.forensicCase.nodes.length, beforeNodes);
  } finally {
    await ctx.close();
  }
});

test('Gate 2: Offline CSV batch import seals SHA-256 rows into append-only audit_ledger', async () => {
  const ctx = await startTestServer();
  try {
    const csvText = [
      'vendor,market,title',
      'NordicCraft_Evo,Evolution,Tracked EU Mylar Dispatch',
      'Kestrel_EU,BetaBazaar,PostNL Priority Catalog',
    ].join('\n');

    const res = await fetch(`${ctx.baseUrl}/api/v1/ingest/csv`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ caseId: 'case-gwern-benchmark', csvText }),
    });

    assert.equal(res.status, 201);
    const body = (await res.json()) as { ingestedCount: number };
    assert.equal(body.ingestedCount, 2);

    const verifyRes = await fetch(`${ctx.baseUrl}/api/v1/audit/verify?caseId=case-gwern-benchmark`);
    const verifyBody = (await verifyRes.json()) as {
      verification: {
        totalRecords: number;
        validRecords: number;
        immutabilityTriggersActive: boolean;
      };
    };
    assert.equal(verifyBody.verification.totalRecords, verifyBody.verification.validRecords);
    assert.equal(verifyBody.verification.immutabilityTriggersActive, true);
  } finally {
    await ctx.close();
  }
});

test('Gate 4: Server Bayesian endpoint enforces hard <= 48% cap on single-signal overlap', async () => {
  const ctx = await startTestServer();
  try {
    const res = await fetch(`${ctx.baseUrl}/api/v1/forensics/bayesian`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        scores: {
          crypto: 0.99,
          stylometry: 0.0,
          prnu: 0.0,
          pdqExif: 0.0,
          gnn: 0.0,
          circadian: 0.0,
          logistics: 0.0,
          opsec: 0.0,
        },
      }),
    });

    assert.equal(res.status, 200);
    const body = (await res.json()) as {
      fusion: { corroborationStatus: string; bayesianPosterior: number };
    };
    assert.equal(body.fusion.corroborationStatus, 'SINGLE_SIGNAL_CAPPED');
    assert.ok(body.fusion.bayesianPosterior <= 48.0);
  } finally {
    await ctx.close();
  }
});

test('Gate 5: Server-side Ed25519 PDF signing validates intact manifest and rejects tampering', async () => {
  const ctx = await startTestServer();
  try {
    const exportRes = await fetch(`${ctx.baseUrl}/api/v1/export/pdf`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ caseId: 'case-vespera-kestrel' }),
    });

    assert.equal(exportRes.status, 201);
    const signed = (await exportRes.json()) as {
      canonicalManifest: string;
      ed25519Signature: string;
      pdfBase64: string;
      documentSha256: string;
    };

    assert.equal(signed.ed25519Signature.length, 128);
    assert.equal(signed.documentSha256.length, 64);
    assert.ok(Buffer.from(signed.pdfBase64, 'base64').toString('ascii', 0, 4) === '%PDF');

    // Verify intact manifest
    const validRes = await fetch(`${ctx.baseUrl}/api/v1/export/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        canonicalManifest: signed.canonicalManifest,
        ed25519Signature: signed.ed25519Signature,
      }),
    });
    const validBody = (await validRes.json()) as { valid: boolean };
    assert.equal(validBody.valid, true);

    // Verify tampered manifest fails Ed25519 verification
    const tamperedRes = await fetch(`${ctx.baseUrl}/api/v1/export/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        canonicalManifest: signed.canonicalManifest + ' ',
        ed25519Signature: signed.ed25519Signature,
      }),
    });
    const tamperedBody = (await tamperedRes.json()) as { valid: boolean };
    assert.equal(tamperedBody.valid, false);
  } finally {
    await ctx.close();
  }
});

test('Zero-Mock Contract: Missing case returns HTTP 404 and unconfigured OpenCTI returns HTTP 503', async () => {
  const ctx = await startTestServer();
  try {
    const missingRes = await fetch(`${ctx.baseUrl}/api/v1/cases/does-not-exist`);
    assert.equal(missingRes.status, 404);

    const pushRes = await fetch(`${ctx.baseUrl}/api/v1/export/stix`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        caseId: 'case-vespera-kestrel',
        targetPlatform: 'OpenCTI',
        pushLive: true,
      }),
    });
    assert.equal(pushRes.status, 503);
  } finally {
    await ctx.close();
  }
});

test('Quantum Loop Scanner API, Global Sweep, and Quoted CSV Ingestion work end-to-end', async () => {
  const ctx = await startTestServer();
  try {
    const scanRes = await fetch(`${ctx.baseUrl}/api/v1/cases/case-vespera-kestrel/quantum-scan`);
    assert.equal(scanRes.status, 200);
    const scanBody = (await scanRes.json()) as {
      scan: {
        caseId: string;
        totalHypothesesEvaluated: number;
        victimRecoveryLeads: Array<{ id: string }>;
        entanglementMatrix: Array<{ couplingScore: number }>;
      };
    };
    assert.equal(scanBody.scan.caseId, 'case-vespera-kestrel');
    assert.ok(scanBody.scan.totalHypothesesEvaluated > 0);
    assert.ok(scanBody.scan.victimRecoveryLeads.length > 0);
    assert.ok(scanBody.scan.entanglementMatrix.length > 0);

    const globalRes = await fetch(`${ctx.baseUrl}/api/v1/scan/global`, { method: 'POST' });
    assert.equal(globalRes.status, 200);
    const globalBody = (await globalRes.json()) as { scannedCases: number; scans: unknown[] };
    assert.ok(globalBody.scannedCases >= 1);
    assert.equal(globalBody.scans.length, globalBody.scannedCases);

    // Verify quoted CSV fields with commas are parsed properly
    const csvRes = await fetch(`${ctx.baseUrl}/api/v1/ingest/csv`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        caseId: 'case-vespera-kestrel',
        csvText: 'vendor,market,title\n"Vendor, Quoted",AlphaMarket,"10g, Double Vac"',
      }),
    });
    assert.equal(csvRes.status, 201);
    const csvBody = (await csvRes.json()) as {
      ingestedCount: number;
      records: Array<{ summary: string }>;
    };
    assert.equal(csvBody.ingestedCount, 1);
    assert.ok(csvBody.records[0].summary.includes('Vendor, Quoted @ AlphaMarket: 10g, Double Vac'));

    // Verify Watchlist CRUD + Passive Monitor Sweep + Audit Sealing
    const createWlRes = await fetch(`${ctx.baseUrl}/api/v1/cases/case-vespera-kestrel/watchlist`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        indicatorType: 'ALIAS',
        indicatorValue: 'Kestrel',
        label: 'Primary Vendor Watch',
      }),
    });
    assert.equal(createWlRes.status, 201);
    const createdWl = (await createWlRes.json()) as { rule: { id: string } };

    const sweepRes = await fetch(`${ctx.baseUrl}/api/v1/cases/case-vespera-kestrel/monitor/sweep`, {
      method: 'POST',
    });
    assert.equal(sweepRes.status, 200);
    const sweepBody = (await sweepRes.json()) as {
      snapshot: { watchlistHits: Array<{ ruleId: string }>; totalTimelineEvents: number };
      rules: Array<{ id: string; hitCount: number }>;
    };
    assert.ok(sweepBody.snapshot.watchlistHits.some((h) => h.ruleId === createdWl.rule.id));
    assert.ok(sweepBody.snapshot.totalTimelineEvents > 0);
    assert.equal(sweepBody.rules[0].hitCount, 1);

    const delWlRes = await fetch(
      `${ctx.baseUrl}/api/v1/cases/case-vespera-kestrel/watchlist/${createdWl.rule.id}`,
      { method: 'DELETE' }
    );
    assert.equal(delWlRes.status, 200);
  } finally {
    await ctx.close();
  }
});
