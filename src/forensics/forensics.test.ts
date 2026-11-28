import test from 'node:test';
import assert from 'node:assert/strict';
import { EIGHT_SIGNALS, computeBayesianFusion } from './bayesian';
import { analyzeStylometry } from './stylometry';
import {
  SYNTHETIC_PDQ_BLOCKLIST,
  comparePdqHashes,
  computePdqHash256,
  correlatePrnuResiduals,
  evaluateRamSafetyGate,
  extractPrnuResidual,
  generateSyntheticSensorFrame,
  inspectBinaryExifInRam,
} from './prnuPdq';
import { correlateCrossChainBridge } from './cryptoBridge';
import { analyzeCircadianRhythm } from './circadian';
import { analyzeOpsecPgpPivot, extractLogisticsTaxonomy } from './logisticsOpsec';
import { executeGraphRagQuery, predictMultiHopLinks } from './gnnGraphRag';
import { buildActorLifecycleTimeline, runPassiveMonitorSweep } from './footprintMonitor';
import { enumerateForensicLoops, runQuantumLoopScan } from './quantumLoopScanner';
import { buildStix21Bundle, sha256Hex } from './stixExporter';
import type { ForensicCase } from './types';

test('8-signal architectural weights match Figure 3 and sum to exactly 1.00', () => {
  assert.equal(EIGHT_SIGNALS.length, 8);
  const sum = EIGHT_SIGNALS.reduce((acc, s) => acc + s.weight, 0);
  assert.equal(Number(sum.toFixed(4)), 1.0);
  assert.equal(EIGHT_SIGNALS[0].weight, 0.22); // Crypto & Cross-Chain
  assert.equal(EIGHT_SIGNALS[1].weight, 0.18); // Stylometry + Anti-LLM
  assert.equal(EIGHT_SIGNALS[2].weight, 0.16); // PRNU Camera Sensor DNA
  assert.equal(EIGHT_SIGNALS[3].weight, 0.12); // PDQ Visual + EXIF
  assert.equal(EIGHT_SIGNALS[4].weight, 0.12); // GNN Multi-Hop Score
  assert.equal(EIGHT_SIGNALS[5].weight, 0.08); // Circadian / Timezone
  assert.equal(EIGHT_SIGNALS[6].weight, 0.07); // Logistics & Packaging
  assert.equal(EIGHT_SIGNALS[7].weight, 0.05); // OPSEC & Clearnet Links
});

test('Bayesian fusion enforces multi-vector corroboration guardrail on single-signal overlap', () => {
  const singleSignal = computeBayesianFusion({
    crypto: 0.98,
    stylometry: 0.1,
    prnu: 0.0,
    pdqExif: 0.0,
    gnn: 0.0,
    circadian: 0.0,
    logistics: 0.0,
    opsec: 0.0,
  });
  assert.equal(singleSignal.corroborationStatus, 'SINGLE_SIGNAL_CAPPED');
  assert.ok(singleSignal.bayesianPosterior <= 48.0);

  const multiVector = computeBayesianFusion({
    crypto: 0.92,
    stylometry: 0.87,
    prnu: 0.91,
    pdqExif: 0.76,
    gnn: 0.85,
    circadian: 0.78,
    logistics: 0.82,
    opsec: 0.95,
  });
  assert.equal(multiVector.corroborationStatus, 'HIGH_CORROBORATED');
  assert.ok(multiVector.bayesianPosterior >= 85.0);
  assert.ok(multiVector.corroboratingCategories >= 4);
});

test('PRNU sensor noise distinguishes same physical camera from different camera across different scenes', () => {
  const imgA = generateSyntheticSensorFrame(4242, 101, 64);
  const imgBSameSensor = generateSyntheticSensorFrame(4242, 202, 64);
  const imgCDiffSensor = generateSyntheticSensorFrame(9876, 202, 64);

  const resA = extractPrnuResidual(imgA, 64, 64);
  const resB = extractPrnuResidual(imgBSameSensor, 64, 64);
  const resC = extractPrnuResidual(imgCDiffSensor, 64, 64);

  const sameCorr = correlatePrnuResiduals(resA, resB);
  const diffCorr = correlatePrnuResiduals(resA, resC);

  assert.equal(sameCorr.verdict, 'SAME_PHYSICAL_SENSOR');
  assert.ok(sameCorr.pce > 60, `Expected PCE > 60 for same sensor, got ${sameCorr.pce}`);
  assert.equal(diffCorr.verdict, 'DIFFERENT_SENSOR');
  assert.ok(sameCorr.pce > diffCorr.pce * 5);
});

test('PDQ 256-bit hashing and RAM-Only Safety Gate drop blocklisted media with 0 bytes written', () => {
  const frame = generateSyntheticSensorFrame(1234, 1, 64);
  const hash1 = computePdqHash256(frame, 64);
  assert.equal(hash1.length, 64); // 256 bits = 64 hex chars

  const selfComp = comparePdqHashes(hash1, hash1);
  assert.equal(selfComp.hammingDistance, 0);
  assert.equal(selfComp.verdict, 'EXACT_OR_NEAR_DUPLICATE');

  const blockedGate = evaluateRamSafetyGate(SYNTHETIC_PDQ_BLOCKLIST[0]);
  assert.equal(blockedGate.matchedBlocklist, true);
  assert.equal(blockedGate.disposition, 'DROPPED_IN_RAM');
  assert.equal(blockedGate.bytesWrittenToDisk, 0);

  const cleanGate = evaluateRamSafetyGate(hash1);
  assert.equal(cleanGate.matchedBlocklist, false);
  assert.equal(cleanGate.disposition, 'PASSED_SEALED');
});

test('Stylometry scores same-author paraphrased listings higher than unrelated prose', () => {
  const authorA1 =
    'All orders ship within 24 hours via tracked priority post; double vacuum-sealed mylar only. PGP required for every address, no exceptions. Finalize only after delivery.';
  const authorA2 =
    'Every order dispatches within 24h via tracked priority mail; double vacuum-sealed mylar only. PGP mandatory for all addresses, no exceptions. Finalize strictly after arrival.';
  const unrelated =
    'Quantum field theory describes subatomic particle interactions using gauge symmetry groups across curved Lorentzian manifolds and renormalization flows.';

  const sameScore = analyzeStylometry(authorA1, authorA2);
  const diffScore = analyzeStylometry(authorA1, unrelated);
  assert.ok(sameScore.compositeScore > diffScore.compositeScore + 0.25);
});

test('Cross-chain crypto bridge timing correlates tight fee/window transfers and rejects impossible negative latency', () => {
  const correlated = correlateCrossChainBridge({
    id: 'tx1',
    label: 'ETH -> ARB',
    sourceChain: 'ETH',
    targetChain: 'ARB',
    sourceAddress: '0xaaa',
    targetAddress: '0xbbb',
    depositAmountUsd: 14250,
    withdrawalAmountUsd: 14135,
    depositUtc: '2026-10-12T18:10:00Z',
    withdrawalUtc: '2026-10-12T18:24:00Z',
    bridgeProtocol: 'ThorChain / Cross-Chain Pool',
    sharedClusterTag: true,
    sameNoncePattern: true,
  });
  assert.equal(correlated.verdict, 'HIGH_BRIDGE_CORRELATION');
  assert.ok(correlated.compositeScore >= 0.85);

  const impossible = correlateCrossChainBridge({
    id: 'tx2',
    label: 'Invalid',
    sourceChain: 'BTC',
    targetChain: 'ETH',
    sourceAddress: 'bc1q1',
    targetAddress: '0x2',
    depositAmountUsd: 5000,
    withdrawalAmountUsd: 4950,
    depositUtc: '2026-10-12T19:00:00Z',
    withdrawalUtc: '2026-10-12T18:00:00Z',
    bridgeProtocol: 'BridgeX',
    sharedClusterTag: false,
    sameNoncePattern: false,
  });
  assert.equal(impossible.verdict, 'UNCORRELATED');
});

test('Von Mises circadian analysis infers Central Europe UTC+1 from European waking hours', () => {
  // Active 09:00-21:00 UTC -> mean ~15:00 UTC -> sleep trough ~03:00 UTC -> offset ~+1 (CET)
  const hours = [9, 10, 11, 12, 13, 14, 15, 15, 16, 17, 18, 19, 20, 21, 14, 15, 16, 13, 17, 18];
  const result = analyzeCircadianRhythm(hours);
  assert.equal(result.buckets.length, 24);
  assert.ok(result.inferredUtcOffsetHours >= 0 && result.inferredUtcOffsetHours <= 2);
  assert.ok(result.resultantLengthR > 0.5);
});

test('Logistics NLP and OPSEC/PGP pivot workers extract structured operational signals', () => {
  const logi = extractLogisticsTaxonomy([
    'Arrived from NL via PostNL in 3 days. Double vacuum-sealed mylar inside a business envelope. Ordered before 14:00 cutoff for Tue/Thu dispatch.',
  ]);
  assert.equal(logi.medianTransitDays, 3);
  assert.ok(logi.postalOrigins.some((o) => o.includes('PostNL')));
  assert.ok(logi.packagingTechniques.some((p) => p.includes('Mylar')));
  assert.ok(logi.dropSchedules.length >= 1);

  const opsec = analyzeOpsecPgpPivot({
    aliasA: 'Vespera_EU',
    pgpFingerprintA: '9F4A 2B11 C88E 04D2 7A19',
    clearnetHandlesA: ['vespera_ops'],
    aliasB: 'Kestrel_EU',
    pgpFingerprintB: '9F4A 2B11 C88E 04D2 7A19',
    clearnetHandlesB: ['vespera_ops'],
  });
  assert.equal(opsec.pgpExactMatch, true);
  assert.equal(opsec.verdict, 'CRYPTOGRAPHIC_PGP_LINK');
});

test('GNN multi-hop link predictor, GraphRAG Cypher generator, SHA-256, and STIX 2.1 bundle work end-to-end', () => {
  // Verify NIST SHA-256 test vector for "abc"
  assert.equal(
    sha256Hex('abc'),
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
  );

  const mockCase: ForensicCase = {
    id: 'test-case',
    code: 'GP-TEST-01',
    title: 'Test Migration',
    classification: 'TEST',
    summary: 'Test summary',
    datasetOrigin: 'Synthetic',
    createdUtc: '2026-10-15T12:00:00Z',
    primaryAlias: 'AlphaVendor',
    migratedAliases: ['BetaVendor'],
    signalScores: {
      crypto: 0.9,
      stylometry: 0.85,
      prnu: 0.92,
      pdqExif: 0.75,
      gnn: 0.88,
      circadian: 0.8,
      logistics: 0.78,
      opsec: 0.95,
    },
    nodes: [
      {
        id: 'a1',
        label: 'AlphaVendor',
        type: 'Alias',
        platform: 'Market1',
        firstSeenUtc: '2026-01-01T00:00:00Z',
        lastSeenUtc: '2026-06-01T00:00:00Z',
        sourceSha256: sha256Hex('a1'),
        metadata: {},
      },
      {
        id: 's1',
        label: 'PRNU-CAM-01',
        type: 'DeviceSensor',
        platform: 'RAM-PRNU',
        firstSeenUtc: '2026-02-01T00:00:00Z',
        lastSeenUtc: '2026-09-01T00:00:00Z',
        sourceSha256: sha256Hex('s1'),
        metadata: {},
      },
      {
        id: 'a2',
        label: 'BetaVendor',
        type: 'Alias',
        platform: 'Market2',
        firstSeenUtc: '2026-07-01T00:00:00Z',
        lastSeenUtc: '2026-10-01T00:00:00Z',
        sourceSha256: sha256Hex('a2'),
        metadata: {},
      },
    ],
    edges: [
      {
        id: 'e1',
        source: 'a1',
        target: 's1',
        relation: 'PHOTO_SENSOR_MATCH',
        signal: 'prnu',
        subScore: 0.93,
        sourceSha256: sha256Hex('e1'),
        utcTimestamp: '2026-03-01T10:00:00Z',
        explanation: 'PRNU PCE 142.3',
      },
      {
        id: 'e2',
        source: 's1',
        target: 'a2',
        relation: 'PHOTO_SENSOR_MATCH',
        signal: 'prnu',
        subScore: 0.91,
        sourceSha256: sha256Hex('e2'),
        utcTimestamp: '2026-08-01T10:00:00Z',
        explanation: 'PRNU PCE 136.8',
      },
    ],
    auditLog: [],
    stylometryPair: { sampleALabel: 'A', sampleAText: 'a', sampleBLabel: 'B', sampleBText: 'b' },
    cryptoSample: {
      id: 'c1',
      label: 'c1',
      sourceChain: 'BTC',
      targetChain: 'ETH',
      sourceAddress: 'bc1q',
      targetAddress: '0x1',
      depositAmountUsd: 100,
      withdrawalAmountUsd: 99,
      depositUtc: '2026-01-01T00:00:00Z',
      withdrawalUtc: '2026-01-01T00:10:00Z',
      bridgeProtocol: 'TestBridge',
      sharedClusterTag: true,
      sameNoncePattern: true,
    },
    circadianHoursUtc: [12, 13, 14],
    logisticsReviews: [],
    opsecPair: {
      aliasA: 'AlphaVendor',
      pgpFingerprintA: '1111',
      clearnetHandlesA: [],
      aliasB: 'BetaVendor',
      pgpFingerprintB: '1111',
      clearnetHandlesB: [],
    },
    prnuSeedA: 111,
    prnuSeedB: 111,
  };

  const preds = predictMultiHopLinks(mockCase.nodes, mockCase.edges);
  assert.equal(preds.length, 1);
  assert.equal(preds[0].hopCount, 2);
  assert.ok(preds[0].gnnScore >= 0.85);

  const rag = executeGraphRagQuery('Find shared camera sensor PRNU links', mockCase.nodes, mockCase.edges);
  assert.ok(rag.generatedCypher.includes('MATCH p = (a:Alias)'));
  assert.equal(rag.matchedNodeIds.length, 3);

  const stix = buildStix21Bundle(mockCase, 'OpenCTI');
  assert.equal(stix.type, 'bundle');
  assert.equal(stix.spec_version, '2.1');
  assert.equal(stix.x_ghostprint_bundle_sha256.length, 64);
  assert.ok(stix.objects.some((o) => o.type === 'threat-actor'));
  assert.ok(stix.objects.some((o) => o.type === 'indicator'));
});

test('Cross-lingual stylometry preserves Unicode tokens and detects mixed scripts', () => {
  const ruPost = 'Продаю свежий VPN доступ — выручка 120M+, гарант форума; цена 4.5k USDT. Пишите в Tox.';
  const enPost = 'Selling fresh VPN access — revenue 120M+, forum guarantor; price 4.5k USDT. Write via Tox.';
  const res = analyzeStylometry(ruPost, enPost);
  assert.equal(res.crossLingualMode, true);
  assert.ok(res.tokenCountA >= 10, `Expected Cyrillic tokens >= 10, got ${res.tokenCountA}`);
  assert.ok(res.detectedScripts.includes('Cyrillic') && res.detectedScripts.includes('Latin'));
  assert.ok(res.compositeScore > 0.55);
});

test('In-memory EXIF header scanner detects EXIF APP1 markers vs stripped JPEGs', () => {
  // Minimal JPEG header containing "Exif\0\0"
  const jpegWithExif = new Uint8Array([0xff, 0xd8, 0xff, 0xe1, 0x00, 0x10, 0x45, 0x78, 0x69, 0x66, 0x00, 0x00, 0x88, 0x25]);
  const jpegStripped = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01]);

  const r1 = inspectBinaryExifInRam(jpegWithExif);
  assert.equal(r1.format, 'JPEG');
  assert.equal(r1.exifPresent, true);
  assert.equal(r1.gpsTagPresent, true);

  const r2 = inspectBinaryExifInRam(jpegStripped);
  assert.equal(r2.format, 'JPEG');
  assert.equal(r2.exifPresent, false);
});

test('Quantum Loop Scanner enumerates closed cycles, enforces single-category cap, and extracts victim leads', () => {
  const baseCase: ForensicCase = {
    id: 'q-case-1',
    code: 'GP-Q-01',
    title: 'Multi-Loop Crypto & PRNU Ring',
    classification: 'TEST',
    summary: 'Loop test case',
    datasetOrigin: 'Synthetic',
    createdUtc: '2026-11-01T00:00:00Z',
    primaryAlias: 'ShadowVendor',
    migratedAliases: ['GhostVendor'],
    signalScores: {
      crypto: 0.91,
      stylometry: 0.84,
      prnu: 0.89,
      pdqExif: 0.72,
      gnn: 0.86,
      circadian: 0.79,
      logistics: 0.74,
      opsec: 0.88,
    },
    nodes: [
      {
        id: 'n1',
        label: 'ShadowVendor',
        type: 'Alias',
        platform: 'MarketA',
        firstSeenUtc: '2026-01-01T00:00:00Z',
        lastSeenUtc: '2026-06-01T00:00:00Z',
        sourceSha256: sha256Hex('n1'),
        metadata: {},
      },
      {
        id: 'n2',
        label: '0xEscrowWallet1',
        type: 'Wallet',
        platform: 'ETH',
        firstSeenUtc: '2026-02-01T00:00:00Z',
        lastSeenUtc: '2026-06-01T00:00:00Z',
        sourceSha256: sha256Hex('n2'),
        metadata: {},
      },
      {
        id: 'n3',
        label: 'GhostVendor',
        type: 'Alias',
        platform: 'MarketB',
        firstSeenUtc: '2026-03-01T00:00:00Z',
        lastSeenUtc: '2026-07-01T00:00:00Z',
        sourceSha256: sha256Hex('n3'),
        metadata: {},
      },
      {
        id: 'n4',
        label: 'PRNU-SENSOR-77',
        type: 'DeviceSensor',
        platform: 'RAM-PRNU',
        firstSeenUtc: '2026-03-01T00:00:00Z',
        lastSeenUtc: '2026-07-01T00:00:00Z',
        sourceSha256: sha256Hex('n4'),
        metadata: {},
      },
    ],
    edges: [
      {
        id: 'e1',
        source: 'n1',
        target: 'n2',
        relation: 'DEPOSITS_TO',
        signal: 'crypto',
        subScore: 0.92,
        sourceSha256: sha256Hex('e1'),
        utcTimestamp: '2026-03-01T00:00:00Z',
        explanation: 'Wallet deposit',
      },
      {
        id: 'e2',
        source: 'n2',
        target: 'n3',
        relation: 'WITHDRAWS_TO',
        signal: 'crypto',
        subScore: 0.89,
        sourceSha256: sha256Hex('e2'),
        utcTimestamp: '2026-03-02T00:00:00Z',
        explanation: 'Bridge withdrawal',
      },
      {
        id: 'e3',
        source: 'n3',
        target: 'n4',
        relation: 'USES_SENSOR',
        signal: 'prnu',
        subScore: 0.94,
        sourceSha256: sha256Hex('e3'),
        utcTimestamp: '2026-03-03T00:00:00Z',
        explanation: 'PRNU match',
      },
      {
        id: 'e4',
        source: 'n4',
        target: 'n1',
        relation: 'CAPTURED_BY',
        signal: 'opsec',
        subScore: 0.87,
        sourceSha256: sha256Hex('e4'),
        utcTimestamp: '2026-03-04T00:00:00Z',
        explanation: 'OPSEC device link',
      },
    ],
    auditLog: [],
    stylometryPair: {
      sampleALabel: 'A',
      sampleAText: 'Fast EU tracked dispatch via PostNL, double vacuum sealed.',
      sampleBLabel: 'B',
      sampleBText: 'Fast EU tracked dispatch via PostNL, double vacuum sealed.',
    },
    cryptoSample: {
      id: 'cs1',
      label: 'Bridge',
      sourceChain: 'ETH',
      targetChain: 'ARB',
      sourceAddress: '0xsrc',
      targetAddress: '0xdst',
      depositAmountUsd: 5000,
      withdrawalAmountUsd: 4950,
      depositUtc: '2026-03-01T00:00:00Z',
      withdrawalUtc: '2026-03-01T00:15:00Z',
      bridgeProtocol: 'Across',
      sharedClusterTag: true,
      sameNoncePattern: true,
    },
    circadianHoursUtc: [10, 11, 12, 13, 14, 15, 16, 17, 18],
    logisticsReviews: [],
    opsecPair: {
      aliasA: 'ShadowVendor',
      pgpFingerprintA: 'ABCD1234EFGH5678',
      clearnetHandlesA: ['shadow_ops'],
      aliasB: 'GhostVendor',
      pgpFingerprintB: 'ABCD1234EFGH5678',
      clearnetHandlesB: ['shadow_ops'],
    },
    prnuSeedA: 9001,
    prnuSeedB: 9001,
  };

  const loops = enumerateForensicLoops(baseCase.nodes, baseCase.edges);
  assert.equal(loops.length, 1);
  assert.equal(loops[0].hopCount, 4);
  assert.equal(loops[0].interferenceMode, 'CONSTRUCTIVE');

  const scan = runQuantumLoopScan(baseCase, [baseCase]);
  assert.equal(scan.closedLoopsDetected, 1);
  assert.ok(scan.hypotheses.length >= 2);
  assert.ok(scan.victimRecoveryLeads.some((l) => l.category === 'ESCROW_WALLET'));
  assert.ok(scan.groverAmplifiedPosteriorPct > 75);

  // Verify single-category cap is respected even in quantum scanner
  const singleCatCase: ForensicCase = {
    ...baseCase,
    signalScores: {
      crypto: 0.99,
      stylometry: 0.05,
      prnu: 0.05,
      pdqExif: 0.05,
      gnn: 0.05,
      circadian: 0.05,
      logistics: 0.05,
      opsec: 0.05,
    },
  };
  const cappedScan = runQuantumLoopScan(singleCatCase, [singleCatCase]);
  assert.equal(cappedScan.singleCategoryCapped, true);
  assert.ok(cappedScan.groverAmplifiedPosteriorPct <= 48.0);

  // Verify passive actor lifecycle timeline & watchlist sweep
  const timeline = buildActorLifecycleTimeline(baseCase);
  assert.ok(timeline.length >= 8);
  const sweep = runPassiveMonitorSweep(
    baseCase,
    [
      {
        id: 'WL-TEST-1',
        caseId: baseCase.id,
        indicatorType: 'WALLET',
        indicatorValue: '0xEscrowWallet1',
        label: 'Escrow Wallet Watch',
        status: 'ACTIVE',
        createdUtc: '2026-11-01T00:00:00Z',
        hitCount: 0,
      },
    ],
    [baseCase]
  );
  assert.equal(sweep.watchlistHits.length, 1);
  assert.ok(sweep.footprintClusters.length >= 3);
});
