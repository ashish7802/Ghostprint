import { analyzeCircadianRhythm } from './circadian';
import { correlateCrossChainBridge } from './cryptoBridge';
import { extractLogisticsTaxonomy } from './logisticsOpsec';
import { sha256Hex } from './stixExporter';
import type { ForensicCase, SignalKey } from './types';

export interface WatchlistRule {
  id: string;
  caseId: string;
  indicatorType: 'ALIAS' | 'WALLET' | 'PGP_KEY' | 'ONION_MIRROR' | 'ASN_IP_PASSIVE' | 'CLEARNET_HANDLE';
  indicatorValue: string;
  label: string;
  status: 'ACTIVE' | 'PAUSED';
  createdUtc: string;
  lastSweptUtc?: string;
  hitCount: number;
}

export interface LifecycleTimelineEvent {
  id: string;
  utcTimestamp: string;
  phase: 'EMERGENCE' | 'MIGRATION' | 'FINANCIAL_HOP' | 'OPSEC_SLIP' | 'LOGISTICS_DROP' | 'AUDIT_SEAL';
  signal: SignalKey | 'custody';
  title: string;
  detail: string;
  confidence: number; // 0..1
  sourceSha256: string;
}

export interface PassiveFootprintCluster {
  id: string;
  clusterType: 'INFRASTRUCTURE_ASN' | 'HARDWARE_SENSOR' | 'TEMPORAL_CIRCADIAN' | 'CRYPTO_FLOW' | 'LINGUISTIC_CADENCE';
  title: string;
  indicators: string[];
  confidence: number;
  explanation: string;
}

export interface LifecycleMonitorSnapshot {
  caseId: string;
  caseCode: string;
  generatedUtc: string;
  totalTimelineEvents: number;
  activeWatchlistRules: number;
  footprintClusters: PassiveFootprintCluster[];
  timeline: LifecycleTimelineEvent[];
  watchlistHits: Array<{
    ruleId: string;
    indicatorType: WatchlistRule['indicatorType'];
    indicatorValue: string;
    matchedIn: string;
    confidence: number;
  }>;
}

/**
 * Reconstructs a chronological actor lifecycle timeline from passive OSINT
 * graph nodes, verified edges, crypto bridge events, and append-only audit records.
 */
export function buildActorLifecycleTimeline(forensicCase: ForensicCase): LifecycleTimelineEvent[] {
  const events: LifecycleTimelineEvent[] = [];

  for (const node of forensicCase.nodes) {
    const phase: LifecycleTimelineEvent['phase'] =
      node.type === 'Alias' || node.type === 'Market'
        ? 'EMERGENCE'
        : node.type === 'Wallet'
          ? 'FINANCIAL_HOP'
          : node.type === 'LogisticsHub'
            ? 'LOGISTICS_DROP'
            : 'OPSEC_SLIP';

    const signal: SignalKey =
      node.type === 'Wallet'
        ? 'crypto'
        : node.type === 'DeviceSensor'
          ? 'prnu'
          : node.type === 'PGPKey'
            ? 'opsec'
            : node.type === 'LogisticsHub'
              ? 'logistics'
              : 'gnn';

    events.push({
      id: `TL-NODE-${node.id}`,
      utcTimestamp: node.firstSeenUtc,
      phase,
      signal,
      title: `Observed ${node.type}: ${node.label}`,
      detail: `Platform: ${node.platform} (active through ${node.lastSeenUtc.slice(0, 10)})`,
      confidence: 0.85,
      sourceSha256: node.sourceSha256,
    });
  }

  for (const edge of forensicCase.edges) {
    events.push({
      id: `TL-EDGE-${edge.id}`,
      utcTimestamp: edge.utcTimestamp,
      phase: edge.multiHop ? 'MIGRATION' : edge.signal === 'crypto' ? 'FINANCIAL_HOP' : 'OPSEC_SLIP',
      signal: edge.signal,
      title: `${edge.relation} (${Math.round(edge.subScore * 100)}%)`,
      detail: edge.explanation,
      confidence: edge.subScore,
      sourceSha256: edge.sourceSha256,
    });
  }

  for (const rec of forensicCase.auditLog) {
    events.push({
      id: `TL-AUD-${rec.id}`,
      utcTimestamp: rec.utcTimestamp,
      phase: 'AUDIT_SEAL',
      signal: 'custody',
      title: `${rec.disposition}: ${rec.natsTopic}`,
      detail: rec.summary,
      confidence: rec.disposition === 'PASSED_SEALED' ? 1.0 : 0.0,
      sourceSha256: rec.sha256Digest,
    });
  }

  return events.sort((a, b) => Date.parse(a.utcTimestamp) - Date.parse(b.utcTimestamp));
}

/**
 * Extracts passive multi-footprint clusters (timezone, logistics, crypto flow,
 * hardware sensor, and OPSEC/infrastructure) without active target interaction.
 */
export function extractPassiveFootprintClusters(forensicCase: ForensicCase): PassiveFootprintCluster[] {
  const clusters: PassiveFootprintCluster[] = [];

  const circadian = analyzeCircadianRhythm(forensicCase.circadianHoursUtc);
  clusters.push({
    id: `FP-CIRC-${forensicCase.id}`,
    clusterType: 'TEMPORAL_CIRCADIAN',
    title: `Diurnal Activity Footprint: ${circadian.inferredTimezoneLabel}`,
    indicators: [
      `Mean Active: ${circadian.meanActiveHourUtc}:00 UTC`,
      `Sleep Trough: ${circadian.sleepTroughHourUtc}:00 UTC`,
      `Kappa: ${circadian.concentrationKappa}`,
    ],
    confidence: circadian.confidenceScore,
    explanation: `Von Mises circular fit over ${forensicCase.circadianHoursUtc.length} passive timestamps.`,
  });

  const crypto = correlateCrossChainBridge(forensicCase.cryptoSample);
  clusters.push({
    id: `FP-CRYPTO-${forensicCase.id}`,
    clusterType: 'CRYPTO_FLOW',
    title: `Financial Flow: ${forensicCase.cryptoSample.sourceChain} → ${forensicCase.cryptoSample.targetChain}`,
    indicators: [
      forensicCase.cryptoSample.sourceAddress,
      forensicCase.cryptoSample.targetAddress,
      `Δ ${crypto.amountDeltaPct}% in ${crypto.latencyMinutes}m`,
    ],
    confidence: crypto.compositeScore,
    explanation: crypto.explanation,
  });

  const logistics = extractLogisticsTaxonomy(
    forensicCase.logisticsReviews.map((r) => r.reviewText)
  );
  if (logistics.postalOrigins.length > 0 || logistics.packagingTechniques.length > 0) {
    clusters.push({
      id: `FP-LOG-${forensicCase.id}`,
      clusterType: 'INFRASTRUCTURE_ASN',
      title: `Operational Logistics & Corridor Footprint`,
      indicators: [
        ...logistics.postalOrigins,
        ...logistics.packagingTechniques,
        ...logistics.dropSchedules,
      ],
      confidence: logistics.taxonomyOverlapScore,
      explanation: `Extracted from ${forensicCase.logisticsReviews.length} passive marketplace review records.`,
    });
  }

  const sensorNodes = forensicCase.nodes.filter((n) => n.type === 'DeviceSensor');
  if (sensorNodes.length > 0) {
    clusters.push({
      id: `FP-HW-${forensicCase.id}`,
      clusterType: 'HARDWARE_SENSOR',
      title: `Silicon PRNU Camera Sensor Footprint`,
      indicators: sensorNodes.map((n) => `${n.label} (${n.platform})`),
      confidence: forensicCase.signalScores.prnu,
      explanation: 'Hardware sensor noise residual persists across EXIF-stripped passive imagery.',
    });
  }

  return clusters;
}

/**
 * Evaluates all active watchlist rules against the case graph, audit ledger,
 * and cross-case indicator pivots.
 */
export function runPassiveMonitorSweep(
  forensicCase: ForensicCase,
  rules: WatchlistRule[],
  allCases: ForensicCase[]
): LifecycleMonitorSnapshot {
  const timeline = buildActorLifecycleTimeline(forensicCase);
  const footprintClusters = extractPassiveFootprintClusters(forensicCase);

  const watchlistHits: LifecycleMonitorSnapshot['watchlistHits'] = [];

  for (const rule of rules) {
    if (rule.status !== 'ACTIVE') continue;
    const needle = rule.indicatorValue.trim().toLowerCase();
    if (!needle) continue;

    // Search across nodes, edges, audit records, and cross-case pivots
    const nodeHit = forensicCase.nodes.find(
      (n) =>
        n.label.toLowerCase().includes(needle) ||
        n.platform.toLowerCase().includes(needle) ||
        JSON.stringify(n.metadata).toLowerCase().includes(needle)
    );
    if (nodeHit) {
      watchlistHits.push({
        ruleId: rule.id,
        indicatorType: rule.indicatorType,
        indicatorValue: rule.indicatorValue,
        matchedIn: `Graph Node: ${nodeHit.label} (${nodeHit.type})`,
        confidence: 0.91,
      });
      continue;
    }

    const auditHit = forensicCase.auditLog.find(
      (a) =>
        a.summary.toLowerCase().includes(needle) ||
        a.rawCanonicalPayload.toLowerCase().includes(needle)
    );
    if (auditHit) {
      watchlistHits.push({
        ruleId: rule.id,
        indicatorType: rule.indicatorType,
        indicatorValue: rule.indicatorValue,
        matchedIn: `Audit Ledger: ${auditHit.id}`,
        confidence: 0.88,
      });
      continue;
    }

    const crossCaseMatch = allCases.find(
      (other) =>
        other.id !== forensicCase.id &&
        other.nodes.some(
          (n) =>
            n.label.toLowerCase().includes(needle) ||
            JSON.stringify(n.metadata).toLowerCase().includes(needle)
        )
    );
    if (crossCaseMatch) {
      watchlistHits.push({
        ruleId: rule.id,
        indicatorType: rule.indicatorType,
        indicatorValue: rule.indicatorValue,
        matchedIn: `Cross-Case Pivot: ${crossCaseMatch.code}`,
        confidence: 0.85,
      });
    }
  }

  // Deterministic sweep digest
  void sha256Hex(`${forensicCase.code}|${timeline.length}|${watchlistHits.length}`);

  return {
    caseId: forensicCase.id,
    caseCode: forensicCase.code,
    generatedUtc: new Date().toISOString(),
    totalTimelineEvents: timeline.length,
    activeWatchlistRules: rules.filter((r) => r.status === 'ACTIVE').length,
    footprintClusters,
    timeline,
    watchlistHits,
  };
}
