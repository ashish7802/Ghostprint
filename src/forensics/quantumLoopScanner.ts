import { computeBayesianFusion, EIGHT_SIGNALS, SIGNAL_MAP } from './bayesian';
import { analyzeCircadianRhythm } from './circadian';
import { analyzeOpsecPgpPivot } from './logisticsOpsec';
import { analyzeStylometry } from './stylometry';
import type { ForensicCase, ForensicEdge, ForensicNode, SignalKey } from './types';

export interface DetectedLoop {
  id: string;
  nodeIds: string[];
  nodeLabels: string[];
  nodeTypes: string[];
  edgeIds: string[];
  signalsUsed: SignalKey[];
  categoriesUsed: string[];
  hopCount: number;
  rawAmplitude: number;
  phaseRadians: number;
  interferenceMode: 'CONSTRUCTIVE' | 'MIXED' | 'DESTRUCTIVE';
  collapsedProbabilityPct: number;
  loopType: 'FINANCIAL_CYCLE' | 'INFRASTRUCTURE_LOOP' | 'IDENTITY_RING' | 'MULTI_VECTOR_LOOP';
  explanation: string;
}

export interface QuantumHypothesis {
  id: string;
  targetPair: string;
  sourceNodeId: string;
  targetNodeId: string;
  pathCount: number;
  signalsConverging: SignalKey[];
  categoriesConverging: string[];
  constructiveAmplitude: number;
  collapsedProbabilityPct: number;
  singleCategoryCapped: boolean;
  verdict: 'HIGH_CONVERGENCE' | 'MODERATE_CONVERGENCE' | 'DECOHERENT_NOISE';
}

export interface CrossCasePivot {
  otherCaseId: string;
  otherCaseCode: string;
  otherCaseTitle: string;
  pivotType: 'PGP_KEY' | 'CLEARNET_HANDLE' | 'PRNU_SENSOR' | 'WALLET_OVERLAP' | 'STYLOMETRY_CADENCE' | 'TIMEZONE_COHORTS';
  strength: number; // 0..1
  evidenceSummary: string;
}

export interface VictimRecoveryLead {
  id: string;
  category: 'ESCROW_WALLET' | 'IMPERSONATION_RISK' | 'LOGISTICS_CORRIDOR' | 'CRYPTO_BRIDGE_TRACE';
  severity: 'HIGH' | 'MEDIUM' | 'LOW';
  title: string;
  detail: string;
  sourceSha256: string;
}

export interface SignalEntanglementCell {
  signalA: SignalKey;
  signalB: SignalKey;
  couplingScore: number; // 0..1
}

export interface QuantumLoopScanResult {
  caseId: string;
  caseCode: string;
  scannedUtc: string;
  totalHypothesesEvaluated: number;
  closedLoopsDetected: number;
  coherenceIndex: number; // 0..1
  groverAmplifiedPosteriorPct: number;
  singleCategoryCapped: boolean;
  detectedLoops: DetectedLoop[];
  hypotheses: QuantumHypothesis[];
  crossCasePivots: CrossCasePivot[];
  victimRecoveryLeads: VictimRecoveryLead[];
  entanglementMatrix: SignalEntanglementCell[];
}

function canonicalCycleKey(nodeIds: string[]): string {
  // Normalize cycle rotation and direction so A->B->C->A == B->C->A->B == A->C->B->A
  if (nodeIds.length <= 1) return nodeIds.join('|');
  const ring = nodeIds.slice(0, -1);
  const rotations: string[] = [];
  for (let i = 0; i < ring.length; i++) {
    const fwd = [...ring.slice(i), ...ring.slice(0, i)];
    const rev = [...fwd].reverse();
    rotations.push(fwd.join('|'), rev.join('|'));
  }
  rotations.sort();
  return rotations[0];
}

/**
 * Enumerates elementary closed loops (cycles of length 3..maxHops) in the forensic graph.
 * Models circular laundering, shell-vendor rotation, and infrastructure reuse loops.
 */
export function enumerateForensicLoops(
  nodes: ForensicNode[],
  edges: ForensicEdge[],
  maxHops = 5,
  maxLoops = 24
): DetectedLoop[] {
  const nodeById = new Map(nodes.map((n) => [n.id, n]));
  const adj = new Map<string, Array<{ neighbor: string; edge: ForensicEdge }>>();
  for (const n of nodes) adj.set(n.id, []);
  for (const e of edges) {
    adj.get(e.source)?.push({ neighbor: e.target, edge: e });
    adj.get(e.target)?.push({ neighbor: e.source, edge: e });
  }

  const seenKeys = new Set<string>();
  const loops: DetectedLoop[] = [];

  const dfs = (
    startId: string,
    currId: string,
    pathNodes: string[],
    pathEdges: ForensicEdge[],
    visited: Set<string>
  ) => {
    if (loops.length >= maxLoops * 3) return;
    for (const { neighbor, edge } of adj.get(currId) ?? []) {
      if (pathEdges.some((pe) => pe.id === edge.id)) continue;

      if (neighbor === startId && pathNodes.length >= 3) {
        const closedNodes = [...pathNodes, startId];
        const key = canonicalCycleKey(closedNodes);
        if (!seenKeys.has(key)) {
          seenKeys.add(key);
          const closedEdges = [...pathEdges, edge];
          const signalsUsed = Array.from(new Set(closedEdges.map((e) => e.signal)));
          const categoriesUsed = Array.from(
            new Set(signalsUsed.map((s) => SIGNAL_MAP[s].category))
          );

          const geoMean = Math.pow(
            closedEdges.reduce((acc, e) => acc * Math.max(0.15, e.subScore), 1),
            1 / closedEdges.length
          );
          const categoryBoost = Math.min(1, 0.55 + categoriesUsed.length * 0.18);
          const rawAmplitude = Number(Math.min(0.99, geoMean * categoryBoost).toFixed(3));
          const phaseRadians = Number(
            (categoriesUsed.length >= 2 ? 0.18 : 1.75).toFixed(2)
          );
          const interferenceMode: DetectedLoop['interferenceMode'] =
            categoriesUsed.length >= 3
              ? 'CONSTRUCTIVE'
              : categoriesUsed.length === 2
                ? 'MIXED'
                : 'DESTRUCTIVE';

          // Enforce anti-false-positive guardrail on single-category loops
          const rawProb = Math.pow(rawAmplitude, 2) * 100 * (categoriesUsed.length >= 2 ? 1.05 : 0.65);
          const collapsedProbabilityPct = Number(
            (categoriesUsed.length <= 1 ? Math.min(48.0, rawProb) : Math.min(98.5, rawProb)).toFixed(1)
          );

          const nodeTypes = closedNodes.map((id) => nodeById.get(id)?.type ?? 'Unknown');
          let loopType: DetectedLoop['loopType'] = 'MULTI_VECTOR_LOOP';
          if (nodeTypes.every((t) => t === 'Wallet' || t === 'Alias')) {
            loopType = signalsUsed.includes('crypto') ? 'FINANCIAL_CYCLE' : 'IDENTITY_RING';
          } else if (
            nodeTypes.some((t) => t === 'DeviceSensor' || t === 'PGPKey' || t === 'LogisticsHub')
          ) {
            loopType = 'INFRASTRUCTURE_LOOP';
          }

          const nodeLabels = closedNodes.map((id) => nodeById.get(id)?.label ?? id);
          loops.push({
            id: `LOOP-${loops.length + 1}`,
            nodeIds: closedNodes,
            nodeLabels,
            nodeTypes,
            edgeIds: closedEdges.map((e) => e.id),
            signalsUsed,
            categoriesUsed,
            hopCount: closedEdges.length,
            rawAmplitude,
            phaseRadians,
            interferenceMode,
            collapsedProbabilityPct,
            loopType,
            explanation: `${closedEdges.length}-hop ${loopType.toLowerCase().replace(/_/g, ' ')} across ${categoriesUsed.length} independent signal categories (${signalsUsed.join(', ')}).`,
          });
        }
        continue;
      }

      if (!visited.has(neighbor) && pathNodes.length < maxHops) {
        visited.add(neighbor);
        dfs(startId, neighbor, [...pathNodes, neighbor], [...pathEdges, edge], visited);
        visited.delete(neighbor);
      }
    }
  };

  for (const n of nodes) {
    const visited = new Set<string>([n.id]);
    dfs(n.id, n.id, [n.id], [], visited);
  }

  return loops
    .sort((a, b) => b.collapsedProbabilityPct - a.collapsedProbabilityPct)
    .slice(0, maxLoops);
}

/**
 * Evaluates all-pairs multi-hop path superpositions up to `maxHops` and applies
 * quantum-inspired constructive/destructive amplitude interference.
 */
function evaluateHypothesisSuperposition(
  nodes: ForensicNode[],
  edges: ForensicEdge[],
  maxHops = 4
): QuantumHypothesis[] {
  const nodeById = new Map(nodes.map((n) => [n.id, n]));
  const adj = new Map<string, Array<{ neighbor: string; edge: ForensicEdge }>>();
  for (const n of nodes) adj.set(n.id, []);
  for (const e of edges) {
    adj.get(e.source)?.push({ neighbor: e.target, edge: e });
    adj.get(e.target)?.push({ neighbor: e.source, edge: e });
  }

  const aliases = nodes.filter((n) => n.type === 'Alias');
  const targets = nodes.filter((n) => n.type !== 'Market');
  const hypotheses: QuantumHypothesis[] = [];

  for (const src of aliases) {
    for (const dst of targets) {
      if (src.id === dst.id) continue;
      // Avoid duplicate unordered Alias-Alias pairs
      if (dst.type === 'Alias' && src.id > dst.id) continue;

      const paths: ForensicEdge[][] = [];
      const dfs = (curr: string, pathEdges: ForensicEdge[], visited: Set<string>) => {
        if (paths.length >= 16) return;
        for (const { neighbor, edge } of adj.get(curr) ?? []) {
          if (visited.has(neighbor)) continue;
          const nextEdges = [...pathEdges, edge];
          if (neighbor === dst.id) {
            paths.push(nextEdges);
          } else if (nextEdges.length < maxHops) {
            visited.add(neighbor);
            dfs(neighbor, nextEdges, visited);
            visited.delete(neighbor);
          }
        }
      };
      dfs(src.id, [], new Set([src.id]));

      if (paths.length === 0) continue;

      const allSignals = new Set<SignalKey>();
      let realAmp = 0;
      let imagAmp = 0;

      for (const p of paths) {
        const geo = Math.pow(
          p.reduce((acc, e) => acc * Math.max(0.15, e.subScore), 1),
          1 / p.length
        );
        const hopAtten = Math.pow(0.88, p.length - 1);
        const pathCats = new Set(p.map((e) => SIGNAL_MAP[e.signal].category));
        p.forEach((e) => allSignals.add(e.signal));

        // Coherent phase (0 rad) if multi-category, decoherent phase (1.4 rad) if single-category
        const phase = pathCats.size >= 2 ? 0.15 : 1.45;
        const mag = (geo * hopAtten) / Math.sqrt(paths.length);
        realAmp += mag * Math.cos(phase);
        imagAmp += mag * Math.sin(phase);
      }

      const categories = Array.from(new Set(Array.from(allSignals).map((s) => SIGNAL_MAP[s].category)));
      const constructiveAmplitude = Number(
        Math.min(1, Math.sqrt(realAmp * realAmp + imagAmp * imagAmp)).toFixed(3)
      );

      let prob = Math.min(99.2, constructiveAmplitude * constructiveAmplitude * 100);
      const singleCategoryCapped = categories.length <= 1;
      if (singleCategoryCapped) {
        prob = Math.min(48.0, prob);
      }

      const verdict: QuantumHypothesis['verdict'] =
        !singleCategoryCapped && prob >= 72
          ? 'HIGH_CONVERGENCE'
          : !singleCategoryCapped && prob >= 45
            ? 'MODERATE_CONVERGENCE'
            : 'DECOHERENT_NOISE';

      hypotheses.push({
        id: `HYP-${src.id}-${dst.id}`,
        targetPair: `${src.label} ↔ ${nodeById.get(dst.id)?.label ?? dst.id}`,
        sourceNodeId: src.id,
        targetNodeId: dst.id,
        pathCount: paths.length,
        signalsConverging: Array.from(allSignals),
        categoriesConverging: categories,
        constructiveAmplitude,
        collapsedProbabilityPct: Number(prob.toFixed(1)),
        singleCategoryCapped,
        verdict,
      });
    }
  }

  return hypotheses
    .sort((a, b) => b.collapsedProbabilityPct - a.collapsedProbabilityPct)
    .slice(0, 18);
}

/**
 * Cross-case pattern scanner: compares the active case against all other cases in
 * the database across PGP keys, clearnet handles, PRNU sensor seeds, wallets,
 * stylometry, and circadian timezone cohorts.
 */
export function scanCrossCasePatterns(
  targetCase: ForensicCase,
  allCases: ForensicCase[]
): CrossCasePivot[] {
  const pivots: CrossCasePivot[] = [];

  const targetWallets = new Set(
    targetCase.nodes.filter((n) => n.type === 'Wallet').map((n) => n.label.toLowerCase())
  );

  for (const other of allCases) {
    if (other.id === targetCase.id) continue;

    // 1. OPSEC / PGP / Clearnet Handle Pivot
    const opsec = analyzeOpsecPgpPivot({
      aliasA: targetCase.primaryAlias,
      pgpFingerprintA: targetCase.opsecPair.pgpFingerprintA,
      clearnetHandlesA: targetCase.opsecPair.clearnetHandlesA,
      aliasB: other.primaryAlias,
      pgpFingerprintB: other.opsecPair.pgpFingerprintA,
      clearnetHandlesB: other.opsecPair.clearnetHandlesA,
    });

    if (opsec.pgpExactMatch || opsec.pgpSubkeyPrefixMatch) {
      pivots.push({
        otherCaseId: other.id,
        otherCaseCode: other.code,
        otherCaseTitle: other.title,
        pivotType: 'PGP_KEY',
        strength: opsec.compositeScore,
        evidenceSummary: opsec.pgpExactMatch
          ? `Exact PGP fingerprint match with ${other.code} (${other.primaryAlias}).`
          : `Shared 8-char PGP subkey prefix with ${other.code} (${other.primaryAlias}).`,
      });
    }

    if (opsec.sharedClearnetHandles.length > 0) {
      pivots.push({
        otherCaseId: other.id,
        otherCaseCode: other.code,
        otherCaseTitle: other.title,
        pivotType: 'CLEARNET_HANDLE',
        strength: 0.86,
        evidenceSummary: `Shared clearnet handle(s): ${opsec.sharedClearnetHandles.join(', ')}.`,
      });
    }

    // 2. PRNU Sensor Seed Overlap
    if (
      targetCase.prnuSeedA === other.prnuSeedA ||
      targetCase.prnuSeedA === other.prnuSeedB ||
      targetCase.prnuSeedB === other.prnuSeedA ||
      targetCase.prnuSeedB === other.prnuSeedB
    ) {
      pivots.push({
        otherCaseId: other.id,
        otherCaseCode: other.code,
        otherCaseTitle: other.title,
        pivotType: 'PRNU_SENSOR',
        strength: 0.94,
        evidenceSummary: `Matching silicon PRNU sensor fingerprint seed detected in ${other.code}.`,
      });
    }

    // 3. Wallet Address Overlap
    const sharedWallets = other.nodes
      .filter((n) => n.type === 'Wallet' && targetWallets.has(n.label.toLowerCase()))
      .map((n) => n.label);
    if (sharedWallets.length > 0) {
      pivots.push({
        otherCaseId: other.id,
        otherCaseCode: other.code,
        otherCaseTitle: other.title,
        pivotType: 'WALLET_OVERLAP',
        strength: 0.92,
        evidenceSummary: `Shared cryptocurrency wallet node(s): ${sharedWallets.join(', ')}.`,
      });
    }

    // 4. Cross-Case Stylometry Cadence
    const stylo = analyzeStylometry(
      targetCase.stylometryPair.sampleAText,
      other.stylometryPair.sampleAText
    );
    if (stylo.compositeScore >= 0.72) {
      pivots.push({
        otherCaseId: other.id,
        otherCaseCode: other.code,
        otherCaseTitle: other.title,
        pivotType: 'STYLOMETRY_CADENCE',
        strength: stylo.compositeScore,
        evidenceSummary: `High linguistic cadence similarity (${(stylo.compositeScore * 100).toFixed(1)}%) between ${targetCase.primaryAlias} and ${other.primaryAlias}.`,
      });
    }

    // 5. Circadian Timezone Cohort Alignment
    const circA = analyzeCircadianRhythm(targetCase.circadianHoursUtc);
    const circB = analyzeCircadianRhythm(other.circadianHoursUtc);
    if (
      circA.inferredUtcOffsetHours === circB.inferredUtcOffsetHours &&
      circA.confidenceScore >= 0.65 &&
      circB.confidenceScore >= 0.65
    ) {
      pivots.push({
        otherCaseId: other.id,
        otherCaseCode: other.code,
        otherCaseTitle: other.title,
        pivotType: 'TIMEZONE_COHORTS',
        strength: Number(((circA.confidenceScore + circB.confidenceScore) / 2).toFixed(3)),
        evidenceSummary: `Both cases share inferred operator timezone ${circA.inferredTimezoneLabel}.`,
      });
    }
  }

  return pivots.sort((a, b) => b.strength - a.strength);
}

/**
 * Extracts passive victim-protection & asset-recovery leads (escrow wallets,
 * impersonated handles, logistics corridors, and crypto bridge traces).
 */
export function extractVictimRecoveryLeads(forensicCase: ForensicCase): VictimRecoveryLead[] {
  const leads: VictimRecoveryLead[] = [];

  for (const node of forensicCase.nodes) {
    if (node.type === 'Wallet') {
      leads.push({
        id: `LEAD-${node.id}`,
        category: 'ESCROW_WALLET',
        severity: 'HIGH',
        title: `Traceable Wallet Endpoint: ${node.label}`,
        detail: `Observed on ${node.platform} (${node.firstSeenUtc.slice(0, 10)} → ${node.lastSeenUtc.slice(0, 10)}). Suitable for lawful exchange freeze/tracing request.`,
        sourceSha256: node.sourceSha256,
      });
    } else if (node.type === 'LogisticsHub') {
      leads.push({
        id: `LEAD-${node.id}`,
        category: 'LOGISTICS_CORRIDOR',
        severity: 'MEDIUM',
        title: `Postal / Logistics Hub Indicator: ${node.label}`,
        detail: `Corridor observed on ${node.platform}. Cross-reference with lawful carrier/customs intelligence.`,
        sourceSha256: node.sourceSha256,
      });
    }
  }

  if (forensicCase.cryptoSample.depositAmountUsd > 0) {
    leads.push({
      id: `LEAD-BRIDGE-${forensicCase.cryptoSample.id}`,
      category: 'CRYPTO_BRIDGE_TRACE',
      severity: 'HIGH',
      title: `Cross-Chain Bridge Flow: ${forensicCase.cryptoSample.sourceChain} → ${forensicCase.cryptoSample.targetChain}`,
      detail: `${forensicCase.cryptoSample.sourceAddress} → ${forensicCase.cryptoSample.targetAddress} (\$${forensicCase.cryptoSample.depositAmountUsd.toLocaleString()} → \$${forensicCase.cryptoSample.withdrawalAmountUsd.toLocaleString()}) via ${forensicCase.cryptoSample.bridgeProtocol}.`,
      sourceSha256: forensicCase.nodes[0]?.sourceSha256 ?? 'N/A',
    });
  }

  return leads.slice(0, 12);
}

/**
 * Runs the full Quantum-Inspired Superposition & Multi-Loop Pattern Scanner
 * on a forensic case, optionally cross-referencing all other cases in storage.
 */
export function runQuantumLoopScan(
  forensicCase: ForensicCase,
  allCases: ForensicCase[] = [forensicCase]
): QuantumLoopScanResult {
  const detectedLoops = enumerateForensicLoops(forensicCase.nodes, forensicCase.edges);
  const hypotheses = evaluateHypothesisSuperposition(forensicCase.nodes, forensicCase.edges);
  const crossCasePivots = scanCrossCasePatterns(forensicCase, allCases);
  const victimRecoveryLeads = extractVictimRecoveryLeads(forensicCase);

  const fusion = computeBayesianFusion(forensicCase.signalScores);

  // Compute 8-signal entanglement coupling matrix
  const entanglementMatrix: SignalEntanglementCell[] = [];
  for (let i = 0; i < EIGHT_SIGNALS.length; i++) {
    for (let j = i + 1; j < EIGHT_SIGNALS.length; j++) {
      const sigA = EIGHT_SIGNALS[i];
      const sigB = EIGHT_SIGNALS[j];
      const scoreA = forensicCase.signalScores[sigA.key];
      const scoreB = forensicCase.signalScores[sigB.key];
      const coupling = Math.sqrt(Math.max(0, scoreA) * Math.max(0, scoreB));
      entanglementMatrix.push({
        signalA: sigA.key,
        signalB: sigB.key,
        couplingScore: Number(coupling.toFixed(3)),
      });
    }
  }
  entanglementMatrix.sort((a, b) => b.couplingScore - a.couplingScore);

  const coherentLoops = detectedLoops.filter((l) => l.interferenceMode !== 'DESTRUCTIVE').length;
  const coherenceIndex =
    detectedLoops.length > 0
      ? Number((coherentLoops / detectedLoops.length).toFixed(3))
      : Number((fusion.corroboratingCategories / 6).toFixed(3));

  // Grover-style amplitude amplification over Bayesian posterior when multi-loop corroboration exists
  const loopBoost = detectedLoops.some((l) => l.interferenceMode === 'CONSTRUCTIVE') ? 3.2 : 0;
  const singleCategoryCapped = fusion.corroborationStatus === 'SINGLE_SIGNAL_CAPPED';
  const groverAmplifiedPosteriorPct = singleCategoryCapped
    ? Math.min(48.0, fusion.bayesianPosterior)
    : Number(Math.min(99.4, fusion.bayesianPosterior + loopBoost).toFixed(1));

  return {
    caseId: forensicCase.id,
    caseCode: forensicCase.code,
    scannedUtc: new Date().toISOString(),
    totalHypothesesEvaluated: hypotheses.length + detectedLoops.length,
    closedLoopsDetected: detectedLoops.length,
    coherenceIndex,
    groverAmplifiedPosteriorPct,
    singleCategoryCapped,
    detectedLoops,
    hypotheses,
    crossCasePivots,
    victimRecoveryLeads,
    entanglementMatrix: entanglementMatrix.slice(0, 12),
  };
}
