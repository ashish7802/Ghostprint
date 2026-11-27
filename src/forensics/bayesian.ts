import type { BayesianFusionResult, SignalDefinition, SignalKey, SignalScores } from './types';

/**
 * Exact 8-Signal Attribution Model from GhostPrint v2 Figure 3 (Total = 100%).
 */
export const EIGHT_SIGNALS: readonly SignalDefinition[] = [
  {
    key: 'crypto',
    label: 'Crypto & Cross-Chain',
    shortLabel: 'Crypto',
    weight: 0.22,
    category: 'financial',
    workerPath: 'workers/crypto/',
    natsTopic: 'artifact.crypto',
    methodology: 'GraphSense UTXO/account clustering + EVM/UTXO bridge timing & value correlation',
  },
  {
    key: 'stylometry',
    label: 'Stylometry + Anti-LLM',
    shortLabel: 'Stylometry',
    weight: 0.18,
    category: 'linguistic',
    workerPath: 'workers/stylometry/',
    natsTopic: 'artifact.text',
    methodology: "Burrows' Delta function-word z-scores + character 3-gram cadence & cross-lingual embeddings",
  },
  {
    key: 'prnu',
    label: 'PRNU Camera Sensor DNA',
    shortLabel: 'PRNU DNA',
    weight: 0.16,
    category: 'visual_hardware',
    workerPath: 'workers/prnu/',
    natsTopic: 'artifact.media',
    methodology: 'In-memory silicon Photo Response Non-Uniformity high-pass noise residual & PCE correlation',
  },
  {
    key: 'pdqExif',
    label: 'PDQ Visual + EXIF',
    shortLabel: 'PDQ + EXIF',
    weight: 0.12,
    category: 'visual_hardware',
    workerPath: 'workers/pdq_exif/',
    natsTopic: 'artifact.media',
    methodology: 'Meta ThreatExchange 256-bit PDQ perceptual hash Hamming distance + ExifTool profile',
  },
  {
    key: 'gnn',
    label: 'GNN Multi-Hop Score',
    shortLabel: 'GNN Multi-Hop',
    weight: 0.12,
    category: 'structural',
    workerPath: 'workers/gnn/',
    natsTopic: 'artifact.opsec',
    methodology: 'PyTorch Geometric heterogeneous GNN link prediction over Neo4j GDS subgraphs',
  },
  {
    key: 'circadian',
    label: 'Circadian / Timezone',
    shortLabel: 'Circadian',
    weight: 0.08,
    category: 'temporal_spatial',
    workerPath: 'workers/circadian/',
    natsTopic: 'artifact.text',
    methodology: 'Von Mises circular UTC activity distribution & sleep-trough timezone inference',
  },
  {
    key: 'logistics',
    label: 'Logistics & Packaging',
    shortLabel: 'Logistics',
    weight: 0.07,
    category: 'temporal_spatial',
    workerPath: 'workers/logistics/',
    natsTopic: 'artifact.text',
    methodology: 'Tactical NLP extraction of transit windows, postal origins, stealth packaging & drop cycles',
  },
  {
    key: 'opsec',
    label: 'OPSEC & Clearnet Links',
    shortLabel: 'OPSEC/PGP',
    weight: 0.05,
    category: 'cryptographic_opsec',
    workerPath: 'workers/opsec/',
    natsTopic: 'artifact.opsec',
    methodology: 'GnuPG fingerprint & subkey matching + passive Sherlock / OnionScan-style handle pivoting',
  },
] as const;

export const SIGNAL_MAP: Record<SignalKey, SignalDefinition> = EIGHT_SIGNALS.reduce(
  (acc, sig) => {
    acc[sig.key] = sig;
    return acc;
  },
  {} as Record<SignalKey, SignalDefinition>
);

function clamp01(val: number): number {
  if (!Number.isFinite(val)) return 0;
  return Math.max(0, Math.min(1, val));
}

/**
 * Stage 5 Bayesian Multi-Signal Fusion Scorer.
 * Evaluates weighted signal contributions and applies Bayesian log-odds updating
 * with strict multi-vector corroboration guardrails so single-signal overlaps
 * cannot produce high-confidence attributions.
 */
export function computeBayesianFusion(scores: SignalScores): BayesianFusionResult {
  const activeThreshold = 0.45;
  const activeCategories = new Set<string>();
  let corroboratingSignals = 0;

  // Prior odds: conservative 10% prior probability that two disparate aliases are the same actor
  const priorProb = 0.1;
  let logOdds = Math.log(priorProb / (1 - priorProb));

  let weightedSum = 0;
  const contributions = EIGHT_SIGNALS.map((sig) => {
    const score = clamp01(scores[sig.key]);
    const weightedContribution = score * sig.weight * 100;
    weightedSum += weightedContribution;

    if (score >= activeThreshold) {
      corroboratingSignals += 1;
      activeCategories.add(sig.category);
    }

    // Calibrated likelihood ratio scaled by the signal's architectural weight
    // Neutral score ~0.35 leaves log-odds roughly unchanged; high score boosts odds, very low slightly attenuates
    const likelihoodFactor = (score - 0.32) * (sig.weight * 12.5);
    logOdds += likelihoodFactor;

    return {
      key: sig.key,
      label: sig.label,
      weight: sig.weight,
      score,
      weightedContribution: Number(weightedContribution.toFixed(2)),
    };
  });

  const rawPosterior = (1 / (1 + Math.exp(-logOdds))) * 100;
  const corroboratingCategories = activeCategories.size;

  let bayesianPosterior = rawPosterior;
  let corroborationStatus: BayesianFusionResult['corroborationStatus'] = 'INSUFFICIENT';
  let humanReviewNote =
    'Insufficient independent passive signals. Retain as unlinked intelligence pending further collection.';

  if (corroboratingCategories <= 1 && corroboratingSignals > 0) {
    // Hard anti-false-positive guardrail: Stage 5 requires multi-vector corroboration
    bayesianPosterior = Math.min(rawPosterior, 48.0);
    corroborationStatus = 'SINGLE_SIGNAL_CAPPED';
    humanReviewNote =
      'Single-category overlap capped below attribution threshold to prevent false positives. Corroborate across a second independent forensic vector.';
  } else if (corroboratingCategories >= 3 && bayesianPosterior >= 78) {
    corroborationStatus = 'HIGH_CORROBORATED';
    humanReviewNote =
      'Multi-vector corroboration achieved across three or more independent forensic categories. Ready for human-in-the-loop analyst review and dossier compilation.';
  } else if (corroboratingCategories >= 2 && bayesianPosterior >= 50) {
    corroborationStatus = 'MODERATE_CORROBORATED';
    humanReviewNote =
      'Corroborated across two independent forensic categories. Recommended for targeted passive archival expansion before legal escalation.';
  }

  return {
    weightedComposite: Number(weightedSum.toFixed(1)),
    bayesianPosterior: Number(Math.min(99.4, Math.max(1.0, bayesianPosterior)).toFixed(1)),
    corroboratingSignals,
    corroboratingCategories,
    corroborationStatus,
    humanReviewNote,
    contributions,
  };
}
