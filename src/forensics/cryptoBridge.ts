import type { CryptoBridgeSample } from './types';

export interface CryptoCorrelationResult {
  compositeScore: number; // 0..1
  amountDeltaPct: number;
  latencyMinutes: number;
  valueMatchScore: number;
  temporalWindowScore: number;
  clusterHeuristicsScore: number;
  verdict: 'HIGH_BRIDGE_CORRELATION' | 'PROBABLE_CROSS_CHAIN_HOP' | 'UNCORRELATED';
  explanation: string;
}

/**
 * Cross-Chain Crypto & Bridge Timing Correlation Worker (workers/crypto/)
 * Models GraphSense UTXO/account clustering + arXiv 2025 cross-chain bridge
 * value-matching and temporal latency correlation.
 */
export function correlateCrossChainBridge(sample: CryptoBridgeSample): CryptoCorrelationResult {
  const depTime = Date.parse(sample.depositUtc);
  const wdrTime = Date.parse(sample.withdrawalUtc);
  const rawLatencyMin = (wdrTime - depTime) / 60000;
  const latencyMinutes = Number(Math.max(0, rawLatencyMin).toFixed(1));

  // If withdrawal occurs before deposit, impossible causal bridge link
  if (rawLatencyMin < 0 || sample.depositAmountUsd <= 0 || sample.withdrawalAmountUsd <= 0) {
    return {
      compositeScore: 0.02,
      amountDeltaPct: 100,
      latencyMinutes,
      valueMatchScore: 0,
      temporalWindowScore: 0,
      clusterHeuristicsScore: 0,
      verdict: 'UNCORRELATED',
      explanation: 'Withdrawal timestamp precedes deposit or invalid amounts; causal cross-chain bridge link rejected.',
    };
  }

  // Expected bridge fee/slippage typically 0.1% - 2.5%
  const amountDeltaPct = Number(
    (Math.abs(sample.depositAmountUsd - sample.withdrawalAmountUsd) / sample.depositAmountUsd * 100).toFixed(2)
  );
  // Withdrawal slightly less than deposit (bridge fee) scores highest
  const feeConsistent = sample.withdrawalAmountUsd <= sample.depositAmountUsd * 1.002;
  const valueMatchScore = feeConsistent
    ? Math.max(0, Math.min(1, Math.exp(-Math.max(0, amountDeltaPct - 0.6) / 3.2)))
    : Math.max(0, Math.min(0.45, Math.exp(-amountDeltaPct / 2.0)));

  // Typical bridge settlement window: 1 to 45 minutes scores highest, decays over 6 hours
  const temporalWindowScore =
    latencyMinutes <= 45
      ? Math.max(0.75, 1 - latencyMinutes / 180)
      : Math.max(0, Math.exp(-(latencyMinutes - 45) / 140));

  const clusterHeuristicsScore =
    (sample.sharedClusterTag ? 0.65 : 0.15) + (sample.sameNoncePattern ? 0.35 : 0.05);

  const compositeScore = Number(
    Math.min(
      0.99,
      valueMatchScore * 0.45 + temporalWindowScore * 0.33 + Math.min(1, clusterHeuristicsScore) * 0.22
    ).toFixed(3)
  );

  let verdict: CryptoCorrelationResult['verdict'] = 'UNCORRELATED';
  if (compositeScore >= 0.78) {
    verdict = 'HIGH_BRIDGE_CORRELATION';
  } else if (compositeScore >= 0.5) {
    verdict = 'PROBABLE_CROSS_CHAIN_HOP';
  }

  const explanation = `${sample.sourceChain} -> ${sample.targetChain} via ${sample.bridgeProtocol}: Δvalue ${amountDeltaPct}% within ${latencyMinutes} min settlement window${sample.sharedClusterTag ? ' with GraphSense TagPack cluster overlap' : ''}.`;

  return {
    compositeScore,
    amountDeltaPct,
    latencyMinutes,
    valueMatchScore: Number(valueMatchScore.toFixed(3)),
    temporalWindowScore: Number(temporalWindowScore.toFixed(3)),
    clusterHeuristicsScore: Number(Math.min(1, clusterHeuristicsScore).toFixed(3)),
    verdict,
    explanation,
  };
}
