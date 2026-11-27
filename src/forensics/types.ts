export type SignalKey =
  | 'crypto'
  | 'stylometry'
  | 'prnu'
  | 'pdqExif'
  | 'gnn'
  | 'circadian'
  | 'logistics'
  | 'opsec';

export type SignalCategory = 'financial' | 'linguistic' | 'visual_hardware' | 'structural' | 'temporal_spatial' | 'cryptographic_opsec';

export interface SignalDefinition {
  key: SignalKey;
  label: string;
  shortLabel: string;
  weight: number; // 0 to 1, sum across 8 signals = 1.00
  category: SignalCategory;
  workerPath: string;
  natsTopic: NatsTopic;
  methodology: string;
}

export type NatsTopic =
  | 'artifact.text'
  | 'artifact.media'
  | 'artifact.crypto'
  | 'artifact.opsec';

export type GraphNodeType =
  | 'Alias'
  | 'Market'
  | 'Wallet'
  | 'PGPKey'
  | 'DeviceSensor'
  | 'LogisticsHub';

export interface ForensicNode {
  id: string;
  label: string;
  type: GraphNodeType;
  platform: string;
  firstSeenUtc: string;
  lastSeenUtc: string;
  sourceSha256: string;
  metadata: Record<string, string>;
}

export interface ForensicEdge {
  id: string;
  source: string;
  target: string;
  relation: string;
  signal: SignalKey;
  subScore: number; // 0 to 1
  sourceSha256: string;
  utcTimestamp: string;
  explanation: string;
  multiHop?: boolean;
}

export type SafetyDisposition = 'PASSED_SEALED' | 'DROPPED_IN_RAM';

export interface CustodyAuditRecord {
  id: string;
  utcTimestamp: string;
  sourceChannel: string;
  artifactType: 'text' | 'media' | 'crypto' | 'opsec';
  natsTopic: NatsTopic;
  summary: string;
  sha256Digest: string;
  pdqHash256?: string;
  disposition: SafetyDisposition;
  bytesWrittenToDisk: number;
  linkedEntityId?: string;
  rawCanonicalPayload: string;
}

export interface SignalScores {
  crypto: number;
  stylometry: number;
  prnu: number;
  pdqExif: number;
  gnn: number;
  circadian: number;
  logistics: number;
  opsec: number;
}

export interface BayesianFusionResult {
  weightedComposite: number; // 0 to 100
  bayesianPosterior: number; // 0 to 100
  corroboratingSignals: number;
  corroboratingCategories: number;
  corroborationStatus: 'HIGH_CORROBORATED' | 'MODERATE_CORROBORATED' | 'SINGLE_SIGNAL_CAPPED' | 'INSUFFICIENT';
  humanReviewNote: string;
  contributions: Array<{
    key: SignalKey;
    label: string;
    weight: number;
    score: number;
    weightedContribution: number;
  }>;
}

export interface CryptoBridgeSample {
  id: string;
  label: string;
  sourceChain: 'BTC' | 'ETH' | 'TRX' | 'ARB' | 'MATIC';
  targetChain: 'BTC' | 'ETH' | 'TRX' | 'ARB' | 'MATIC';
  sourceAddress: string;
  targetAddress: string;
  depositAmountUsd: number;
  withdrawalAmountUsd: number;
  depositUtc: string;
  withdrawalUtc: string;
  bridgeProtocol: string;
  sharedClusterTag: boolean;
  sameNoncePattern: boolean;
}

export interface LogisticsReviewSample {
  id: string;
  vendorAlias: string;
  marketplace: string;
  reviewText: string;
}

export interface ForensicCase {
  id: string;
  code: string;
  title: string;
  classification: string;
  summary: string;
  datasetOrigin: string;
  createdUtc: string;
  primaryAlias: string;
  migratedAliases: string[];
  signalScores: SignalScores;
  nodes: ForensicNode[];
  edges: ForensicEdge[];
  auditLog: CustodyAuditRecord[];
  stylometryPair: {
    sampleALabel: string;
    sampleAText: string;
    sampleBLabel: string;
    sampleBText: string;
  };
  cryptoSample: CryptoBridgeSample;
  circadianHoursUtc: number[];
  logisticsReviews: LogisticsReviewSample[];
  opsecPair: {
    aliasA: string;
    pgpFingerprintA: string;
    clearnetHandlesA: string[];
    aliasB: string;
    pgpFingerprintB: string;
    clearnetHandlesB: string[];
  };
  prnuSeedA: number;
  prnuSeedB: number;
}
