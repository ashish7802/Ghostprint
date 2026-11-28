import type { LifecycleMonitorSnapshot, WatchlistRule } from '../forensics/footprintMonitor';
import type { GraphRagQueryResult } from '../forensics/gnnGraphRag';
import type { QuantumLoopScanResult } from '../forensics/quantumLoopScanner';
import type { Stix21Bundle } from '../forensics/stixExporter';
import type {
  BayesianFusionResult,
  CustodyAuditRecord,
  ForensicCase,
  ForensicEdge,
  ForensicNode,
  SignalScores,
} from '../forensics/types';

export interface ServerSignedDossierResponse {
  signatureId: string;
  fileName: string;
  generatedUtc: string;
  documentSha256: string;
  ed25519Signature: string;
  publicKeyPem: string;
  publicKeyFingerprint: string;
  canonicalManifest: string;
  sealedArtifactsCount: number;
  droppedInRamCount: number;
  posteriorPct: number;
  auditRecordIds: string[];
  pdfBase64: string;
}

export interface AuditVerificationResponse {
  totalRecords: number;
  validRecords: number;
  invalidRecordIds: string[];
  immutabilityTriggersActive: boolean;
  verifiedUtc: string;
}

export interface IngestArtifactRequest {
  caseId: string;
  sourceChannel: string;
  artifactType: 'text' | 'media' | 'crypto' | 'opsec';
  entityLabel: string;
  payloadText: string;
  simulateBlocklistHit?: boolean;
  mediaBase64?: string;
}

export interface IngestArtifactResponse {
  auditRecord: CustodyAuditRecord;
  newNode?: ForensicNode;
  newEdge?: ForensicEdge;
  stage2Reason: string;
  forensicCase: ForensicCase;
}

export interface ThreatIntelPushResult {
  platform: 'OpenCTI' | 'MISP';
  pushed: boolean;
  statusCode: number;
  message: string;
}

class ApiError extends Error {
  public readonly status: number;
  public readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
  });

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new ApiError(
      res.status,
      typeof data?.error === 'string' ? data.error : `HTTP_${res.status}`,
      typeof data?.message === 'string' ? data.message : `Request failed with HTTP ${res.status}`
    );
  }
  return data as T;
}

export async function fetchCases(): Promise<ForensicCase[]> {
  const data = await requestJson<{ cases: ForensicCase[] }>('/api/v1/cases');
  return data.cases;
}

export async function fetchLifecycleMonitor(
  caseId: string
): Promise<{ snapshot: LifecycleMonitorSnapshot; rules: WatchlistRule[] }> {
  return requestJson(`/api/v1/cases/${encodeURIComponent(caseId)}/monitor`);
}

export async function createWatchlistRule(
  caseId: string,
  payload: {
    indicatorType: WatchlistRule['indicatorType'];
    indicatorValue: string;
    label?: string;
  }
): Promise<WatchlistRule> {
  const data = await requestJson<{ rule: WatchlistRule }>(
    `/api/v1/cases/${encodeURIComponent(caseId)}/watchlist`,
    {
      method: 'POST',
      body: JSON.stringify(payload),
    }
  );
  return data.rule;
}

export async function runMonitorSweep(
  caseId: string
): Promise<{ snapshot: LifecycleMonitorSnapshot; rules: WatchlistRule[] }> {
  return requestJson(`/api/v1/cases/${encodeURIComponent(caseId)}/monitor/sweep`, {
    method: 'POST',
  });
}

export async function deleteWatchlistRule(caseId: string, ruleId: string): Promise<void> {
  await requestJson(`/api/v1/cases/${encodeURIComponent(caseId)}/watchlist/${encodeURIComponent(ruleId)}`, {
    method: 'DELETE',
  });
}

export async function fetchQuantumLoopScan(caseId: string): Promise<QuantumLoopScanResult> {
  const data = await requestJson<{ scan: QuantumLoopScanResult }>(
    `/api/v1/cases/${encodeURIComponent(caseId)}/quantum-scan`
  );
  return data.scan;
}

export async function runGlobalQuantumScan(): Promise<{
  scannedCases: number;
  scannedUtc: string;
  scans: QuantumLoopScanResult[];
}> {
  return requestJson('/api/v1/scan/global', { method: 'POST' });
}

export async function runGraphRagQuery(
  caseId: string,
  query: string
): Promise<GraphRagQueryResult> {
  const data = await requestJson<{ result: GraphRagQueryResult }>(
    `/api/v1/graph/${encodeURIComponent(caseId)}/query`,
    {
      method: 'POST',
      body: JSON.stringify({ query }),
    }
  );
  return data.result;
}

export async function updateCaseScores(
  caseId: string,
  signalScores: SignalScores
): Promise<{ forensicCase: ForensicCase; fusion: BayesianFusionResult }> {
  return requestJson<{ forensicCase: ForensicCase; fusion: BayesianFusionResult }>(
    `/api/v1/cases/${encodeURIComponent(caseId)}/scores`,
    {
      method: 'PATCH',
      body: JSON.stringify({ signalScores }),
    }
  );
}

export async function ingestArtifact(
  payload: IngestArtifactRequest
): Promise<IngestArtifactResponse> {
  return requestJson<IngestArtifactResponse>('/api/v1/ingest', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function ingestCsvArchive(
  caseId: string,
  csvText: string
): Promise<{
  ingestedCount: number;
  records: CustodyAuditRecord[];
  forensicCase: ForensicCase;
}> {
  return requestJson('/api/v1/ingest/csv', {
    method: 'POST',
    body: JSON.stringify({ caseId, csvText }),
  });
}

export async function verifyAuditLedger(caseId: string): Promise<AuditVerificationResponse> {
  const data = await requestJson<{ verification: AuditVerificationResponse }>(
    `/api/v1/audit/verify?caseId=${encodeURIComponent(caseId)}`
  );
  return data.verification;
}

export async function exportServerSignedPdf(
  caseId: string
): Promise<ServerSignedDossierResponse> {
  return requestJson<ServerSignedDossierResponse>('/api/v1/export/pdf', {
    method: 'POST',
    body: JSON.stringify({ caseId }),
  });
}

export async function verifyServerPdfSignature(
  canonicalManifest: string,
  ed25519Signature: string
): Promise<{
  valid: boolean;
  recomputedSha256: string;
  publicKeyFingerprint: string;
  verifiedUtc: string;
}> {
  return requestJson('/api/v1/export/verify', {
    method: 'POST',
    body: JSON.stringify({ canonicalManifest, ed25519Signature }),
  });
}

export async function fetchServerStixBundle(
  caseId: string,
  targetPlatform: 'OpenCTI' | 'MISP'
): Promise<Stix21Bundle> {
  const data = await requestJson<{ bundle: Stix21Bundle }>('/api/v1/export/stix', {
    method: 'POST',
    body: JSON.stringify({ caseId, targetPlatform, pushLive: false }),
  });
  return data.bundle;
}

export async function pushStixToExternalPlatform(
  caseId: string,
  targetPlatform: 'OpenCTI' | 'MISP'
): Promise<{ bundle: Stix21Bundle; pushResult: ThreatIntelPushResult }> {
  const res = await fetch('/api/v1/export/stix', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ caseId, targetPlatform, pushLive: true }),
  });
  const data = await res.json().catch(() => ({}));
  if (data && data.pushResult) {
    return data as { bundle: Stix21Bundle; pushResult: ThreatIntelPushResult };
  }
  throw new ApiError(
    res.status,
    typeof data?.error === 'string' ? data.error : `HTTP_${res.status}`,
    typeof data?.message === 'string' ? data.message : `Push failed with HTTP ${res.status}`
  );
}

export function triggerBase64PdfDownload(pdfBase64: string, fileName: string): void {
  const binaryString = atob(pdfBase64);
  const bytes = new Uint8Array(binaryString.length);
  for (let i = 0; i < binaryString.length; i++) {
    bytes[i] = binaryString.charCodeAt(i);
  }
  const blob = new Blob([bytes], { type: 'application/pdf' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = fileName;
  a.click();
  URL.revokeObjectURL(url);
}
