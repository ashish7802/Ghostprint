import { useEffect, useState } from 'react';
import { ArrowRight, CheckCircle2, ShieldAlert, ShieldCheck } from 'lucide-react';
import {
  SYNTHETIC_PDQ_BLOCKLIST,
  computePdqHash256,
  evaluateRamSafetyGate,
  generateSyntheticSensorFrame,
} from '../forensics/prnuPdq';
import { sha256Hex } from '../forensics/stixExporter';
import type {
  CustodyAuditRecord,
  ForensicCase,
  ForensicEdge,
  ForensicNode,
  NatsTopic,
} from '../forensics/types';

interface IngestionGateViewProps {
  forensicCase: ForensicCase;
  onArtifactProcessed: (payload: {
    auditRecord: CustodyAuditRecord;
    newNode?: ForensicNode;
    newEdge?: ForensicEdge;
  }) => void;
}

interface PipelineRunResult {
  stage1Source: string;
  stage2Disposition: 'PASSED_SEALED' | 'DROPPED_IN_RAM';
  stage2BytesToDisk: number;
  stage2Reason: string;
  sha256: string;
  pdqHash?: string;
  natsTopic: NatsTopic;
  utcTimestamp: string;
  linkedSummary: string;
}

const DEFAULT_ENTITY_BY_TYPE: Record<'text' | 'media' | 'crypto' | 'opsec', string> = {
  media: 'PRNU-SENSOR-NEW-04',
  crypto: '0x4b81...f92e (MATIC)',
  text: 'PostNL Corridor Note',
  opsec: 'PGP Subkey 7A19 B03C',
};

export function IngestionGateView({
  forensicCase,
  onArtifactProcessed,
}: IngestionGateViewProps) {
  const [sourceChannel, setSourceChannel] = useState('Public Telegram Channel (Telethon Collector)');
  const [artifactType, setArtifactType] = useState<'text' | 'media' | 'crypto' | 'opsec'>('media');
  const [entityLabel, setEntityLabel] = useState(DEFAULT_ENTITY_BY_TYPE.media);
  const [payloadText, setPayloadText] = useState(
    'Observed public storefront catalog photo (EXIF stripped) — evaluate 256-bit Meta PDQ hash in volatile RAM before sealing.'
  );
  const [simulateBlocklistHit, setSimulateBlocklistHit] = useState(false);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [lastRun, setLastRun] = useState<PipelineRunResult | null>(null);

  useEffect(() => {
    setLastRun(null);
    setValidationError(null);
  }, [forensicCase.id]);

  const handleIngest = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedPayload = payloadText.trim();
    const trimmedLabel = entityLabel.trim();

    if (!trimmedPayload || !trimmedLabel) {
      setValidationError('Both an artifact label and passive public payload are required.');
      return;
    }
    setValidationError(null);

    const utcTimestamp = new Date().toISOString();
    const natsTopic: NatsTopic =
      artifactType === 'media'
        ? 'artifact.media'
        : artifactType === 'crypto'
          ? 'artifact.crypto'
          : artifactType === 'opsec'
            ? 'artifact.opsec'
            : 'artifact.text';

    const rawCanonicalPayload = `case=${forensicCase.code};type=${artifactType};label=${trimmedLabel};payload=${trimmedPayload}`;
    const sha256 = sha256Hex(`${utcTimestamp}|${sourceChannel}|${rawCanonicalPayload}`);

    let pdqHash: string | undefined;
    let disposition: 'PASSED_SEALED' | 'DROPPED_IN_RAM' = 'PASSED_SEALED';
    let bytesWrittenToDisk = rawCanonicalPayload.length;
    let stage2Reason =
      'Text/structured OSINT artifact sealed with UTC timestamp and SHA-256 digest into append-only PostgreSQL audit log.';

    if (artifactType === 'media') {
      if (simulateBlocklistHit) {
        pdqHash = SYNTHETIC_PDQ_BLOCKLIST[0];
      } else {
        const seed = parseInt(sha256.slice(0, 8), 16) % 100000;
        const syntheticFrame = generateSyntheticSensorFrame(seed, 3, 64);
        pdqHash = computePdqHash256(syntheticFrame, 64);
      }

      const gate = evaluateRamSafetyGate(pdqHash);
      disposition = gate.disposition;
      stage2Reason = gate.reason;
      bytesWrittenToDisk = gate.disposition === 'DROPPED_IN_RAM' ? 0 : rawCanonicalPayload.length;
    }

    const auditId = `AUD-${forensicCase.code.slice(-3)}-${String(forensicCase.auditLog.length + 1).padStart(2, '0')}`;
    const targetPrimaryNode = forensicCase.nodes[0];

    let newNode: ForensicNode | undefined;
    let newEdge: ForensicEdge | undefined;

    if (disposition === 'PASSED_SEALED' && targetPrimaryNode) {
      const nodeId = `n-ingested-${Date.now()}`;
      const nodeType =
        artifactType === 'crypto'
          ? 'Wallet'
          : artifactType === 'media'
            ? 'DeviceSensor'
            : artifactType === 'opsec'
              ? 'PGPKey'
              : 'LogisticsHub';

      newNode = {
        id: nodeId,
        label: trimmedLabel,
        type: nodeType,
        platform: sourceChannel,
        firstSeenUtc: utcTimestamp,
        lastSeenUtc: utcTimestamp,
        sourceSha256: sha256,
        metadata: {
          'NATS Topic': natsTopic,
          'Ingestion Stage': 'Stage 1 -> Stage 4 Verified',
        },
      };

      const signal =
        artifactType === 'crypto'
          ? 'crypto'
          : artifactType === 'media'
            ? 'prnu'
            : artifactType === 'opsec'
              ? 'opsec'
              : 'logistics';

      newEdge = {
        id: `e-ingested-${Date.now()}`,
        source: targetPrimaryNode.id,
        target: nodeId,
        relation:
          artifactType === 'crypto'
            ? 'INGESTED_WALLET_LINK'
            : artifactType === 'media'
              ? 'RAM_PRNU_VERIFIED'
              : artifactType === 'opsec'
                ? 'OPSEC_PIVOT_LINK'
                : 'LOGISTICS_CORROBORATION',
        signal,
        subScore: 0.84,
        sourceSha256: sha256,
        utcTimestamp,
        explanation: `Live passive artifact cleared RAM safety gate and published to ${natsTopic}.`,
      };
    }

    const auditRecord: CustodyAuditRecord = {
      id: auditId,
      utcTimestamp,
      sourceChannel,
      artifactType,
      natsTopic,
      summary:
        disposition === 'DROPPED_IN_RAM'
          ? `Blocked media test (${trimmedLabel}) dropped in volatile RAM — 0 bytes written`
          : `${trimmedLabel}: ${trimmedPayload.slice(0, 92)}`,
      sha256Digest: sha256,
      pdqHash256: pdqHash,
      disposition,
      bytesWrittenToDisk,
      linkedEntityId: newNode?.id,
      rawCanonicalPayload,
    };

    onArtifactProcessed({ auditRecord, newNode, newEdge });

    setLastRun({
      stage1Source: sourceChannel,
      stage2Disposition: disposition,
      stage2BytesToDisk: bytesWrittenToDisk,
      stage2Reason,
      sha256,
      pdqHash,
      natsTopic,
      utcTimestamp,
      linkedSummary:
        disposition === 'DROPPED_IN_RAM'
          ? 'Halted at Stage 2 RAM Safety Firewall. Never published to NATS JetStream or persisted to Neo4j/PostgreSQL media storage.'
          : `Published to NATS topic ${natsTopic}, indexed into Neo4j (${newNode?.label}), and recorded in append-only Chain of Custody (${auditId}).`,
    });
  };

  const droppedCount = forensicCase.auditLog.filter((a) => a.disposition === 'DROPPED_IN_RAM').length;
  const sealedCount = forensicCase.auditLog.filter((a) => a.disposition === 'PASSED_SEALED').length;

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between border-b border-slate-200 pb-4">
        <div>
          <h2 className="font-display text-lg font-bold text-slate-900">
            Stage 1–3 Passive Ingestion & RAM-Only PDQ Safety Firewall
          </h2>
          <p className="text-xs text-slate-500">
            Ingest strictly public OSINT artifacts through isolated non-root collectors and volatile RAM Meta PDQ hash verification
          </p>
        </div>
        <div className="flex items-center gap-5 text-xs">
          <div>
            <span className="text-slate-500">Sealed Artifacts: </span>
            <span className="font-mono font-semibold text-slate-900 tabular-nums">{sealedCount}</span>
          </div>
          <div>
            <span className="text-slate-500">Dropped in RAM (0B Disk): </span>
            <span className="font-mono font-semibold text-red-700 tabular-nums">{droppedCount}</span>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Intake Form */}
        <form
          onSubmit={handleIngest}
          className="rounded-lg border border-slate-200 bg-white p-5 space-y-4 lg:col-span-7"
        >
          <div className="flex items-center justify-between gap-3">
            <h3 className="font-display text-sm font-semibold text-slate-900">
              Submit Passive Public Artifact to Pipeline
            </h3>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => {
                  setArtifactType('media');
                  setEntityLabel('Synthetic Blocklist Test Vector');
                  setPayloadText('Synthetic test binary matching Meta PDQ blocklist hash deadbeef...');
                  setSimulateBlocklistHit(true);
                }}
                className="rounded-md border border-red-200 bg-red-50 px-2.5 py-1 text-xs font-medium text-red-800 hover:bg-red-100 whitespace-nowrap"
              >
                Load RAM Drop Test
              </button>
              <button
                type="button"
                onClick={() => {
                  setArtifactType('crypto');
                  setEntityLabel('0x4b81...f92e (MATIC)');
                  setPayloadText(
                    'Observed public Arbitrum-to-Polygon bridge exit $9,420 matching Kestrel_EU settlement window (11 min).'
                  );
                  setSimulateBlocklistHit(false);
                }}
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap"
              >
                Load Clean Crypto Artifact
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label htmlFor="ingest-source" className="block text-xs font-medium text-slate-600 mb-1">
                Stage 1 Collector Channel
              </label>
              <select
                id="ingest-source"
                value={sourceChannel}
                onChange={(e) => setSourceChannel(e.target.value)}
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900"
              >
                <option value="Public Telegram Channel (Telethon Collector)">
                  Public Telegram Channel (Telethon)
                </option>
                <option value="Tor SOCKS5 Passive .onion Mirror">
                  Tor SOCKS5 Passive .onion Mirror
                </option>
                <option value="Offline Legal Archive (Gwern / CSV)">
                  Offline Legal Archive (Gwern / CSV)
                </option>
                <option value="Public Crypto Ledger (GraphSense)">
                  Public Crypto Ledger (GraphSense)
                </option>
              </select>
            </div>

            <div>
              <label htmlFor="ingest-type" className="block text-xs font-medium text-slate-600 mb-1">
                Artifact Class & NATS Subject
              </label>
              <select
                id="ingest-type"
                value={artifactType}
                onChange={(e) => {
                  const val = e.target.value as 'text' | 'media' | 'crypto' | 'opsec';
                  setArtifactType(val);
                  if (val !== 'media') setSimulateBlocklistHit(false);
                  if (Object.values(DEFAULT_ENTITY_BY_TYPE).includes(entityLabel)) {
                    setEntityLabel(DEFAULT_ENTITY_BY_TYPE[val]);
                  }
                }}
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900"
              >
                <option value="media">Media Binary (artifact.media — RAM PDQ Gate)</option>
                <option value="crypto">Crypto Ledger Event (artifact.crypto)</option>
                <option value="text">Forum / Review Text (artifact.text)</option>
                <option value="opsec">PGP Block / Handle Pivot (artifact.opsec)</option>
              </select>
            </div>
          </div>

          <div>
            <label htmlFor="ingest-entity" className="block text-xs font-medium text-slate-600 mb-1">
              Extracted Entity Label (for Neo4j Identity Graph)
            </label>
            <input
              id="ingest-entity"
              type="text"
              value={entityLabel}
              onChange={(e) => setEntityLabel(e.target.value)}
              className="w-full rounded-md border border-slate-300 px-3 py-2 text-xs text-slate-900"
            />
          </div>

          <div>
            <label htmlFor="ingest-payload" className="block text-xs font-medium text-slate-600 mb-1">
              Public OSINT Payload Summary
            </label>
            <textarea
              id="ingest-payload"
              rows={4}
              value={payloadText}
              onChange={(e) => setPayloadText(e.target.value)}
              className="w-full rounded-md border border-slate-300 p-3 text-xs leading-relaxed text-slate-900"
            />
          </div>

          {artifactType === 'media' && (
            <label className="flex items-start gap-2.5 rounded-md border border-slate-200 bg-slate-50 p-3 text-xs text-slate-700">
              <input
                type="checkbox"
                checked={simulateBlocklistHit}
                onChange={(e) => setSimulateBlocklistHit(e.target.checked)}
                className="mt-0.5 rounded border-slate-300 text-red-700"
              />
              <span>
                <strong className="font-semibold text-slate-900">
                  Simulate Meta PDQ Blocklist Match (Synthetic Hash Test)
                </strong>{' '}
                — Tests Stage 2 volatile RAM safety firewall dropping prohibited media with 0 bytes persisted to disk.
              </span>
            </label>
          )}

          {validationError && (
            <p role="alert" className="text-xs font-medium text-red-700">
              {validationError}
            </p>
          )}

          <div className="flex items-center justify-between pt-2">
            <span className="text-xs text-slate-500">
              Strict passive rule: no active intrusion, credentials, or direct target interaction
            </span>
            <button
              type="submit"
              className="inline-flex items-center gap-2 rounded-md bg-blue-700 px-4 py-2 text-xs font-medium text-white hover:bg-blue-800 whitespace-nowrap"
            >
              <span>Run Through Safety Gate</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </form>

        {/* Live Stage-by-Stage Execution Readout */}
        <section className="rounded-lg border border-slate-200 bg-white p-5 space-y-4 lg:col-span-5">
          <h3 className="font-display text-sm font-semibold text-slate-900">
            Pipeline Verification Trace
          </h3>

          {!lastRun ? (
            <div className="rounded-md border border-dashed border-slate-300 bg-slate-50 p-6 text-center space-y-2">
              <p className="text-sm font-medium text-slate-800">No artifact submitted in this session</p>
              <p className="text-xs text-slate-500">
                Use &ldquo;Load RAM Drop Test&rdquo; to verify zero-disk-write PDQ rejection, or submit a clean public artifact to watch it seal with SHA-256 and update the Identity Graph.
              </p>
            </div>
          ) : (
            <div className="space-y-4" data-testid="ingestion-trace-result">
              <div
                className={`flex items-start gap-3 rounded-md border p-3.5 ${
                  lastRun.stage2Disposition === 'DROPPED_IN_RAM'
                    ? 'border-red-200 bg-red-50'
                    : 'border-teal-200 bg-teal-50'
                }`}
              >
                {lastRun.stage2Disposition === 'DROPPED_IN_RAM' ? (
                  <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-red-700" />
                ) : (
                  <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-teal-700" />
                )}
                <div className="space-y-1 text-xs">
                  <p
                    className={`font-semibold ${
                      lastRun.stage2Disposition === 'DROPPED_IN_RAM'
                        ? 'text-red-900'
                        : 'text-teal-900'
                    }`}
                  >
                    Disposition: {lastRun.stage2Disposition} · Disk Written: {lastRun.stage2BytesToDisk} bytes
                  </p>
                  <p className="text-slate-700 leading-relaxed">{lastRun.stage2Reason}</p>
                </div>
              </div>

              <ol className="space-y-3 text-xs">
                <li className="flex items-start gap-2.5">
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-blue-700" />
                  <div>
                    <p className="font-semibold text-slate-900">Stage 1 · Isolated Collector</p>
                    <p className="text-slate-600">{lastRun.stage1Source}</p>
                  </div>
                </li>
                <li className="flex items-start gap-2.5">
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-blue-700" />
                  <div className="min-w-0 flex-1">
                    <p className="font-semibold text-slate-900">Stage 2 · SHA-256 & UTC Seal</p>
                    <p className="font-mono text-[11px] text-slate-600 tabular-nums">
                      UTC: {lastRun.utcTimestamp}
                    </p>
                    <p className="mt-0.5 break-all font-mono text-[11px] text-slate-700">
                      SHA-256: {lastRun.sha256}
                    </p>
                    {lastRun.pdqHash && (
                      <p className="mt-0.5 break-all font-mono text-[11px] text-slate-500">
                        PDQ-256: {lastRun.pdqHash}
                      </p>
                    )}
                  </div>
                </li>
                <li className="flex items-start gap-2.5">
                  <CheckCircle2
                    className={`mt-0.5 h-4 w-4 shrink-0 ${
                      lastRun.stage2Disposition === 'DROPPED_IN_RAM'
                        ? 'text-red-600'
                        : 'text-teal-700'
                    }`}
                  />
                  <div>
                    <p className="font-semibold text-slate-900">
                      Stage 3–4 · NATS JetStream ({lastRun.natsTopic}) & Dual Storage
                    </p>
                    <p className="text-slate-600 leading-relaxed">{lastRun.linkedSummary}</p>
                  </div>
                </li>
              </ol>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
