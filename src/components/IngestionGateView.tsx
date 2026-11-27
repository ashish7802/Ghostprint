import { useEffect, useState } from 'react';
import { ArrowRight, CheckCircle2, FileSpreadsheet, ShieldAlert, ShieldCheck } from 'lucide-react';
import { ingestArtifact, ingestCsvArchive } from '../api/client';
import type { ForensicCase, NatsTopic } from '../forensics/types';

interface IngestionGateViewProps {
  forensicCase: ForensicCase;
  onCaseUpdated: (updated: ForensicCase) => void;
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

const SAMPLE_GWERN_CSV = `vendor,market,title,shipping_origin,pgp_fingerprint
NordicCraft_Evo,Evolution,EU Priority Tracked Double Vacuum Mylar Listing,DE,4E90B11C772F
Kestrel_EU,BetaBazaar,PostNL Tue/Thu 14:00 CET Tracked Catalog Snapshot,NL,9F4A2B11C88E
SableVault,XSSMirror,Corporate VPN Access Listing (Passive Mirror),RU,3C1177A0D50E`;

export function IngestionGateView({
  forensicCase,
  onCaseUpdated,
}: IngestionGateViewProps) {
  const [sourceChannel, setSourceChannel] = useState('Public Telegram Channel (Telethon Collector)');
  const [artifactType, setArtifactType] = useState<'text' | 'media' | 'crypto' | 'opsec'>('media');
  const [entityLabel, setEntityLabel] = useState(DEFAULT_ENTITY_BY_TYPE.media);
  const [payloadText, setPayloadText] = useState(
    'Observed public storefront catalog photo (EXIF stripped) — evaluate 256-bit Meta PDQ hash in volatile RAM before sealing.'
  );
  const [simulateBlocklistHit, setSimulateBlocklistHit] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [lastRun, setLastRun] = useState<PipelineRunResult | null>(null);

  // Offline Legal CSV Batch Importer state
  const [csvText, setCsvText] = useState('');
  const [csvBusy, setCsvBusy] = useState(false);
  const [csvSummary, setCsvSummary] = useState<string | null>(null);
  const [csvError, setCsvError] = useState<string | null>(null);

  useEffect(() => {
    setLastRun(null);
    setValidationError(null);
    setCsvSummary(null);
    setCsvError(null);
  }, [forensicCase.id]);

  const handleIngest = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedPayload = payloadText.trim();
    const trimmedLabel = entityLabel.trim();

    if (!trimmedPayload || !trimmedLabel) {
      setValidationError('Both an artifact label and passive public payload are required.');
      return;
    }
    setValidationError(null);
    setSubmitting(true);

    try {
      const result = await ingestArtifact({
        caseId: forensicCase.id,
        sourceChannel,
        artifactType,
        entityLabel: trimmedLabel,
        payloadText: trimmedPayload,
        simulateBlocklistHit,
      });

      onCaseUpdated(result.forensicCase);

      setLastRun({
        stage1Source: sourceChannel,
        stage2Disposition: result.auditRecord.disposition,
        stage2BytesToDisk: result.auditRecord.bytesWrittenToDisk,
        stage2Reason: result.stage2Reason,
        sha256: result.auditRecord.sha256Digest,
        pdqHash: result.auditRecord.pdqHash256,
        natsTopic: result.auditRecord.natsTopic,
        utcTimestamp: result.auditRecord.utcTimestamp,
        linkedSummary:
          result.auditRecord.disposition === 'DROPPED_IN_RAM'
            ? 'Halted at Server Stage 2 RAM Safety Firewall. Buffer scrubbed to 0x00 in volatile memory; 0 bytes written to disk and never linked to graph.'
            : `Persisted to append-only SQL ledger (${result.auditRecord.id}), indexed node (${result.newNode?.label ?? trimmedLabel}), and routed under ${result.auditRecord.natsTopic}.`,
      });
    } catch (err) {
      setValidationError(
        err instanceof Error ? err.message : 'Backend ingestion failed (HTTP 503).'
      );
    } finally {
      setSubmitting(false);
    }
  };

  const handleImportCsv = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!csvText.trim()) {
      setCsvError('Paste CSV rows or load the Gwern/munhouiani legal archive sample first.');
      return;
    }
    setCsvBusy(true);
    setCsvError(null);
    setCsvSummary(null);
    try {
      const res = await ingestCsvArchive(forensicCase.id, csvText);
      onCaseUpdated(res.forensicCase);
      setCsvSummary(
        `Sealed ${res.ingestedCount} offline legal archive rows with FIPS 180-4 SHA-256 digests directly into the append-only SQL audit ledger.`
      );
      setCsvText('');
    } catch (err) {
      setCsvError(err instanceof Error ? err.message : 'Offline CSV archive import failed.');
    } finally {
      setCsvBusy(false);
    }
  };

  const droppedCount = forensicCase.auditLog.filter((a) => a.disposition === 'DROPPED_IN_RAM').length;
  const sealedCount = forensicCase.auditLog.filter((a) => a.disposition === 'PASSED_SEALED').length;

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between border-b border-slate-200 pb-4">
        <div>
          <h2 className="font-display text-lg font-bold text-slate-900">
            Stage 1–3 Server-Side Ingestion & RAM-Only PDQ Safety Firewall
          </h2>
          <p className="text-xs text-slate-500">
            Live POST /api/v1/ingest gateway enforcing volatile RAM Meta PDQ blocklist filtering (0B disk write on hit) and append-only SQL sealing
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
          onSubmit={(e) => void handleIngest(e)}
          className="rounded-lg border border-slate-200 bg-white p-5 space-y-4 lg:col-span-7"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h3 className="font-display text-sm font-semibold text-slate-900">
              Submit Passive Public Artifact to Live Gateway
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
              Extracted Entity Label (Persisted to Graph Store)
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
                  Test Server Meta PDQ Blocklist Match (Synthetic Hash Vector)
                </strong>{' '}
                — Verifies server-side volatile RAM buffer scrubbing and 0-byte disk persistence.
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
              disabled={submitting}
              className="inline-flex items-center gap-2 rounded-md bg-blue-700 px-4 py-2 text-xs font-medium text-white hover:bg-blue-800 disabled:opacity-60 whitespace-nowrap"
            >
              <span>{submitting ? 'Executing Server Gate...' : 'Run Through Safety Gate'}</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </form>

        {/* Live Stage-by-Stage Execution Readout */}
        <section className="rounded-lg border border-slate-200 bg-white p-5 space-y-4 lg:col-span-5">
          <h3 className="font-display text-sm font-semibold text-slate-900">
            Server Pipeline Verification Trace
          </h3>

          {!lastRun ? (
            <div className="rounded-md border border-dashed border-slate-300 bg-slate-50 p-6 text-center space-y-2">
              <p className="text-sm font-medium text-slate-800">No artifact submitted in this session</p>
              <p className="text-xs text-slate-500">
                Use &ldquo;Load RAM Drop Test&rdquo; to verify zero-disk-write PDQ rejection on the server, or submit a clean public artifact to persist it to the append-only database ledger.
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
                    <p className="font-semibold text-slate-900">Stage 2 · Server SHA-256 & UTC Seal</p>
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
                      Stage 3–4 · Subject ({lastRun.natsTopic}) & Persistent SQL Ledger
                    </p>
                    <p className="text-slate-600 leading-relaxed">{lastRun.linkedSummary}</p>
                  </div>
                </li>
              </ol>
            </div>
          )}
        </section>
      </div>

      {/* Offline Legal Archive CSV Batch Importer (Gate 2) */}
      <form
        onSubmit={(e) => void handleImportCsv(e)}
        className="rounded-lg border border-slate-200 bg-white p-5 space-y-3"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="font-display text-sm font-semibold text-slate-900">
              Offline Legal Archive CSV Batch Importer (POST /api/v1/ingest/csv)
            </h3>
            <p className="text-xs text-slate-500">
              Import Gwern (2013–2015) or munhouiani/Drug-Listings-Dataset CSV rows and seal every row into the append-only SQL ledger
            </p>
          </div>
          <button
            type="button"
            onClick={() => setCsvText(SAMPLE_GWERN_CSV)}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap"
          >
            <FileSpreadsheet className="h-3.5 w-3.5" />
            <span>Load Legal Archive CSV Sample</span>
          </button>
        </div>

        <textarea
          rows={4}
          value={csvText}
          onChange={(e) => setCsvText(e.target.value)}
          placeholder="vendor,market,title,shipping_origin,pgp_fingerprint"
          className="w-full rounded-md border border-slate-300 p-3 font-mono text-xs text-slate-900"
        />

        {csvError && (
          <p role="alert" className="text-xs font-medium text-red-700">
            {csvError}
          </p>
        )}
        {csvSummary && (
          <p className="text-xs font-medium text-teal-800">{csvSummary}</p>
        )}

        <div className="flex justify-end">
          <button
            type="submit"
            disabled={csvBusy}
            className="rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60"
          >
            {csvBusy ? 'Sealing CSV Batch...' : 'Seal Offline CSV Batch into Ledger'}
          </button>
        </div>
      </form>
    </div>
  );
}
