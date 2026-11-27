import { useEffect, useMemo, useState } from 'react';
import { Check, CheckCircle2, Copy, Download, FileCheck2, Send, ShieldCheck } from 'lucide-react';
import {
  exportServerSignedPdf,
  pushStixToExternalPlatform,
  triggerBase64PdfDownload,
  verifyServerPdfSignature,
  type ServerSignedDossierResponse,
  type ThreatIntelPushResult,
} from '../api/client';
import { computeBayesianFusion } from '../forensics/bayesian';
import { buildStix21Bundle } from '../forensics/stixExporter';
import type { ForensicCase } from '../forensics/types';

interface DossierExportViewProps {
  forensicCase: ForensicCase;
}

export function DossierExportView({ forensicCase }: DossierExportViewProps) {
  const [targetPlatform, setTargetPlatform] = useState<'OpenCTI' | 'MISP'>('OpenCTI');
  const [copiedStix, setCopiedStix] = useState(false);
  const [pdfBusy, setPdfBusy] = useState(false);
  const [pdfError, setPdfError] = useState<string | null>(null);
  const [lastDossier, setLastDossier] = useState<ServerSignedDossierResponse | null>(null);
  const [sigVerifyStatus, setSigVerifyStatus] = useState<string | null>(null);

  const [pushBusy, setPushBusy] = useState(false);
  const [pushResult, setPushResult] = useState<ThreatIntelPushResult | null>(null);

  useEffect(() => {
    setLastDossier(null);
    setSigVerifyStatus(null);
    setPdfError(null);
    setCopiedStix(false);
    setPushResult(null);
  }, [forensicCase.id]);

  const fusion = useMemo(
    () => computeBayesianFusion(forensicCase.signalScores),
    [forensicCase.signalScores]
  );

  const stixBundle = useMemo(
    () => buildStix21Bundle(forensicCase, targetPlatform),
    [forensicCase, targetPlatform]
  );

  const stixJson = useMemo(() => JSON.stringify(stixBundle, null, 2), [stixBundle]);

  const handleDownloadStix = () => {
    const blob = new Blob([stixJson], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `GhostPrint_v2_${forensicCase.code}_${targetPlatform}_STIX21.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleCopyStix = async () => {
    try {
      await navigator.clipboard.writeText(stixJson);
      setCopiedStix(true);
      setTimeout(() => setCopiedStix(false), 1800);
    } catch {
      // Clipboard blocked in restricted browser frames
    }
  };

  const handleGenerateServerPdf = async () => {
    setPdfBusy(true);
    setPdfError(null);
    setSigVerifyStatus(null);
    try {
      const signed = await exportServerSignedPdf(forensicCase.id);
      setLastDossier(signed);
      triggerBase64PdfDownload(signed.pdfBase64, signed.fileName);
    } catch (err) {
      setPdfError(err instanceof Error ? err.message : 'Server PDF signing failed.');
    } finally {
      setPdfBusy(false);
    }
  };

  const handleVerifySignature = async () => {
    if (!lastDossier) return;
    try {
      const check = await verifyServerPdfSignature(
        lastDossier.canonicalManifest,
        lastDossier.ed25519Signature
      );
      setSigVerifyStatus(
        check.valid
          ? `Ed25519 signature VALID (${check.verifiedUtc}) — manifest SHA-256 matches server public key ${check.publicKeyFingerprint.slice(0, 16)}...`
          : 'Ed25519 signature INVALID — manifest mismatch detected.'
      );
    } catch (err) {
      setSigVerifyStatus(
        err instanceof Error ? err.message : 'Signature verification request failed.'
      );
    }
  };

  const handleLivePush = async () => {
    setPushBusy(true);
    setPushResult(null);
    try {
      const { pushResult: res } = await pushStixToExternalPlatform(forensicCase.id, targetPlatform);
      setPushResult(res);
    } catch (err) {
      setPushResult({
        platform: targetPlatform,
        pushed: false,
        statusCode: 503,
        message: err instanceof Error ? err.message : 'Live push failed.',
      });
    } finally {
      setPushBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="border-b border-slate-200 pb-4">
        <h2 className="font-display text-lg font-bold text-slate-900">
          Server-Signed Ed25519 Dossier & Law Enforcement Interoperability
        </h2>
        <p className="text-xs text-slate-500">
          Compile SHA-256 + Ed25519 server-signed court dossiers (POST /api/v1/export/pdf) and export or push STIX 2.1 packages to OpenCTI / MISP
        </p>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Left: Server-Side Ed25519 Signed PDF Dossier */}
        <section className="rounded-lg border border-slate-200 bg-white p-5 space-y-5 lg:col-span-5">
          <div className="space-y-1">
            <h3 className="font-display text-base font-semibold text-slate-900">
              Server-Signed Ed25519 PDF Dossier
            </h3>
            <p className="text-xs text-slate-500">
              POST /api/v1/export/pdf · Embedded SHA-256 manifest + Ed25519 signature referencing database audit IDs
            </p>
          </div>

          <dl className="divide-y divide-slate-100 text-xs">
            <div className="flex justify-between py-2">
              <dt className="text-slate-500">Case Reference</dt>
              <dd className="font-mono font-semibold text-slate-900">{forensicCase.code}</dd>
            </div>
            <div className="flex justify-between py-2">
              <dt className="text-slate-500">Primary & Migrated Aliases</dt>
              <dd className="font-medium text-slate-900 text-right">
                {[forensicCase.primaryAlias, ...forensicCase.migratedAliases].join(', ')}
              </dd>
            </div>
            <div className="flex justify-between py-2">
              <dt className="text-slate-500">Bayesian Attribution Posterior</dt>
              <dd className="font-mono font-semibold text-teal-700 tabular-nums">
                {fusion.bayesianPosterior}% ({fusion.corroboratingCategories} vectors)
              </dd>
            </div>
            <div className="flex justify-between py-2">
              <dt className="text-slate-500">Verified Provenance Edges</dt>
              <dd className="font-mono font-semibold text-slate-900 tabular-nums">
                {forensicCase.edges.length} edges
              </dd>
            </div>
            <div className="flex justify-between py-2">
              <dt className="text-slate-500">Chain-of-Custody Records</dt>
              <dd className="font-mono font-semibold text-slate-900 tabular-nums">
                {forensicCase.auditLog.length} entries
              </dd>
            </div>
          </dl>

          {pdfError && (
            <p role="alert" className="text-xs font-medium text-red-700">
              {pdfError}
            </p>
          )}

          <button
            type="button"
            disabled={pdfBusy}
            onClick={() => void handleGenerateServerPdf()}
            className="flex w-full items-center justify-center gap-2 rounded-md bg-blue-700 px-4 py-2.5 text-xs font-medium text-white hover:bg-blue-800 disabled:opacity-60"
          >
            <FileCheck2 className="h-4 w-4" />
            <span>
              {pdfBusy
                ? 'Signing PDF on Server (Ed25519)...'
                : 'Compile & Download Server-Signed Ed25519 PDF'}
            </span>
          </button>

          {lastDossier && (
            <div
              data-testid="signed-pdf-receipt"
              className="rounded-md border border-teal-200 bg-teal-50 p-3.5 text-xs space-y-2"
            >
              <p className="font-semibold text-teal-900">
                Server-Signed Dossier Sealed ({lastDossier.signatureId})
              </p>
              <p className="font-mono text-[11px] text-slate-700 tabular-nums">
                UTC: {lastDossier.generatedUtc}
              </p>
              <p className="break-all font-mono text-[11px] text-slate-800">
                SHA-256: {lastDossier.documentSha256}
              </p>
              <p className="break-all font-mono text-[11px] text-slate-700">
                Ed25519 Sig: {lastDossier.ed25519Signature.slice(0, 48)}...
              </p>
              <p className="break-all font-mono text-[11px] text-slate-600">
                PubKey FP: {lastDossier.publicKeyFingerprint.slice(0, 32)}...
              </p>
              <button
                type="button"
                onClick={() => void handleVerifySignature()}
                className="inline-flex items-center gap-1.5 rounded-md border border-teal-300 bg-white px-2.5 py-1.5 text-[11px] font-medium text-teal-900 hover:bg-teal-100"
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                <span>Verify Ed25519 Signature via /api/v1/export/verify</span>
              </button>
              {sigVerifyStatus && (
                <div className="flex items-start gap-1.5 pt-1 text-[11px] font-medium text-teal-900">
                  <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-teal-700" />
                  <span>{sigVerifyStatus}</span>
                </div>
              )}
            </div>
          )}

          <p className="text-[11px] leading-relaxed text-slate-500 border-t border-slate-200 pt-3">
            Human-in-the-Loop Attestation: GhostPrint v2 generates cryptographically signed passive intelligence for authorized human review and legal proceedings. It executes zero automated enforcement actions.
          </p>
        </section>

        {/* Right: STIX 2.1 OpenCTI / MISP Exporter */}
        <section className="rounded-lg border border-slate-200 bg-white p-5 space-y-4 lg:col-span-7">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="font-display text-base font-semibold text-slate-900">
                STIX 2.1 Intelligence Package
              </h3>
              <p className="text-xs text-slate-500">
                {stixBundle.objects.length} STIX objects · Bundle SHA-256:{' '}
                <span className="font-mono text-slate-700">
                  {stixBundle.x_ghostprint_bundle_sha256.slice(0, 16)}...
                </span>
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div className="inline-flex rounded-md border border-slate-200 bg-slate-50 p-0.5 text-xs">
                {(['OpenCTI', 'MISP'] as const).map((plat) => (
                  <button
                    key={plat}
                    type="button"
                    onClick={() => {
                      setTargetPlatform(plat);
                      setPushResult(null);
                    }}
                    className={`rounded px-2.5 py-1 font-medium whitespace-nowrap ${
                      targetPlatform === plat
                        ? 'bg-white text-slate-900 shadow-xs'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    {plat} Profile
                  </button>
                ))}
              </div>
              <button
                type="button"
                onClick={() => void handleCopyStix()}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap"
              >
                {copiedStix ? <Check className="h-3.5 w-3.5 text-teal-700" /> : <Copy className="h-3.5 w-3.5" />}
                <span>{copiedStix ? 'Copied' : 'Copy JSON'}</span>
              </button>
              <button
                type="button"
                onClick={handleDownloadStix}
                className="inline-flex items-center gap-1.5 rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800 whitespace-nowrap"
              >
                <Download className="h-3.5 w-3.5" />
                <span>Download STIX 2.1</span>
              </button>
              <button
                type="button"
                disabled={pushBusy}
                onClick={() => void handleLivePush()}
                className="inline-flex items-center gap-1.5 rounded-md border border-blue-700 bg-blue-50 px-3 py-1.5 text-xs font-medium text-blue-800 hover:bg-blue-100 disabled:opacity-60 whitespace-nowrap"
              >
                <Send className="h-3.5 w-3.5" />
                <span>{pushBusy ? 'Pushing...' : `Push to ${targetPlatform}`}</span>
              </button>
            </div>
          </div>

          {pushResult && (
            <div
              className={`rounded-md border px-3.5 py-2.5 text-xs ${
                pushResult.pushed
                  ? 'border-teal-200 bg-teal-50 text-teal-900'
                  : 'border-amber-200 bg-amber-50 text-amber-900'
              }`}
            >
              <span className="font-mono font-semibold mr-2">HTTP {pushResult.statusCode}</span>
              <span>{pushResult.message}</span>
            </div>
          )}

          <pre
            data-testid="stix-json-preview"
            className="max-h-[420px] overflow-auto rounded-md border border-slate-200 bg-slate-950 p-4 font-mono text-[11px] leading-relaxed text-slate-100"
          >
            {stixJson}
          </pre>
        </section>
      </div>
    </div>
  );
}
