import { useEffect, useMemo, useState } from 'react';
import { Check, Copy, Download, FileCheck2 } from 'lucide-react';
import { computeBayesianFusion } from '../forensics/bayesian';
import { buildStix21Bundle } from '../forensics/stixExporter';
import type { ForensicCase } from '../forensics/types';
import { compileSignedPdfDossier, type SignedDossierSummary } from '../utils/pdfDossier';

interface DossierExportViewProps {
  forensicCase: ForensicCase;
}

export function DossierExportView({ forensicCase }: DossierExportViewProps) {
  const [targetPlatform, setTargetPlatform] = useState<'OpenCTI' | 'MISP'>('OpenCTI');
  const [copiedStix, setCopiedStix] = useState(false);
  const [lastDossier, setLastDossier] = useState<SignedDossierSummary | null>(null);

  useEffect(() => {
    setLastDossier(null);
    setCopiedStix(false);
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
      // Fallback ignored in restricted clipboard environments
    }
  };

  const handleGeneratePdf = () => {
    const summary = compileSignedPdfDossier(forensicCase, true);
    setLastDossier(summary);
  };

  return (
    <div className="space-y-6">
      <div className="border-b border-slate-200 pb-4">
        <h2 className="font-display text-lg font-bold text-slate-900">
          One-Click Law Enforcement & CERT Interoperability
        </h2>
        <p className="text-xs text-slate-500">
          Export standardized STIX 2.1 JSON bundles directly to OpenCTI / MISP or compile SHA-256 signed court-ready PDF forensic dossiers
        </p>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Left: Court-Ready SHA-256 Signed PDF Dossier */}
        <section className="rounded-lg border border-slate-200 bg-white p-5 space-y-5 lg:col-span-5">
          <div className="space-y-1">
            <h3 className="font-display text-base font-semibold text-slate-900">
              Cryptographically Verified PDF Dossier
            </h3>
            <p className="text-xs text-slate-500">
              dossier_exporter/pdf_signer/ · Formatted for lawful escalation & evidentiary review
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

          <button
            type="button"
            onClick={handleGeneratePdf}
            className="flex w-full items-center justify-center gap-2 rounded-md bg-blue-700 px-4 py-2.5 text-xs font-medium text-white hover:bg-blue-800"
          >
            <FileCheck2 className="h-4 w-4" />
            <span>Compile & Download Signed SHA-256 PDF Dossier</span>
          </button>

          {lastDossier && (
            <div
              data-testid="signed-pdf-receipt"
              className="rounded-md border border-teal-200 bg-teal-50 p-3.5 text-xs space-y-1.5"
            >
              <p className="font-semibold text-teal-900">
                Dossier compiled and sealed ({lastDossier.fileName})
              </p>
              <p className="font-mono text-[11px] text-slate-700 tabular-nums">
                UTC: {lastDossier.generatedUtc}
              </p>
              <p className="break-all font-mono text-[11px] text-slate-800">
                SHA-256 Seal: {lastDossier.documentSha256}
              </p>
            </div>
          )}

          <p className="text-[11px] leading-relaxed text-slate-500 border-t border-slate-200 pt-3">
            Human-in-the-Loop Attestation: GhostPrint v2 generates structured passive intelligence for authorized human review and legal proceedings. It executes zero automated enforcement actions.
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
                    onClick={() => setTargetPlatform(plat)}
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
                onClick={handleCopyStix}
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
            </div>
          </div>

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
