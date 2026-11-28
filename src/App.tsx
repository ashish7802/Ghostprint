import { useCallback, useEffect, useMemo, useState } from 'react';
import { AlertTriangle, RefreshCw } from 'lucide-react';
import {
  exportServerSignedPdf,
  fetchCases,
  triggerBase64PdfDownload,
  updateCaseScores,
} from './api/client';
import { ArchitectureView } from './components/ArchitectureView';
import { AuditLogView } from './components/AuditLogView';
import { DossierExportView } from './components/DossierExportView';
import { ForensicLabView } from './components/ForensicLabView';
import { IdentityGraphView } from './components/IdentityGraphView';
import { IngestionGateView } from './components/IngestionGateView';
import { LifecycleMonitorView } from './components/LifecycleMonitorView';
import { QuantumScannerView } from './components/QuantumScannerView';
import { Sidebar, type WorkspaceTab } from './components/Sidebar';
import { TopBar } from './components/TopBar';
import { computeBayesianFusion } from './forensics/bayesian';
import type { ForensicCase, SignalScores } from './forensics/types';

export default function App() {
  const [cases, setCases] = useState<ForensicCase[]>([]);
  const [activeCaseId, setActiveCaseId] = useState<string>('');
  const [activeTab, setActiveTab] = useState<WorkspaceTab>('graph');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const loadFromBackend = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const liveCases = await fetchCases();
      setCases(liveCases);
      setActiveCaseId((prev) =>
        prev && liveCases.some((c) => c.id === prev) ? prev : (liveCases[0]?.id ?? '')
      );
    } catch (err) {
      setLoadError(
        err instanceof Error
          ? err.message
          : 'Unable to reach GhostPrint v2 backend database (/api/v1/cases).'
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadFromBackend();
  }, [loadFromBackend]);

  const activeCase = useMemo(
    () => cases.find((c) => c.id === activeCaseId) ?? cases[0] ?? null,
    [cases, activeCaseId]
  );

  const fusion = useMemo(
    () => (activeCase ? computeBayesianFusion(activeCase.signalScores) : null),
    [activeCase]
  );

  const handleReplaceCase = useCallback((updated: ForensicCase) => {
    setCases((prev) => prev.map((c) => (c.id === updated.id ? updated : c)));
  }, []);

  const handleUpdateCaseScores = async (updatedScores: SignalScores) => {
    if (!activeCase) return;
    const { forensicCase } = await updateCaseScores(activeCase.id, updatedScores);
    handleReplaceCase(forensicCase);
  };

  const handleQuickExportDossier = async () => {
    if (!activeCase) return;
    try {
      const signed = await exportServerSignedPdf(activeCase.id);
      triggerBase64PdfDownload(signed.pdfBase64, signed.fileName);
    } catch {
      setActiveTab('export');
    }
  };

  if (loading && cases.length === 0) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-50 p-6 text-slate-700">
        <div className="space-y-2 text-center">
          <p className="font-display text-sm font-semibold text-slate-900">
            Connecting to GhostPrint v2 Backend Ledger...
          </p>
          <p className="font-mono text-xs text-slate-500">GET /api/v1/cases</p>
        </div>
      </div>
    );
  }

  if (loadError || !activeCase || !fusion) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-50 p-6">
        <div className="max-w-md rounded-lg border border-red-200 bg-white p-6 space-y-4">
          <div className="flex items-start gap-3">
            <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-red-700" />
            <div className="space-y-1">
              <h1 className="font-display text-base font-bold text-slate-900">
                Backend Storage Unavailable (Zero-Mock Policy)
              </h1>
              <p className="text-xs leading-relaxed text-slate-600">
                {loadError ?? 'No forensic cases returned by the database.'}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => void loadFromBackend()}
            className="inline-flex items-center gap-2 rounded-md bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            <span>Retry Backend Connection</span>
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="flex min-h-screen w-full bg-slate-50 text-slate-900">
      <Sidebar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        cases={cases}
        activeCaseId={activeCase.id}
        onSelectCase={setActiveCaseId}
        auditCount={activeCase.auditLog.length}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        <TopBar
          activeTab={activeTab}
          activeCase={activeCase}
          posteriorPct={fusion.bayesianPosterior}
          onOpenMobileMenu={() => setMobileMenuOpen(true)}
          onQuickExportDossier={() => void handleQuickExportDossier()}
        />

        <main className="mx-auto w-full max-w-[1440px] flex-1 p-4 lg:p-6">
          {activeTab === 'graph' && (
            <IdentityGraphView
              forensicCase={activeCase}
              onNavigateExport={() => setActiveTab('export')}
            />
          )}

          {activeTab === 'quantum' && <QuantumScannerView forensicCase={activeCase} />}

          {activeTab === 'monitor' && <LifecycleMonitorView forensicCase={activeCase} />}

          {activeTab === 'lab' && (
            <ForensicLabView
              forensicCase={activeCase}
              onUpdateCaseScores={(scores) => void handleUpdateCaseScores(scores)}
            />
          )}

          {activeTab === 'ingestion' && (
            <IngestionGateView
              forensicCase={activeCase}
              onCaseUpdated={handleReplaceCase}
            />
          )}

          {activeTab === 'custody' && (
            <AuditLogView
              records={activeCase.auditLog}
              caseId={activeCase.id}
              caseCode={activeCase.code}
            />
          )}

          {activeTab === 'export' && <DossierExportView forensicCase={activeCase} />}

          {activeTab === 'architecture' && <ArchitectureView />}
        </main>
      </div>
    </div>
  );
}
