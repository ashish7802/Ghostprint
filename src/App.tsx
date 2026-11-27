import { useMemo, useState } from 'react';
import { ArchitectureView } from './components/ArchitectureView';
import { AuditLogView } from './components/AuditLogView';
import { DossierExportView } from './components/DossierExportView';
import { ForensicLabView } from './components/ForensicLabView';
import { IdentityGraphView } from './components/IdentityGraphView';
import { IngestionGateView } from './components/IngestionGateView';
import { Sidebar, type WorkspaceTab } from './components/Sidebar';
import { TopBar } from './components/TopBar';
import { SEED_CASES } from './data/seedCases';
import { computeBayesianFusion } from './forensics/bayesian';
import type {
  CustodyAuditRecord,
  ForensicCase,
  ForensicEdge,
  ForensicNode,
  SignalScores,
} from './forensics/types';
import { compileSignedPdfDossier } from './utils/pdfDossier';

export default function App() {
  const [cases, setCases] = useState<ForensicCase[]>(SEED_CASES);
  const [activeCaseId, setActiveCaseId] = useState<string>(SEED_CASES[0].id);
  const [activeTab, setActiveTab] = useState<WorkspaceTab>('graph');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const activeCase = useMemo(
    () => cases.find((c) => c.id === activeCaseId) ?? cases[0],
    [cases, activeCaseId]
  );

  const fusion = useMemo(
    () => computeBayesianFusion(activeCase.signalScores),
    [activeCase.signalScores]
  );

  const handleUpdateCaseScores = (updatedScores: SignalScores) => {
    setCases((prev) =>
      prev.map((c) => (c.id === activeCase.id ? { ...c, signalScores: updatedScores } : c))
    );
  };

  const handleArtifactProcessed = (payload: {
    auditRecord: CustodyAuditRecord;
    newNode?: ForensicNode;
    newEdge?: ForensicEdge;
  }) => {
    setCases((prev) =>
      prev.map((c) => {
        if (c.id !== activeCase.id) return c;
        return {
          ...c,
          auditLog: [payload.auditRecord, ...c.auditLog],
          nodes: payload.newNode ? [...c.nodes, payload.newNode] : c.nodes,
          edges: payload.newEdge ? [...c.edges, payload.newEdge] : c.edges,
        };
      })
    );
  };

  const handleQuickExportDossier = () => {
    compileSignedPdfDossier(activeCase, true);
  };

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
          onQuickExportDossier={handleQuickExportDossier}
        />

        <main className="mx-auto w-full max-w-[1440px] flex-1 p-4 lg:p-6">
          {activeTab === 'graph' && (
            <IdentityGraphView
              forensicCase={activeCase}
              onNavigateExport={() => setActiveTab('export')}
            />
          )}

          {activeTab === 'lab' && (
            <ForensicLabView
              forensicCase={activeCase}
              onUpdateCaseScores={handleUpdateCaseScores}
            />
          )}

          {activeTab === 'ingestion' && (
            <IngestionGateView
              forensicCase={activeCase}
              onArtifactProcessed={handleArtifactProcessed}
            />
          )}

          {activeTab === 'custody' && (
            <AuditLogView records={activeCase.auditLog} caseCode={activeCase.code} />
          )}

          {activeTab === 'export' && <DossierExportView forensicCase={activeCase} />}

          {activeTab === 'architecture' && <ArchitectureView />}
        </main>
      </div>
    </div>
  );
}
