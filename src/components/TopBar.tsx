import { FileDown, Menu } from 'lucide-react';
import type { ForensicCase } from '../forensics/types';
import type { WorkspaceTab } from './Sidebar';

interface TopBarProps {
  activeTab: WorkspaceTab;
  activeCase: ForensicCase;
  posteriorPct: number;
  onOpenMobileMenu: () => void;
  onQuickExportDossier: () => void;
}

const TAB_TITLES: Record<WorkspaceTab, string> = {
  graph: 'Identity Graph',
  quantum: 'Quantum Loop Scanner',
  monitor: 'Lifecycle & Watchlist Monitor',
  lab: '8-Signal Forensic Lab',
  ingestion: 'Ingestion & RAM Safety Gate',
  custody: 'Chain of Custody Ledger',
  export: 'Dossier & STIX 2.1 Export',
  architecture: 'Architecture & 24-Week Roadmap',
};

export function TopBar({
  activeTab,
  activeCase,
  posteriorPct,
  onOpenMobileMenu,
  onQuickExportDossier,
}: TopBarProps) {
  return (
    <header className="flex h-14 shrink-0 items-center justify-between gap-6 border-b border-slate-200 bg-white px-4 lg:px-6">
      {/* Left zone: Contextual breadcrumb */}
      <div className="flex min-w-0 items-center gap-3">
        <button
          type="button"
          onClick={onOpenMobileMenu}
          aria-label="Open navigation menu"
          className="rounded-md p-2 text-slate-600 hover:bg-slate-100 hover:text-slate-900 lg:hidden"
        >
          <Menu className="h-4 w-4" />
        </button>
        <div className="flex min-w-0 items-center gap-2 text-sm">
          <span className="font-mono text-xs font-medium text-slate-500 whitespace-nowrap shrink-0">
            {activeCase.code}
          </span>
          <span className="text-slate-300" aria-hidden="true">
            /
          </span>
          <h1 className="truncate font-display text-sm font-semibold text-slate-900">
            {TAB_TITLES[activeTab]}
          </h1>
          <span className="hidden text-slate-300 sm:inline" aria-hidden="true">
            ·
          </span>
          <span className="hidden font-mono text-xs text-slate-600 tabular-nums whitespace-nowrap sm:inline">
            Posterior {posteriorPct.toFixed(1)}%
          </span>
        </div>
      </div>

      {/* Right zone: 1 primary action */}
      <div className="flex shrink-0 items-center gap-3">
        <button
          type="button"
          onClick={onQuickExportDossier}
          className="inline-flex items-center gap-2 rounded-md bg-blue-700 px-3.5 py-2 text-xs font-medium text-white transition-colors hover:bg-blue-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-700 whitespace-nowrap shrink-0"
        >
          <FileDown className="h-3.5 w-3.5" />
          <span>Export Court Dossier</span>
        </button>
      </div>
    </header>
  );
}
