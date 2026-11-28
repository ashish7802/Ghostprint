import {
  Activity,
  Cpu,
  FileCheck2,
  FlaskConical,
  Layers,
  Network,
  Radar,
  ShieldAlert,
  X,
} from 'lucide-react';
import type { ForensicCase } from '../forensics/types';

export type WorkspaceTab =
  | 'graph'
  | 'quantum'
  | 'monitor'
  | 'lab'
  | 'ingestion'
  | 'custody'
  | 'export'
  | 'architecture';

interface SidebarProps {
  activeTab: WorkspaceTab;
  onSelectTab: (tab: WorkspaceTab) => void;
  cases: ForensicCase[];
  activeCaseId: string;
  onSelectCase: (caseId: string) => void;
  auditCount: number;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

const NAV_ITEMS: Array<{
  id: WorkspaceTab;
  label: string;
  description: string;
  icon: typeof Network;
}> = [
  {
    id: 'graph',
    label: 'Identity Graph',
    description: 'Cytoscape & GraphRAG',
    icon: Network,
  },
  {
    id: 'quantum',
    label: 'Quantum Loop Scanner',
    description: 'Multi-loop & cross-case AI',
    icon: Cpu,
  },
  {
    id: 'monitor',
    label: 'Lifecycle & Watchlist',
    description: 'Passive footprint monitor',
    icon: Radar,
  },
  {
    id: 'lab',
    label: '8-Signal Forensic Lab',
    description: 'Live passive workers',
    icon: FlaskConical,
  },
  {
    id: 'ingestion',
    label: 'Ingestion & Safety Gate',
    description: 'RAM PDQ & NATS intake',
    icon: ShieldAlert,
  },
  {
    id: 'custody',
    label: 'Chain of Custody',
    description: 'Immutable SHA-256 log',
    icon: Activity,
  },
  {
    id: 'export',
    label: 'Dossier & STIX 2.1',
    description: 'PDF & OpenCTI / MISP',
    icon: FileCheck2,
  },
  {
    id: 'architecture',
    label: 'Architecture & Roadmap',
    description: '5-layer spec & 24-wk plan',
    icon: Layers,
  },
];

export function Sidebar({
  activeTab,
  onSelectTab,
  cases,
  activeCaseId,
  onSelectCase,
  auditCount,
  mobileOpen,
  onCloseMobile,
}: SidebarProps) {
  const sidebarContent = (
    <aside
      aria-label="Primary workspace navigation"
      className="flex h-full w-64 flex-col border-r border-slate-200 bg-white"
    >
      <div className="flex h-14 items-center justify-between border-b border-slate-200 px-5">
        <div className="flex items-center gap-2.5 min-w-0">
          <img
            src="/src/assets/images/ghostprint_v2_logo_1795814949112.jpg"
            alt="GhostPrint v2 emblem"
            referrerPolicy="no-referrer"
            className="h-7 w-7 shrink-0 rounded-md border border-slate-200 object-cover"
          />
          <span className="font-display text-base font-bold tracking-tight text-slate-900 whitespace-nowrap">
            GhostPrint v2
          </span>
        </div>
        <button
          type="button"
          onClick={onCloseMobile}
          aria-label="Close navigation drawer"
          className="rounded-md p-1.5 text-slate-500 hover:bg-slate-100 hover:text-slate-900 lg:hidden"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      {/* Case Selector */}
      <div className="border-b border-slate-200 px-4 py-4">
        <label
          htmlFor="case-selector"
          className="block text-xs font-medium text-slate-500 mb-1.5"
        >
          Active Investigation Case
        </label>
        <select
          id="case-selector"
          value={activeCaseId}
          onChange={(e) => onSelectCase(e.target.value)}
          className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-2 text-xs font-medium text-slate-900 focus:border-blue-600 focus:outline-none focus:ring-2 focus:ring-blue-600/20"
        >
          {cases.map((c) => (
            <option key={c.id} value={c.id}>
              {c.code} · {c.primaryAlias}
            </option>
          ))}
        </select>
      </div>

      {/* Navigation Links */}
      <nav className="flex-1 overflow-y-auto px-3 py-4" aria-label="Forensic modules">
        <ul className="space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;
            return (
              <li key={item.id}>
                <button
                  type="button"
                  onClick={() => {
                    onSelectTab(item.id);
                    onCloseMobile();
                  }}
                  aria-current={isActive ? 'page' : undefined}
                  className={`flex w-full items-start gap-3 rounded-md px-3 py-2.5 text-left transition-colors ${
                    isActive
                      ? 'bg-slate-900 text-white'
                      : 'text-slate-700 hover:bg-slate-100 hover:text-slate-900'
                  }`}
                >
                  <Icon
                    className={`mt-0.5 h-4 w-4 shrink-0 ${
                      isActive ? 'text-blue-300' : 'text-slate-400'
                    }`}
                  />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate text-sm font-medium whitespace-nowrap">
                        {item.label}
                      </span>
                      {item.id === 'custody' && (
                        <span
                          className={`font-mono text-xs tabular-nums ${
                            isActive ? 'text-slate-300' : 'text-slate-500'
                          }`}
                        >
                          {auditCount}
                        </span>
                      )}
                    </div>
                    <p
                      className={`truncate text-xs ${
                        isActive ? 'text-slate-300' : 'text-slate-500'
                      }`}
                    >
                      {item.description}
                    </p>
                  </div>
                </button>
              </li>
            );
          })}
        </ul>
      </nav>

      {/* Passive Legal Guardrail Summary */}
      <div className="border-t border-slate-200 px-5 py-4 text-xs text-slate-500 space-y-1">
        <p className="font-medium text-slate-700">Passive OSINT Boundary</p>
        <p className="leading-relaxed">
          RAM-only PDQ media gate · SHA-256 chain of custody · Human-in-the-loop review
        </p>
      </div>
    </aside>
  );

  return (
    <>
      <div className="hidden lg:block lg:shrink-0">{sidebarContent}</div>
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-slate-900/40"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <div className="relative z-10 h-full">{sidebarContent}</div>
        </div>
      )}
    </>
  );
}
