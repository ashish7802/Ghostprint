import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Cpu,
  GitBranch,
  Globe2,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import { fetchQuantumLoopScan, runGlobalQuantumScan } from '../api/client';
import { SIGNAL_MAP } from '../forensics/bayesian';
import type { QuantumLoopScanResult } from '../forensics/quantumLoopScanner';
import type { ForensicCase } from '../forensics/types';

interface QuantumScannerViewProps {
  forensicCase: ForensicCase;
}

export function QuantumScannerView({ forensicCase }: QuantumScannerViewProps) {
  const [scan, setScan] = useState<QuantumLoopScanResult | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [globalSweeping, setGlobalSweeping] = useState(false);
  const [globalSummary, setGlobalSummary] = useState<string | null>(null);

  const loadScan = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const result = await fetchQuantumLoopScan(forensicCase.id);
      setScan(result);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Quantum loop scan failed.');
    } finally {
      setLoading(false);
    }
  }, [forensicCase.id]);

  useEffect(() => {
    setGlobalSummary(null);
    void loadScan();
  }, [loadScan]);

  const handleGlobalSweep = async () => {
    setGlobalSweeping(true);
    setGlobalSummary(null);
    try {
      const res = await runGlobalQuantumScan();
      const totalLoops = res.scans.reduce((acc, s) => acc + s.closedLoopsDetected, 0);
      const totalPivots = res.scans.reduce((acc, s) => acc + s.crossCasePivots.length, 0);
      setGlobalSummary(
        `Global Sweep complete (${res.scannedUtc}): ${res.scannedCases} cases scanned, ${totalLoops} closed infrastructure/financial loops and ${totalPivots} cross-case pivots evaluated.`
      );
      const current = res.scans.find((s) => s.caseId === forensicCase.id);
      if (current) setScan(current);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Global sweep failed.');
    } finally {
      setGlobalSweeping(false);
    }
  };

  if (loading && !scan) {
    return (
      <div className="rounded-lg border border-slate-200 bg-white p-8 text-center text-xs text-slate-600">
        Running server-side Quantum Superposition & Multi-Loop Pattern Scan...
      </div>
    );
  }

  if (error || !scan) {
    return (
      <div className="rounded-lg border border-red-200 bg-red-50 p-5 text-xs text-red-900">
        {error ?? 'No scan result returned.'}
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col gap-3 border-b border-slate-200 pb-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h2 className="font-display text-lg font-bold text-slate-900">
            Quantum-Inspired Superposition & Multi-Loop Pattern Scanner ({forensicCase.code})
          </h2>
          <p className="text-xs text-slate-500">
            Exhaustive elementary cycle detection, all-pairs multi-hop amplitude interference, cross-case pivots, and victim-recovery leads
          </p>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => void loadScan()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            <span>Re-Scan Case</span>
          </button>
          <button
            type="button"
            onClick={() => void handleGlobalSweep()}
            disabled={globalSweeping}
            className="inline-flex items-center gap-1.5 rounded-md bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60"
          >
            <Globe2 className="h-3.5 w-3.5" />
            <span>{globalSweeping ? 'Sweeping All Cases...' : 'Global Cross-Case Sweep'}</span>
          </button>
        </div>
      </div>

      {globalSummary && (
        <div className="rounded-md border border-blue-200 bg-blue-50 px-4 py-3 text-xs font-medium text-blue-900">
          {globalSummary}
        </div>
      )}

      {/* KPI Strip */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs text-slate-500">Hypotheses Evaluated</p>
          <p className="mt-1 font-mono text-2xl font-bold text-slate-900 tabular-nums">
            {scan.totalHypothesesEvaluated}
          </p>
          <p className="mt-0.5 text-[11px] text-slate-500">Parallel path + loop states</p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs text-slate-500">Closed Loops Detected</p>
          <p className="mt-1 font-mono text-2xl font-bold text-slate-900 tabular-nums">
            {scan.closedLoopsDetected}
          </p>
          <p className="mt-0.5 text-[11px] text-slate-500">Elementary cycles (3..5 hops)</p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs text-slate-500">Phase Coherence Index</p>
          <p className="mt-1 font-mono text-2xl font-bold text-teal-700 tabular-nums">
            {(scan.coherenceIndex * 100).toFixed(1)}%
          </p>
          <p className="mt-0.5 text-[11px] text-slate-500">Constructive multi-vector ratio</p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs text-slate-500">Amplified Posterior</p>
          <p className="mt-1 font-mono text-2xl font-bold text-blue-700 tabular-nums">
            {scan.groverAmplifiedPosteriorPct}%
          </p>
          <p className="mt-0.5 text-[11px] text-slate-500">
            {scan.singleCategoryCapped ? 'Capped <=48% (single category)' : 'Grover-amplified multi-vector'}
          </p>
        </div>
      </div>

      {/* Closed Loops & Superposition Hypotheses */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        <section className="rounded-lg border border-slate-200 bg-white p-5 space-y-3">
          <div className="flex items-center gap-2">
            <GitBranch className="h-4 w-4 text-blue-700" />
            <h3 className="font-display text-sm font-bold text-slate-900">
              Detected Elementary Loops & Cycles ({scan.detectedLoops.length})
            </h3>
          </div>
          {scan.detectedLoops.length === 0 ? (
            <p className="text-xs text-slate-500">No closed cycles of length 3..5 detected in current subgraph.</p>
          ) : (
            <div className="space-y-2.5 max-h-96 overflow-y-auto pr-1">
              {scan.detectedLoops.map((loop) => (
                <div key={loop.id} className="rounded-md border border-slate-200 bg-slate-50 p-3 space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs font-semibold text-slate-900">
                      {loop.id} · {loop.loopType}
                    </span>
                    <span
                      className={`rounded px-2 py-0.5 font-mono text-[10px] font-semibold ${
                        loop.interferenceMode === 'CONSTRUCTIVE'
                          ? 'bg-teal-100 text-teal-800'
                          : loop.interferenceMode === 'MIXED'
                            ? 'bg-blue-100 text-blue-800'
                            : 'bg-amber-100 text-amber-800'
                      }`}
                    >
                      {loop.interferenceMode} ({loop.collapsedProbabilityPct}%)
                    </span>
                  </div>
                  <p className="font-mono text-[11px] text-slate-700 break-words">
                    {loop.nodeLabels.join(' → ')}
                  </p>
                  <p className="text-[11px] text-slate-500">{loop.explanation}</p>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="rounded-lg border border-slate-200 bg-white p-5 space-y-3">
          <div className="flex items-center gap-2">
            <Cpu className="h-4 w-4 text-teal-700" />
            <h3 className="font-display text-sm font-bold text-slate-900">
              Collapsed Quantum Hypotheses ({scan.hypotheses.length})
            </h3>
          </div>
          <div className="space-y-2.5 max-h-96 overflow-y-auto pr-1">
            {scan.hypotheses.map((h) => (
              <div key={h.id} className="rounded-md border border-slate-200 bg-slate-50 p-3 space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-slate-900">{h.targetPair}</span>
                  <span className="font-mono text-xs font-bold text-slate-900 tabular-nums">
                    {h.collapsedProbabilityPct}%
                  </span>
                </div>
                <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-600">
                  <span>{h.pathCount} parallel paths</span>
                  <span>·</span>
                  <span>{h.categoriesConverging.length} categories</span>
                  <span>·</span>
                  <span className="font-mono">{h.verdict}</span>
                </div>
              </div>
            ))}
          </div>
        </section>
      </div>

      {/* Cross-Case Pivots & Victim/Recovery Leads */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        <section className="rounded-lg border border-slate-200 bg-white p-5 space-y-3">
          <div className="flex items-center gap-2">
            <Activity className="h-4 w-4 text-indigo-700" />
            <h3 className="font-display text-sm font-bold text-slate-900">
              Cross-Case Global Pivots ({scan.crossCasePivots.length})
            </h3>
          </div>
          {scan.crossCasePivots.length === 0 ? (
            <p className="text-xs text-slate-500">
              No cross-case overlaps detected against other cases in local SQLite storage.
            </p>
          ) : (
            <div className="space-y-2.5">
              {scan.crossCasePivots.map((p, idx) => (
                <div key={`${p.otherCaseId}-${p.pivotType}-${idx}`} className="rounded-md border border-indigo-200 bg-indigo-50/50 p-3">
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-xs font-semibold text-indigo-950">
                      {p.otherCaseCode} · {p.pivotType}
                    </span>
                    <span className="font-mono text-xs font-bold text-indigo-800">
                      {(p.strength * 100).toFixed(0)}%
                    </span>
                  </div>
                  <p className="mt-1 text-xs text-slate-700">{p.evidenceSummary}</p>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="rounded-lg border border-slate-200 bg-white p-5 space-y-3">
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 text-amber-700" />
            <h3 className="font-display text-sm font-bold text-slate-900">
              Victim Protection & Asset Recovery Leads ({scan.victimRecoveryLeads.length})
            </h3>
          </div>
          <div className="space-y-2.5 max-h-80 overflow-y-auto pr-1">
            {scan.victimRecoveryLeads.map((lead) => (
              <div key={lead.id} className="rounded-md border border-slate-200 bg-slate-50 p-3 space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-slate-900">{lead.title}</span>
                  <span className="rounded bg-slate-200 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-slate-800">
                    {lead.severity}
                  </span>
                </div>
                <p className="text-[11px] text-slate-600">{lead.detail}</p>
                <p className="font-mono text-[10px] text-slate-400 truncate">
                  SHA-256: {lead.sourceSha256}
                </p>
              </div>
            ))}
          </div>
        </section>
      </div>

      {/* Top Entangled Signal Pairs */}
      <section className="rounded-lg border border-slate-200 bg-white p-5 space-y-3">
        <div className="flex items-center gap-2">
          <ShieldCheck className="h-4 w-4 text-teal-700" />
          <h3 className="font-display text-sm font-bold text-slate-900">
            8-Signal Pairwise Entanglement Coupling
          </h3>
        </div>
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-4">
          {scan.entanglementMatrix.map((cell) => (
            <div key={`${cell.signalA}-${cell.signalB}`} className="rounded-md border border-slate-200 bg-slate-50 p-2.5">
              <p className="text-[11px] font-medium text-slate-700">
                {SIGNAL_MAP[cell.signalA].shortLabel} ⊗ {SIGNAL_MAP[cell.signalB].shortLabel}
              </p>
              <p className="mt-1 font-mono text-sm font-bold text-slate-900 tabular-nums">
                {(cell.couplingScore * 100).toFixed(1)}%
              </p>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
