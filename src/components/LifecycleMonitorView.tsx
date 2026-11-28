import { useCallback, useEffect, useState } from 'react';
import {
  Clock,
  Eye,
  Plus,
  Radar,
  RefreshCw,
  Trash2,
} from 'lucide-react';
import {
  createWatchlistRule,
  deleteWatchlistRule,
  fetchLifecycleMonitor,
  runMonitorSweep,
} from '../api/client';
import type { LifecycleMonitorSnapshot, WatchlistRule } from '../forensics/footprintMonitor';
import type { ForensicCase } from '../forensics/types';

interface LifecycleMonitorViewProps {
  forensicCase: ForensicCase;
}

export function LifecycleMonitorView({ forensicCase }: LifecycleMonitorViewProps) {
  const [snapshot, setSnapshot] = useState<LifecycleMonitorSnapshot | null>(null);
  const [rules, setRules] = useState<WatchlistRule[]>([]);
  const [loading, setLoading] = useState(true);
  const [sweeping, setSweeping] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [indicatorType, setIndicatorType] = useState<WatchlistRule['indicatorType']>('ALIAS');
  const [indicatorValue, setIndicatorValue] = useState('');
  const [label, setLabel] = useState('');
  const [adding, setAdding] = useState(false);

  const loadMonitor = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await fetchLifecycleMonitor(forensicCase.id);
      setSnapshot(data.snapshot);
      setRules(data.rules);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load passive monitor.');
    } finally {
      setLoading(false);
    }
  }, [forensicCase.id]);

  useEffect(() => {
    void loadMonitor();
  }, [loadMonitor]);

  const handleAddRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!indicatorValue.trim()) return;
    setAdding(true);
    setError(null);
    try {
      await createWatchlistRule(forensicCase.id, {
        indicatorType,
        indicatorValue: indicatorValue.trim(),
        label: label.trim() || indicatorValue.trim(),
      });
      setIndicatorValue('');
      setLabel('');
      await loadMonitor();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to add watchlist rule.');
    } finally {
      setAdding(false);
    }
  };

  const handleSweep = async () => {
    setSweeping(true);
    setError(null);
    try {
      const res = await runMonitorSweep(forensicCase.id);
      setSnapshot(res.snapshot);
      setRules(res.rules);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Passive sweep failed.');
    } finally {
      setSweeping(false);
    }
  };

  const handleDeleteRule = async (ruleId: string) => {
    try {
      await deleteWatchlistRule(forensicCase.id, ruleId);
      await loadMonitor();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to remove rule.');
    }
  };

  if (loading && !snapshot) {
    return (
      <div className="rounded-lg border border-slate-200 bg-white p-8 text-center text-xs text-slate-600">
        Loading Passive Footprint Monitor & Actor Lifecycle Timeline...
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 border-b border-slate-200 pb-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h2 className="font-display text-lg font-bold text-slate-900">
            Passive Footprint Monitor & Actor Lifecycle ({forensicCase.code})
          </h2>
          <p className="text-xs text-slate-500">
            100% passive OSINT watchlist rules, multi-footprint clustering, and chronological actor lifecycle reconstruction
          </p>
        </div>
        <button
          type="button"
          onClick={() => void handleSweep()}
          disabled={sweeping}
          className="inline-flex items-center gap-2 rounded-md bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60 shrink-0"
        >
          {sweeping ? <RefreshCw className="h-3.5 w-3.5 animate-spin" /> : <Radar className="h-3.5 w-3.5" />}
          <span>{sweeping ? 'Running Passive Sweep...' : 'Run Passive Sweep & Seal Audit'}</span>
        </button>
      </div>

      {error && (
        <div role="alert" className="rounded-md border border-red-200 bg-red-50 px-4 py-3 text-xs text-red-900">
          {error}
        </div>
      )}

      {/* Watchlist Rule Creator + Active Rules */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        <section className="rounded-lg border border-slate-200 bg-white p-5 space-y-4 xl:col-span-5">
          <div className="flex items-center gap-2">
            <Eye className="h-4 w-4 text-blue-700" />
            <h3 className="font-display text-sm font-bold text-slate-900">
              Passive Watchlist Rules ({rules.length})
            </h3>
          </div>

          <form onSubmit={(e) => void handleAddRule(e)} className="space-y-3">
            <div className="grid grid-cols-2 gap-2">
              <select
                value={indicatorType}
                onChange={(e) => setIndicatorType(e.target.value as WatchlistRule['indicatorType'])}
                className="rounded-md border border-slate-300 bg-white px-2.5 py-2 text-xs text-slate-900"
              >
                <option value="ALIAS">Alias / Handle</option>
                <option value="WALLET">Crypto Wallet</option>
                <option value="PGP_KEY">PGP Fingerprint</option>
                <option value="ONION_MIRROR">Onion v3 Mirror</option>
                <option value="ASN_IP_PASSIVE">Passive ASN / Leaked IP</option>
                <option value="CLEARNET_HANDLE">Clearnet Handle</option>
              </select>
              <input
                type="text"
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                placeholder="Rule label (optional)"
                className="rounded-md border border-slate-300 bg-white px-2.5 py-2 text-xs text-slate-900"
              />
            </div>
            <div className="flex gap-2">
              <input
                type="text"
                value={indicatorValue}
                onChange={(e) => setIndicatorValue(e.target.value)}
                placeholder="Indicator value (e.g. Kestrel, 0x..., PostNL, PGP hex)"
                className="flex-1 rounded-md border border-slate-300 bg-white px-2.5 py-2 text-xs text-slate-900"
              />
              <button
                type="submit"
                disabled={adding || !indicatorValue.trim()}
                className="inline-flex items-center gap-1 rounded-md bg-blue-700 px-3 py-2 text-xs font-medium text-white hover:bg-blue-800 disabled:opacity-50"
              >
                <Plus className="h-3.5 w-3.5" />
                <span>Watch</span>
              </button>
            </div>
          </form>

          <div className="space-y-2 max-h-64 overflow-y-auto">
            {rules.length === 0 ? (
              <p className="text-xs text-slate-500">No watchlist rules registered for this case yet.</p>
            ) : (
              rules.map((r) => (
                <div key={r.id} className="flex items-center justify-between gap-2 rounded-md border border-slate-200 bg-slate-50 px-3 py-2">
                  <div className="min-w-0">
                    <p className="font-mono text-xs font-semibold text-slate-900 truncate">
                      {r.indicatorType}: {r.indicatorValue}
                    </p>
                    <p className="text-[11px] text-slate-500">
                      Hits: {r.hitCount} {r.lastSweptUtc ? `· Swept ${r.lastSweptUtc.slice(11, 19)}Z` : ''}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => void handleDeleteRule(r.id)}
                    aria-label={`Delete rule ${r.label}`}
                    className="rounded p-1 text-slate-400 hover:bg-slate-200 hover:text-red-700"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              ))
            )}
          </div>
        </section>

        {/* Footprint Clusters & Watchlist Hits */}
        <section className="rounded-lg border border-slate-200 bg-white p-5 space-y-4 xl:col-span-7">
          <h3 className="font-display text-sm font-bold text-slate-900">
            Passive Footprint Clusters & Watchlist Hits
          </h3>

          {snapshot && snapshot.watchlistHits.length > 0 && (
            <div className="space-y-2">
              {snapshot.watchlistHits.map((h, i) => (
                <div key={`${h.ruleId}-${i}`} className="rounded-md border border-teal-200 bg-teal-50 px-3 py-2 text-xs text-teal-950">
                  <span className="font-mono font-semibold">{h.indicatorType} ({h.indicatorValue})</span> matched in{' '}
                  <span className="font-semibold">{h.matchedIn}</span> ({Math.round(h.confidence * 100)}%)
                </div>
              ))}
            </div>
          )}

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            {snapshot?.footprintClusters.map((fp) => (
              <div key={fp.id} className="rounded-md border border-slate-200 bg-slate-50 p-3 space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-slate-900">{fp.title}</span>
                  <span className="font-mono text-xs font-bold text-blue-700">
                    {Math.round(fp.confidence * 100)}%
                  </span>
                </div>
                <p className="text-[11px] text-slate-600">{fp.explanation}</p>
                <div className="flex flex-wrap gap-1">
                  {fp.indicators.slice(0, 4).map((ind) => (
                    <span key={ind} className="rounded bg-white border border-slate-200 px-1.5 py-0.5 font-mono text-[10px] text-slate-700">
                      {ind}
                    </span>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </section>
      </div>

      {/* Chronological Actor Lifecycle Timeline */}
      <section className="rounded-lg border border-slate-200 bg-white p-5 space-y-3">
        <div className="flex items-center gap-2">
          <Clock className="h-4 w-4 text-slate-700" />
          <h3 className="font-display text-sm font-bold text-slate-900">
            Chronological Actor Lifecycle Timeline ({snapshot?.totalTimelineEvents ?? 0} events)
          </h3>
        </div>
        <div className="space-y-2 max-h-96 overflow-y-auto pr-1">
          {snapshot?.timeline.map((ev) => (
            <div key={ev.id} className="flex flex-col gap-1 rounded-md border border-slate-200 bg-slate-50 px-3 py-2 sm:flex-row sm:items-center sm:justify-between">
              <div className="min-w-0 space-y-0.5">
                <div className="flex items-center gap-2">
                  <span className="rounded bg-slate-200 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-slate-800">
                    {ev.phase}
                  </span>
                  <span className="text-xs font-semibold text-slate-900 truncate">{ev.title}</span>
                </div>
                <p className="text-[11px] text-slate-600 truncate">{ev.detail}</p>
              </div>
              <div className="shrink-0 text-right font-mono text-[10px] text-slate-500">
                <div>{ev.utcTimestamp}</div>
                <div>SHA: {ev.sourceSha256.slice(0, 14)}...</div>
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
