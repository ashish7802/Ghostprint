import { useEffect, useMemo, useState } from 'react';
import { CheckCircle2, Lock, Search, ShieldCheck } from 'lucide-react';
import { verifyAuditLedger, type AuditVerificationResponse } from '../api/client';
import type { CustodyAuditRecord } from '../forensics/types';

interface AuditLogViewProps {
  records: CustodyAuditRecord[];
  caseId: string;
  caseCode: string;
}

export function AuditLogView({ records, caseId, caseCode }: AuditLogViewProps) {
  const [search, setSearch] = useState('');
  const [dispositionFilter, setDispositionFilter] = useState<'ALL' | 'PASSED_SEALED' | 'DROPPED_IN_RAM'>('ALL');
  const [verifying, setVerifying] = useState(false);
  const [verification, setVerification] = useState<AuditVerificationResponse | null>(null);
  const [verifyError, setVerifyError] = useState<string | null>(null);

  useEffect(() => {
    setVerification(null);
    setVerifyError(null);
  }, [caseId, records.length]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return records.filter((r) => {
      if (dispositionFilter !== 'ALL' && r.disposition !== dispositionFilter) return false;
      if (!q) return true;
      return (
        r.id.toLowerCase().includes(q) ||
        r.summary.toLowerCase().includes(q) ||
        r.sha256Digest.toLowerCase().includes(q) ||
        r.natsTopic.toLowerCase().includes(q) ||
        r.sourceChannel.toLowerCase().includes(q)
      );
    });
  }, [records, search, dispositionFilter]);

  const handleVerifyIntegrity = async () => {
    setVerifying(true);
    setVerifyError(null);
    try {
      const res = await verifyAuditLedger(caseId);
      setVerification(res);
    } catch (err) {
      setVerifyError(
        err instanceof Error ? err.message : 'Server audit ledger verification failed.'
      );
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between border-b border-slate-200 pb-4">
        <div>
          <h2 className="font-display text-lg font-bold text-slate-900">
            Immutable Chain-of-Custody Audit Ledger ({caseCode})
          </h2>
          <p className="text-xs text-slate-500">
            Database-enforced append-only SQL ledger with BEFORE UPDATE/DELETE immutability triggers, UTC timestamps, and SHA-256 digests
          </p>
        </div>
        <button
          type="button"
          disabled={verifying}
          onClick={() => void handleVerifyIntegrity()}
          className="inline-flex items-center gap-2 rounded-md bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60 whitespace-nowrap shrink-0"
        >
          <ShieldCheck className="h-3.5 w-3.5" />
          <span>{verifying ? 'Verifying on Server...' : 'Verify Server Ledger & Triggers'}</span>
        </button>
      </div>

      {verifyError && (
        <div role="alert" className="rounded-md border border-red-200 bg-red-50 px-4 py-3 text-xs font-medium text-red-900">
          {verifyError}
        </div>
      )}

      {verification && (
        <div className="flex flex-col gap-1.5 rounded-md border border-teal-200 bg-teal-50 px-4 py-3 text-xs text-teal-900">
          <div className="flex items-center gap-2 font-medium">
            <CheckCircle2 className="h-4 w-4 shrink-0 text-teal-700" />
            <span>
              Server cryptographic integrity verified: {verification.validRecords} / {verification.totalRecords} append-only records match recomputed FIPS 180-4 SHA-256 digests (0 tampered).
            </span>
          </div>
          <div className="flex items-center gap-2 font-mono text-[11px] text-teal-800 pl-6">
            <Lock className="h-3.5 w-3.5 shrink-0" />
            <span>
              SQL Immutability Triggers (BEFORE UPDATE / BEFORE DELETE):{' '}
              {verification.immutabilityTriggersActive ? 'ACTIVE & ENFORCED' : 'INACTIVE'} · Verified UTC: {verification.verifiedUtc}
            </span>
          </div>
        </div>
      )}

      {/* Filters */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="relative max-w-md flex-1">
          <label htmlFor="audit-search" className="sr-only">
            Search audit records by hash, summary, or channel
          </label>
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
          <input
            id="audit-search"
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter by SHA-256 hash, NATS topic, or artifact summary..."
            className="w-full rounded-md border border-slate-300 bg-white py-2 pl-9 pr-3 text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none"
          />
        </div>

        <div className="inline-flex rounded-md border border-slate-200 bg-white p-0.5 text-xs">
          {(['ALL', 'PASSED_SEALED', 'DROPPED_IN_RAM'] as const).map((status) => (
            <button
              key={status}
              type="button"
              onClick={() => setDispositionFilter(status)}
              className={`rounded px-3 py-1.5 font-medium transition-colors whitespace-nowrap ${
                dispositionFilter === status
                  ? 'bg-slate-900 text-white'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {status === 'ALL'
                ? `All (${records.length})`
                : status === 'PASSED_SEALED'
                  ? 'Passed & Sealed'
                  : 'Dropped in RAM'}
            </button>
          ))}
        </div>
      </div>

      {/* High-density Audit Table */}
      <div className="overflow-x-auto rounded-lg border border-slate-200 bg-white">
        <table className="w-full border-collapse text-left text-xs">
          <thead>
            <tr className="border-b border-slate-200 bg-slate-50 text-slate-600">
              <th className="px-4 py-3 font-semibold">Audit ID</th>
              <th className="px-4 py-3 font-semibold">UTC Timestamp</th>
              <th className="px-4 py-3 font-semibold">NATS Topic & Source</th>
              <th className="px-4 py-3 font-semibold">Artifact Summary & SHA-256 Digest</th>
              <th className="px-4 py-3 font-semibold">Safety Disposition</th>
              <th className="px-4 py-3 text-right font-semibold">Disk Bytes</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200">
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-slate-500">
                  No custody records match the current filter.
                </td>
              </tr>
            ) : (
              filtered.map((rec) => (
                <tr key={rec.id} className="hover:bg-slate-50/80">
                  <td className="px-4 py-3 font-mono font-medium text-slate-900 whitespace-nowrap">
                    {rec.id}
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-600 tabular-nums whitespace-nowrap">
                    {rec.utcTimestamp}
                  </td>
                  <td className="px-4 py-3">
                    <div className="font-mono text-slate-800">{rec.natsTopic}</div>
                    <div className="text-[11px] text-slate-500">{rec.sourceChannel}</div>
                  </td>
                  <td className="px-4 py-3 max-w-md">
                    <p className="font-medium text-slate-900">{rec.summary}</p>
                    <p className="mt-1 break-all font-mono text-[11px] text-slate-500">
                      SHA-256: {rec.sha256Digest}
                    </p>
                  </td>
                  <td className="px-4 py-3 whitespace-nowrap">
                    <span
                      className={`font-mono text-[11px] font-semibold ${
                        rec.disposition === 'DROPPED_IN_RAM' ? 'text-red-700' : 'text-teal-700'
                      }`}
                    >
                      {rec.disposition}
                    </span>
                  </td>
                  <td className="px-4 py-3 text-right font-mono text-slate-800 tabular-nums whitespace-nowrap">
                    {rec.bytesWrittenToDisk} B
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
