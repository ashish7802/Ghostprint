import { useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  CORE_LEGAL_PRINCIPLES,
  FIVE_STAGE_PIPELINE,
  IMPLEMENTATION_ROADMAP,
  OPEN_SOURCE_REFERENCES,
  REPO_BLUEPRINT_FILES,
  REPO_DIRECTORY_TREE,
  TECHNOLOGY_INTERCONNECTION_MATRIX,
} from '../data/architectureSpec';
import { EIGHT_SIGNALS } from '../forensics/bayesian';

export function ArchitectureView() {
  const [selectedBlueprintIdx, setSelectedBlueprintIdx] = useState(0);
  const activeBlueprint = REPO_BLUEPRINT_FILES[selectedBlueprintIdx];

  const weightChartData = EIGHT_SIGNALS.map((s) => ({
    name: s.shortLabel,
    weightPct: Math.round(s.weight * 100),
  }));

  return (
    <div className="space-y-8">
      {/* Header */}
      <div className="border-b border-slate-200 pb-4">
        <h2 className="font-display text-lg font-bold text-slate-900">
          GhostPrint v2 — Five-Layer Architecture, Interconnection Matrix & 24-Week Plan
        </h2>
        <p className="text-xs text-slate-500">
          100% passive, event-driven open-source microservices blueprint from isolated Tor/Telegram collection to court-ready dossiers
        </p>
      </div>

      {/* 5-Stage End-to-End Microservices Pipeline (Figure 2) */}
      <section className="space-y-3">
        <h3 className="font-display text-sm font-semibold text-slate-900">
          01. End-to-End Five-Layer Microservices Pipeline
        </h3>
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-5">
          {FIVE_STAGE_PIPELINE.map((st) => (
            <div
              key={st.stage}
              className="flex flex-col justify-between rounded-lg border border-slate-200 bg-white p-4 space-y-3"
            >
              <div className="space-y-2">
                <div className="space-y-0.5">
                  <p className="font-mono text-xs font-semibold text-blue-700 whitespace-nowrap">
                    Stage {st.stage}
                  </p>
                  <p className="text-[11px] font-medium text-slate-500 leading-snug">
                    {st.subtitle}
                  </p>
                </div>
                <h4 className="font-display text-sm font-bold text-slate-900">{st.title}</h4>
                <ul className="space-y-1 text-xs text-slate-600">
                  {st.components.map((comp) => (
                    <li key={comp} className="leading-snug">
                      · {comp}
                    </li>
                  ))}
                </ul>
              </div>
              <div className="border-t border-slate-100 pt-2.5 text-[11px] space-y-1">
                <p className="font-mono text-slate-700">{st.protocol}</p>
                <p className="text-slate-500 leading-relaxed">{st.guarantee}</p>
              </div>
            </div>
          ))}
        </div>

        {/* Figure 2 Key Architectural & Legal Guarantees Banner */}
        <div className="rounded-lg border border-slate-200 bg-slate-100/70 px-5 py-3.5 text-xs text-slate-700 space-y-1">
          <p className="font-display font-semibold text-slate-900">
            Key Architectural & Legal Guarantees (Figure 2)
          </p>
          <p>
            · <strong className="font-semibold text-slate-900">Zero Root Exposure:</strong> All crawlers run in ephemeral, non-root Docker containers routed strictly over Tor SOCKS5.
          </p>
          <p>
            · <strong className="font-semibold text-slate-900">Zero Black-Box Accusations:</strong> Every Neo4j edge stores the exact source SHA-256 hash, UTC timestamp, and forensic sub-score.
          </p>
        </div>
      </section>

      {/* Technology Interconnection Matrix (7 Rows) */}
      <section className="space-y-3">
        <h3 className="font-display text-sm font-semibold text-slate-900">
          02. Technology Interconnection Matrix
        </h3>
        <div className="overflow-x-auto rounded-lg border border-slate-200 bg-white">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-slate-600">
                <th className="px-4 py-3 font-semibold">Source Component</th>
                <th className="px-4 py-3 font-semibold">Target Component</th>
                <th className="px-4 py-3 font-semibold">Protocol / Format</th>
                <th className="px-4 py-3 font-semibold">Exact Data Transferred</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {TECHNOLOGY_INTERCONNECTION_MATRIX.map((row) => (
                <tr key={`${row.source}-${row.target}`} className="hover:bg-slate-50/70">
                  <td className="px-4 py-3 font-medium text-slate-900 whitespace-nowrap">
                    {row.source}
                  </td>
                  <td className="px-4 py-3 font-medium text-slate-900 whitespace-nowrap">
                    {row.target}
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-700 whitespace-nowrap">
                    {row.protocol}
                  </td>
                  <td className="px-4 py-3 text-slate-600">{row.dataTransferred}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Figure 3: 8-Signal Weights + 24-Week Phased Gantt */}
      <section className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-3 xl:col-span-5">
          <div>
            <h3 className="font-display text-sm font-semibold text-slate-900">
              03. Eight-Signal Scoring Model (Total = 100%)
            </h3>
            <p className="text-xs text-slate-500">
              Illustrative composite weights from GhostPrint v2 Figure 3
            </p>
          </div>
          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={weightChartData}
                layout="vertical"
                margin={{ top: 4, right: 20, left: 16, bottom: 0 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" horizontal={false} />
                <XAxis
                  type="number"
                  domain={[0, 25]}
                  tickFormatter={(v) => `${v}%`}
                  tick={{ fontSize: 10, fill: '#64748b' }}
                />
                <YAxis
                  type="category"
                  dataKey="name"
                  width={84}
                  tick={{ fontSize: 11, fill: '#0f172a' }}
                />
                <Tooltip formatter={(val) => [`${val ?? 0}%`, 'Weight']} />
                <Bar dataKey="weightPct" fill="#1d4ed8" radius={[0, 3, 3, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-4 xl:col-span-7">
          <div>
            <h3 className="font-display text-sm font-semibold text-slate-900">
              04. 24-Week Phased Implementation Roadmap
            </h3>
            <p className="text-xs text-slate-500">
              Four six-week phases with offline legal benchmarking, RAM firewall testing, GNN evaluation, and open-source release
            </p>
          </div>

          {/* Figure 3 24-Week Milestone Axis */}
          <div className="grid grid-cols-12 items-center gap-2 border-b border-slate-200 pb-2 text-[10px] font-mono text-slate-500">
            <span className="col-span-5 font-sans font-medium text-slate-600">Milestone Deliverable</span>
            <div className="col-span-7 flex items-center justify-between">
              <span>Wk 0</span>
              <span>Wk 6 (MVP)</span>
              <span>Wk 12 (Forensics)</span>
              <span>Wk 18 (GNN AI)</span>
              <span>Wk 24 (Launch)</span>
            </div>
          </div>

          <div className="space-y-3">
            {IMPLEMENTATION_ROADMAP.map((phase) => (
              <div key={phase.phase} className="space-y-2 border-b border-slate-100 pb-3 last:border-b-0">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="font-semibold text-slate-900">{phase.phase}</span>
                  <span className="font-mono text-slate-500">{phase.timeline}</span>
                </div>
                <div className="space-y-1.5">
                  {phase.milestones.map((m) => {
                    const leftPct = ((m.startWeek - 1) / 24) * 100;
                    const widthPct = ((m.endWeek - m.startWeek + 1) / 24) * 100;
                    return (
                      <div key={m.label} className="grid grid-cols-12 items-center gap-2 text-[11px]">
                        <span className="col-span-5 truncate text-slate-600">{m.label}</span>
                        <div className="col-span-7 h-4 rounded bg-slate-100 relative overflow-hidden">
                          <div
                            className="absolute top-0.5 bottom-0.5 rounded bg-blue-700 text-[10px] font-mono text-white flex items-center justify-center"
                            style={{ left: `${leftPct}%`, width: `${widthPct}%` }}
                          >
                            W{m.startWeek}–W{m.endWeek}
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
                <p className="text-xs text-slate-600">
                  <strong className="font-medium text-slate-800">Deliverables:</strong> {phase.deliverables}
                </p>
                <p className="text-xs text-slate-500">
                  <strong className="font-medium text-slate-700">Legal Validation:</strong> {phase.validationMetric}
                </p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Open-Source Repository Layout & Blueprint File Viewer */}
      <section className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-3 xl:col-span-5">
          <h3 className="font-display text-sm font-semibold text-slate-900">
            05. Open-Source Repository Directory Layout
          </h3>
          <ul className="divide-y divide-slate-100 text-xs">
            {REPO_DIRECTORY_TREE.map((item) => (
              <li key={item.path} className="py-2">
                <span className="font-mono font-semibold text-blue-800">{item.path}</span>
                <p className="mt-0.5 text-slate-600">{item.note}</p>
              </li>
            ))}
          </ul>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-4 xl:col-span-7">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="font-display text-sm font-semibold text-slate-900">
                Inspect Reference Infrastructure Blueprints
              </h3>
              <p className="text-xs text-slate-500">{activeBlueprint.description}</p>
            </div>
            <div className="flex flex-wrap gap-1 rounded-md border border-slate-200 bg-slate-50 p-0.5">
              {REPO_BLUEPRINT_FILES.map((bp, idx) => (
                <button
                  key={bp.path}
                  type="button"
                  onClick={() => setSelectedBlueprintIdx(idx)}
                  className={`rounded px-2.5 py-1 font-mono text-[11px] font-medium whitespace-nowrap ${
                    idx === selectedBlueprintIdx
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {bp.path.split('/').pop()}
                </button>
              ))}
            </div>
          </div>

          <pre className="max-h-[420px] overflow-auto rounded-md border border-slate-200 bg-slate-950 p-4 font-mono text-xs leading-relaxed text-slate-100">
            {activeBlueprint.content}
          </pre>
        </div>
      </section>

      {/* Core Legal & Ethical Principles + Primary Open-Source References */}
      <section className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-4">
          <h3 className="font-display text-sm font-semibold text-slate-900">
            06. Core Legal & Ethical Guardrails
          </h3>
          <div className="divide-y divide-slate-100">
            {CORE_LEGAL_PRINCIPLES.map((p) => (
              <div key={p.index} className="py-3 first:pt-0 last:pb-0">
                <p className="text-xs font-semibold text-slate-900">
                  {p.index}. {p.title}
                </p>
                <p className="mt-1 text-xs leading-relaxed text-slate-600">{p.body}</p>
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-3">
          <h3 className="font-display text-sm font-semibold text-slate-900">
            07. Primary Open-Source & Academic References
          </h3>
          <ol className="list-decimal pl-5 space-y-1.5 text-xs text-slate-600">
            {OPEN_SOURCE_REFERENCES.map((ref) => (
              <li key={ref} className="leading-relaxed">
                {ref}
              </li>
            ))}
          </ol>
        </div>
      </section>
    </div>
  );
}
