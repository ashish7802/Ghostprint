import { useEffect, useMemo, useRef, useState } from 'react';
import cytoscape, { type Core } from 'cytoscape';
import {
  FileDown,
  Maximize2,
  RotateCcw,
  Search,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import { EIGHT_SIGNALS, SIGNAL_MAP, computeBayesianFusion } from '../forensics/bayesian';
import { predictMultiHopLinks, type GraphRagQueryResult } from '../forensics/gnnGraphRag';
import { runGraphRagQuery } from '../api/client';
import type { ForensicCase, ForensicEdge, ForensicNode, GraphNodeType, SignalKey } from '../forensics/types';

interface IdentityGraphViewProps {
  forensicCase: ForensicCase;
  onNavigateExport: () => void;
}

const NODE_COLORS: Record<GraphNodeType, string> = {
  Alias: '#1d4ed8',
  Market: '#475569',
  Wallet: '#0f766e',
  PGPKey: '#7c2d12',
  DeviceSensor: '#0e7490',
  LogisticsHub: '#4338ca',
};

const NODE_SHAPES: Record<GraphNodeType, string> = {
  Alias: 'round-rectangle',
  Market: 'rectangle',
  Wallet: 'diamond',
  PGPKey: 'hexagon',
  DeviceSensor: 'octagon',
  LogisticsHub: 'barrel',
};

type LayoutMode = 'cose' | 'concentric' | 'breadthfirst';

const EXAMPLE_QUERIES = [
  'Find shared camera sensor PRNU links',
  'Trace cross-chain crypto wallet bridge hops',
  'Show multi-hop GNN paths between migrated aliases',
  'Inspect PGP key and logistics hub overlap',
];

export function IdentityGraphView({ forensicCase, onNavigateExport }: IdentityGraphViewProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const cyRef = useRef<Core | null>(null);

  const [layoutMode, setLayoutMode] = useState<LayoutMode>('cose');
  const [signalFilter, setSignalFilter] = useState<SignalKey | 'all'>('all');
  const [queryInput, setQueryInput] = useState('');
  const [ragResult, setRagResult] = useState<GraphRagQueryResult | null>(null);
  const [selectedNode, setSelectedNode] = useState<ForensicNode | null>(
    forensicCase.nodes[0] ?? null
  );
  const [selectedEdge, setSelectedEdge] = useState<ForensicEdge | null>(null);

  const fusion = useMemo(
    () => computeBayesianFusion(forensicCase.signalScores),
    [forensicCase.signalScores]
  );

  const multiHopPredictions = useMemo(
    () => predictMultiHopLinks(forensicCase.nodes, forensicCase.edges),
    [forensicCase.nodes, forensicCase.edges]
  );

  // Reset selection & query when switching cases
  useEffect(() => {
    setSelectedNode(forensicCase.nodes[0] ?? null);
    setSelectedEdge(null);
    setRagResult(null);
    setQueryInput('');
    setSignalFilter('all');
  }, [forensicCase.id, forensicCase.nodes]);

  const visibleEdges = useMemo(() => {
    if (signalFilter === 'all') return forensicCase.edges;
    return forensicCase.edges.filter((e) => e.signal === signalFilter);
  }, [forensicCase.edges, signalFilter]);

  const visibleNodes = useMemo(() => {
    if (signalFilter === 'all') return forensicCase.nodes;
    const keepIds = new Set<string>();
    for (const e of visibleEdges) {
      keepIds.add(e.source);
      keepIds.add(e.target);
    }
    return forensicCase.nodes.filter((n) => keepIds.has(n.id));
  }, [forensicCase.nodes, visibleEdges, signalFilter]);

  // Mount & update Cytoscape.js graph
  useEffect(() => {
    if (!containerRef.current) return;

    const highlightedNodes = new Set(ragResult?.matchedNodeIds ?? []);
    const highlightedEdges = new Set(ragResult?.matchedEdgeIds ?? []);
    const hasHighlight = highlightedNodes.size > 0;

    const elements = [
      ...visibleNodes.map((n) => ({
        data: {
          id: n.id,
          label: n.label,
          nodeType: n.type,
          bgColor: NODE_COLORS[n.type],
          shape: NODE_SHAPES[n.type],
          dimmed: hasHighlight && !highlightedNodes.has(n.id) ? 1 : 0,
        },
      })),
      ...visibleEdges.map((e) => ({
        data: {
          id: e.id,
          source: e.source,
          target: e.target,
          label: `${e.relation} (${Math.round(e.subScore * 100)}%)`,
          subScore: e.subScore,
          multiHop: e.multiHop ? 1 : 0,
          dimmed: hasHighlight && !highlightedEdges.has(e.id) ? 1 : 0,
        },
      })),
    ];

    const cy = cytoscape({
      container: containerRef.current,
      elements,
      minZoom: 0.45,
      maxZoom: 2.2,
      style: [
        {
          selector: 'node',
          style: {
            label: 'data(label)',
            'background-color': 'data(bgColor)',
            shape: 'data(shape)' as cytoscape.Css.NodeShape,
            color: '#0f172a',
            'font-family': 'Public Sans, sans-serif',
            'font-size': '11px',
            'font-weight': 600,
            'text-valign': 'bottom',
            'text-halign': 'center',
            'text-margin-y': 7,
            'text-background-color': '#ffffff',
            'text-background-opacity': 0.94,
            'text-background-padding': '3px',
            'text-max-width': '130px',
            'text-wrap': 'ellipsis',
            width: 34,
            height: 34,
            'border-width': 2,
            'border-color': '#ffffff',
          },
        },
        {
          selector: 'node[dimmed = 1]',
          style: {
            opacity: 0.2,
          },
        },
        {
          selector: 'node:selected',
          style: {
            'border-width': 3,
            'border-color': '#0f172a',
            width: 40,
            height: 40,
          },
        },
        {
          selector: 'edge',
          style: {
            width: 1.75,
            'line-color': '#cbd5e1',
            'target-arrow-color': '#94a3b8',
            'target-arrow-shape': 'triangle',
            'arrow-scale': 0.85,
            'curve-style': 'bezier',
            label: '',
          },
        },
        {
          selector: 'edge[multiHop = 1]',
          style: {
            'line-style': 'dashed',
            'line-color': '#1d4ed8',
            'target-arrow-color': '#1d4ed8',
            width: 2.25,
          },
        },
        {
          selector: 'edge[dimmed = 0]',
          style: {
            'line-color': hasHighlight ? '#1d4ed8' : '#94a3b8',
            'target-arrow-color': hasHighlight ? '#1d4ed8' : '#64748b',
            width: hasHighlight ? 2.5 : 1.75,
            label: hasHighlight ? 'data(label)' : '',
            'font-family': 'JetBrains Mono, monospace',
            'font-size': '9px',
            color: '#1e293b',
            'text-rotation': 'autorotate',
            'text-background-color': '#ffffff',
            'text-background-opacity': 0.94,
            'text-background-padding': '2px',
          },
        },
        {
          selector: 'edge[dimmed = 1]',
          style: {
            opacity: 0.14,
            label: '',
          },
        },
        {
          selector: 'edge:selected',
          style: {
            'line-color': '#0f172a',
            'target-arrow-color': '#0f172a',
            width: 3,
            label: 'data(label)',
            'font-family': 'JetBrains Mono, monospace',
            'font-size': '9.5px',
            color: '#0f172a',
            'text-rotation': 'autorotate',
            'text-background-color': '#ffffff',
            'text-background-opacity': 0.96,
            'text-background-padding': '3px',
          },
        },
      ],
      layout:
        layoutMode === 'cose'
          ? {
              name: 'cose',
              animate: false,
              randomize: false,
              padding: 40,
              nodeRepulsion: () => 220000,
              nodeOverlap: 36,
              idealEdgeLength: () => 135,
              edgeElasticity: () => 100,
              gravity: 0.45,
              numIter: 1000,
              fit: true,
            }
          : layoutMode === 'concentric'
            ? {
                name: 'concentric',
                animate: false,
                padding: 40,
                minNodeSpacing: 72,
                avoidOverlap: true,
                fit: true,
              }
            : {
                name: 'breadthfirst',
                animate: false,
                padding: 40,
                spacingFactor: 1.45,
                avoidOverlap: true,
                fit: true,
              },
    });

    cy.on('layoutstop', () => {
      cy.resize();
      cy.fit(undefined, 38);
    });
    cy.resize();
    cy.fit(undefined, 38);

    cy.on('tap', 'node', (evt) => {
      const id = evt.target.id();
      const found = forensicCase.nodes.find((n) => n.id === id) ?? null;
      setSelectedNode(found);
      setSelectedEdge(null);
    });

    cy.on('tap', 'edge', (evt) => {
      const id = evt.target.id();
      const found = forensicCase.edges.find((e) => e.id === id) ?? null;
      setSelectedEdge(found);
      setSelectedNode(null);
    });

    cyRef.current = cy;

    return () => {
      cy.destroy();
      cyRef.current = null;
    };
  }, [visibleNodes, visibleEdges, layoutMode, ragResult, forensicCase.nodes, forensicCase.edges]);

  const handleRunGraphRag = async (queryText?: string) => {
    const q = (queryText ?? queryInput).trim();
    if (!q) {
      setRagResult(null);
      return;
    }
    setQueryInput(q);
    try {
      const res = await runGraphRagQuery(forensicCase.id, q);
      setRagResult(res);
    } catch {
      setRagResult(null);
    }
  };

  const handleZoom = (factor: number) => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.zoom({
      level: cy.zoom() * factor,
      renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 },
    });
  };

  const handleFit = () => {
    cyRef.current?.fit(undefined, 48);
  };

  return (
    <div className="space-y-6">
      {/* Executive Case Summary Strip */}
      <section className="rounded-lg border border-slate-200 bg-white p-5">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
          <div className="max-w-3xl space-y-1.5">
            <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-slate-500">
              <span className="font-mono font-medium text-slate-700">{forensicCase.code}</span>
              <span aria-hidden="true">·</span>
              <span className="font-medium text-slate-700">{forensicCase.classification}</span>
            </div>
            <h2 className="font-display text-xl font-bold tracking-tight text-slate-900">
              {forensicCase.title}
            </h2>
            <p className="text-sm leading-relaxed text-slate-600">{forensicCase.summary}</p>
            <p className="text-xs text-slate-500">Source Scope: {forensicCase.datasetOrigin}</p>
          </div>

          <div className="grid shrink-0 grid-cols-3 gap-6 border-t border-slate-200 pt-4 lg:border-t-0 lg:border-l lg:pl-6 lg:pt-0">
            <div>
              <p className="text-xs text-slate-500">Bayesian Posterior</p>
              <p className="mt-1 font-mono text-2xl font-semibold text-slate-900 tabular-nums">
                {fusion.bayesianPosterior}%
              </p>
              <p className="mt-0.5 text-xs text-teal-700 font-medium">
                {fusion.corroboratingCategories} independent vectors
              </p>
            </div>
            <div>
              <p className="text-xs text-slate-500">Graph Entities</p>
              <p className="mt-1 font-mono text-2xl font-semibold text-slate-900 tabular-nums">
                {forensicCase.nodes.length}
              </p>
              <p className="mt-0.5 text-xs text-slate-500 tabular-nums">
                {forensicCase.edges.length} verified edges
              </p>
            </div>
            <div>
              <p className="text-xs text-slate-500">Multi-Hop Ties</p>
              <p className="mt-1 font-mono text-2xl font-semibold text-slate-900 tabular-nums">
                {multiHopPredictions.length}
              </p>
              <p className="mt-0.5 text-xs text-slate-500">PyG GNN evaluated</p>
            </div>
          </div>
        </div>
      </section>

      {/* Neo4j GraphRAG Natural-Language Query Bar */}
      <section className="rounded-lg border border-slate-200 bg-white p-4">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            handleRunGraphRag();
          }}
          className="flex flex-col gap-3 sm:flex-row"
        >
          <div className="relative flex-1">
            <label htmlFor="graphrag-query" className="sr-only">
              Query identity graph via Neo4j GraphRAG
            </label>
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
            <input
              id="graphrag-query"
              type="text"
              value={queryInput}
              onChange={(e) => setQueryInput(e.target.value)}
              placeholder="Ask Neo4j GraphRAG in natural language (e.g., Find shared camera sensor PRNU links or bridge hops)"
              className="w-full rounded-md border border-slate-300 bg-white py-2 pl-9 pr-3 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none focus:ring-2 focus:ring-blue-600/20"
            />
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="submit"
              className="rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-slate-800 whitespace-nowrap"
            >
              Run GraphRAG
            </button>
            {ragResult && (
              <button
                type="button"
                onClick={() => {
                  setRagResult(null);
                  setQueryInput('');
                }}
                className="rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap"
              >
                Reset
              </button>
            )}
          </div>
        </form>

        <div className="mt-2.5 flex flex-wrap items-center gap-2 text-xs">
          <span className="text-slate-500">Suggested queries:</span>
          {EXAMPLE_QUERIES.map((example) => (
            <button
              key={example}
              type="button"
              onClick={() => handleRunGraphRag(example)}
              className="text-blue-700 underline-offset-2 hover:underline"
            >
              {example}
            </button>
          ))}
        </div>

        {ragResult && (
          <div className="mt-4 border-t border-slate-200 pt-3">
            <p className="text-xs font-medium text-slate-800">{ragResult.summary}</p>
            <pre className="mt-2 overflow-x-auto rounded-md border border-slate-200 bg-slate-50 p-3 font-mono text-xs text-slate-700">
              {ragResult.generatedCypher}
            </pre>
          </div>
        )}
      </section>

      {/* Main Split: Cytoscape.js Interactive Identity Graph + Explainable Evidence Drawer */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        {/* Cytoscape Canvas Panel */}
        <section className="flex flex-col rounded-lg border border-slate-200 bg-white xl:col-span-8">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-4 py-3">
            <div className="flex flex-wrap items-center gap-2">
              <div className="inline-flex rounded-md border border-slate-200 bg-slate-50 p-0.5">
                {(['cose', 'concentric', 'breadthfirst'] as LayoutMode[]).map((mode) => (
                  <button
                    key={mode}
                    type="button"
                    onClick={() => setLayoutMode(mode)}
                    className={`rounded px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap ${
                      layoutMode === mode
                        ? 'bg-white text-slate-900 shadow-xs'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    {mode === 'cose' ? 'Force Graph' : mode === 'concentric' ? 'Concentric' : 'Hierarchy'}
                  </button>
                ))}
              </div>

              <label htmlFor="signal-edge-filter" className="sr-only">
                Filter edges by forensic signal
              </label>
              <select
                id="signal-edge-filter"
                value={signalFilter}
                onChange={(e) => setSignalFilter(e.target.value as SignalKey | 'all')}
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 focus:border-blue-600 focus:outline-none"
              >
                <option value="all">All 8 Forensic Signals</option>
                {EIGHT_SIGNALS.map((s) => (
                  <option key={s.key} value={s.key}>
                    {s.label} ({Math.round(s.weight * 100)}%)
                  </option>
                ))}
              </select>
            </div>

            <div className="flex items-center gap-1">
              <button
                type="button"
                onClick={() => handleZoom(1.2)}
                aria-label="Zoom in identity graph"
                className="rounded-md border border-slate-200 p-1.5 text-slate-600 hover:bg-slate-50 hover:text-slate-900"
              >
                <ZoomIn className="h-3.5 w-3.5" />
              </button>
              <button
                type="button"
                onClick={() => handleZoom(0.82)}
                aria-label="Zoom out identity graph"
                className="rounded-md border border-slate-200 p-1.5 text-slate-600 hover:bg-slate-50 hover:text-slate-900"
              >
                <ZoomOut className="h-3.5 w-3.5" />
              </button>
              <button
                type="button"
                onClick={handleFit}
                aria-label="Fit graph to viewport"
                className="rounded-md border border-slate-200 p-1.5 text-slate-600 hover:bg-slate-50 hover:text-slate-900"
              >
                <Maximize2 className="h-3.5 w-3.5" />
              </button>
              <button
                type="button"
                onClick={() => {
                  setSignalFilter('all');
                  setRagResult(null);
                  setQueryInput('');
                }}
                aria-label="Reset graph filters"
                className="rounded-md border border-slate-200 p-1.5 text-slate-600 hover:bg-slate-50 hover:text-slate-900"
              >
                <RotateCcw className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>

          <div
            ref={containerRef}
            data-testid="cytoscape-identity-graph"
            data-node-count={visibleNodes.length}
            data-edge-count={visibleEdges.length}
            className="h-[520px] w-full bg-slate-50/70"
          />

          {/* Clean Entity Type Legend */}
          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-200 px-4 py-2.5 text-xs text-slate-600">
            <div className="flex flex-wrap items-center gap-4">
              {(Object.keys(NODE_COLORS) as GraphNodeType[]).map((type) => (
                <span key={type} className="inline-flex items-center gap-1.5">
                  <span
                    className="inline-block h-2.5 w-2.5 rounded-xs"
                    style={{ backgroundColor: NODE_COLORS[type] }}
                    aria-hidden="true"
                  />
                  <span>{type}</span>
                </span>
              ))}
            </div>
            <span className="text-slate-500">Click any node or edge to inspect SHA-256 provenance</span>
          </div>
        </section>

        {/* Explainable Evidence Drawer */}
        <aside className="flex flex-col rounded-lg border border-slate-200 bg-white xl:col-span-4">
          <div className="border-b border-slate-200 px-4 py-3">
            <h3 className="font-display text-sm font-semibold text-slate-900">
              Explainable Evidence Drawer
            </h3>
            <p className="text-xs text-slate-500">
              Zero black-box accusations — every link maps to source SHA-256 & UTC provenance
            </p>
          </div>

          <div className="flex-1 divide-y divide-slate-200 overflow-y-auto p-4 space-y-4">
            {selectedEdge ? (
              <div className="space-y-3 pb-2">
                <div>
                  <p className="text-xs font-medium text-blue-700">Selected Provenance Edge</p>
                  <p className="mt-0.5 font-mono text-sm font-semibold text-slate-900">
                    {selectedEdge.relation}
                  </p>
                  <p className="mt-1 text-xs text-slate-600 leading-relaxed">
                    {selectedEdge.explanation}
                  </p>
                </div>

                <dl className="grid grid-cols-2 gap-3 text-xs">
                  <div>
                    <dt className="text-slate-500">Forensic Signal</dt>
                    <dd className="mt-0.5 font-medium text-slate-900">
                      {SIGNAL_MAP[selectedEdge.signal].label}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-500">Edge Sub-Score</dt>
                    <dd className="mt-0.5 font-mono font-semibold text-slate-900 tabular-nums">
                      {(selectedEdge.subScore * 100).toFixed(1)}%
                    </dd>
                  </div>
                  <div className="col-span-2">
                    <dt className="text-slate-500">UTC Timestamp</dt>
                    <dd className="mt-0.5 font-mono text-slate-800 tabular-nums">
                      {selectedEdge.utcTimestamp}
                    </dd>
                  </div>
                  <div className="col-span-2">
                    <dt className="text-slate-500">Source Artifact SHA-256</dt>
                    <dd className="mt-0.5 break-all rounded border border-slate-200 bg-slate-50 px-2 py-1 font-mono text-[11px] text-slate-700">
                      {selectedEdge.sourceSha256}
                    </dd>
                  </div>
                </dl>
              </div>
            ) : selectedNode ? (
              <div className="space-y-3 pb-2">
                <div>
                  <p className="text-xs font-medium text-blue-700">
                    Selected Entity · {selectedNode.type}
                  </p>
                  <p className="mt-0.5 font-display text-base font-bold text-slate-900">
                    {selectedNode.label}
                  </p>
                  <p className="text-xs text-slate-500">{selectedNode.platform}</p>
                </div>

                <dl className="grid grid-cols-2 gap-2.5 text-xs">
                  <div>
                    <dt className="text-slate-500">First Seen UTC</dt>
                    <dd className="mt-0.5 font-mono text-slate-800 tabular-nums">
                      {selectedNode.firstSeenUtc.slice(0, 10)}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-500">Last Seen UTC</dt>
                    <dd className="mt-0.5 font-mono text-slate-800 tabular-nums">
                      {selectedNode.lastSeenUtc.slice(0, 10)}
                    </dd>
                  </div>
                  {Object.entries(selectedNode.metadata).map(([k, v]) => (
                    <div key={k} className="col-span-2 flex items-center justify-between gap-2 border-t border-slate-100 pt-1.5">
                      <dt className="text-slate-500">{k}</dt>
                      <dd className="font-medium text-slate-900 text-right">{v}</dd>
                    </div>
                  ))}
                  <div className="col-span-2 pt-1">
                    <dt className="text-slate-500">Source Artifact SHA-256</dt>
                    <dd className="mt-0.5 break-all rounded border border-slate-200 bg-slate-50 px-2 py-1 font-mono text-[11px] text-slate-700">
                      {selectedNode.sourceSha256}
                    </dd>
                  </div>
                </dl>
              </div>
            ) : null}

            {/* 8-Signal Case Breakdown */}
            <div className="pt-4">
              <div className="mb-2.5 flex items-center justify-between">
                <h4 className="text-xs font-semibold text-slate-900">
                  8-Signal Bayesian Contributions
                </h4>
                <span className="font-mono text-xs font-semibold text-slate-900 tabular-nums">
                  {fusion.weightedComposite} / 100
                </span>
              </div>
              <div className="space-y-2">
                {fusion.contributions.map((c) => (
                  <div key={c.key} className="space-y-1">
                    <div className="flex items-center justify-between text-xs">
                      <span className="text-slate-700">
                        {c.label}{' '}
                        <span className="font-mono text-slate-400">({Math.round(c.weight * 100)}%)</span>
                      </span>
                      <span className="font-mono font-medium text-slate-900 tabular-nums">
                        {(c.score * 100).toFixed(0)}%
                      </span>
                    </div>
                    <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-100">
                      <div
                        className="h-full rounded-full bg-blue-700 transition-all"
                        style={{ width: `${Math.round(c.score * 100)}%` }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* Multi-Hop GNN Paths */}
            {multiHopPredictions.length > 0 && (
              <div className="pt-4">
                <h4 className="mb-2 text-xs font-semibold text-slate-900">
                  Discovered Multi-Hop GNN Paths
                </h4>
                <ul className="space-y-2">
                  {multiHopPredictions.slice(0, 3).map((pred) => (
                    <li key={`${pred.aliasAId}-${pred.aliasBId}`}>
                      <button
                        type="button"
                        onClick={() => {
                          const edgeIds: string[] = [];
                          for (let k = 0; k < pred.pathNodeIds.length - 1; k++) {
                            const a = pred.pathNodeIds[k];
                            const b = pred.pathNodeIds[k + 1];
                            for (const e of forensicCase.edges) {
                              if ((e.source === a && e.target === b) || (e.source === b && e.target === a)) {
                                edgeIds.push(e.id);
                              }
                            }
                          }
                          setQueryInput(`Highlight ${pred.hopCount}-hop path: ${pred.aliasALabel} to ${pred.aliasBLabel}`);
                          setRagResult({
                            naturalQuery: `Highlight ${pred.hopCount}-hop path: ${pred.aliasALabel} to ${pred.aliasBLabel}`,
                            generatedCypher: `MATCH p = shortestPath((a:Alias {label: '${pred.aliasALabel}'})-[*1..3]-(b:Alias {label: '${pred.aliasBLabel}'}))\nRETURN [n IN nodes(p) | n.label] AS path, [r IN relationships(p) | r.sourceSha256] AS sha256_proof;`,
                            matchedNodeIds: pred.pathNodeIds,
                            matchedEdgeIds: edgeIds,
                            summary: `${pred.explanation} (PyG GNN score ${(pred.gnnScore * 100).toFixed(1)}%).`,
                            multiHopPaths: [pred],
                          });
                        }}
                        className="w-full rounded-md border border-slate-200 bg-slate-50 p-2.5 text-left text-xs transition-colors hover:border-blue-300 hover:bg-blue-50/50"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-medium text-slate-900">
                            {pred.aliasALabel} ↔ {pred.aliasBLabel}
                          </span>
                          <span className="font-mono font-semibold text-teal-700 tabular-nums">
                            {(pred.gnnScore * 100).toFixed(1)}%
                          </span>
                        </div>
                        <p className="mt-1 font-mono text-[11px] text-slate-600">
                          {pred.pathLabels.join(' -> ')}
                        </p>
                      </button>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>

          <div className="border-t border-slate-200 p-3">
            <button
              type="button"
              onClick={onNavigateExport}
              className="flex w-full items-center justify-center gap-2 rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-800 hover:bg-slate-50"
            >
              <FileDown className="h-3.5 w-3.5" />
              <span>Open STIX 2.1 & Signed PDF Exporter</span>
            </button>
          </div>
        </aside>
      </div>
    </div>
  );
}
