import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { EIGHT_SIGNALS, computeBayesianFusion } from '../forensics/bayesian';
import { analyzeCircadianRhythm } from '../forensics/circadian';
import { correlateCrossChainBridge } from '../forensics/cryptoBridge';
import { predictMultiHopLinks } from '../forensics/gnnGraphRag';
import { analyzeOpsecPgpPivot, extractLogisticsTaxonomy } from '../forensics/logisticsOpsec';
import {
  comparePdqHashes,
  computePdqHash256,
  correlatePrnuResiduals,
  extractPrnuResidual,
  generateSyntheticSensorFrame,
  inspectBinaryExifInRam,
  type ExifInspectionResult,
} from '../forensics/prnuPdq';
import { analyzeStylometry } from '../forensics/stylometry';
import type { CryptoBridgeSample, ForensicCase, SignalScores } from '../forensics/types';

interface ForensicLabViewProps {
  forensicCase: ForensicCase;
  onUpdateCaseScores: (updatedScores: SignalScores) => void;
}

type LabTab =
  | 'prnu_pdq'
  | 'stylometry'
  | 'crypto'
  | 'gnn'
  | 'circadian'
  | 'logistics_opsec'
  | 'bayesian';

const LAB_TABS: Array<{ id: LabTab; label: string }> = [
  { id: 'prnu_pdq', label: 'PRNU Sensor DNA & PDQ' },
  { id: 'stylometry', label: 'Stylometry + Anti-LLM' },
  { id: 'crypto', label: 'Cross-Chain Crypto' },
  { id: 'gnn', label: 'GNN Multi-Hop AI' },
  { id: 'circadian', label: 'Circadian / Timezone' },
  { id: 'logistics_opsec', label: 'Logistics NLP & OPSEC' },
  { id: 'bayesian', label: 'Bayesian 8-Signal Fusion' },
];

function drawGrayscaleToCanvas(
  canvas: HTMLCanvasElement | null,
  data: Float32Array,
  size: number,
  isResidual = false
) {
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  if (!ctx) return;
  const imgData = ctx.createImageData(size, size);
  for (let i = 0; i < size * size; i++) {
    const v = isResidual
      ? Math.max(0, Math.min(255, Math.round(128 + data[i] * 18)))
      : Math.max(0, Math.min(255, Math.round(data[i])));
    const idx = i * 4;
    imgData.data[idx] = v;
    imgData.data[idx + 1] = isResidual ? Math.min(255, Math.round(v * 1.05)) : v;
    imgData.data[idx + 2] = isResidual ? Math.min(255, Math.round(v * 1.15)) : v;
    imgData.data[idx + 3] = 255;
  }
  ctx.putImageData(imgData, 0, 0);
}

export function ForensicLabView({ forensicCase, onUpdateCaseScores }: ForensicLabViewProps) {
  const [activeLab, setActiveLab] = useState<LabTab>('prnu_pdq');

  // 1. PRNU + PDQ State
  const [prnuScenario, setPrnuScenario] = useState<'same' | 'different' | 'custom'>('same');
  const [customFrameA, setCustomFrameA] = useState<Float32Array | null>(null);
  const [customFrameB, setCustomFrameB] = useState<Float32Array | null>(null);
  const [customFileNames, setCustomFileNames] = useState<{ a: string; b: string }>({
    a: 'Sample A · EXIF Stripped',
    b: 'Sample B · Cropped & EXIF Stripped',
  });
  const [exifInfo, setExifInfo] = useState<{ a: ExifInspectionResult | null; b: ExifInspectionResult | null }>({
    a: null,
    b: null,
  });
  const canvasImgARef = useRef<HTMLCanvasElement | null>(null);
  const canvasResARef = useRef<HTMLCanvasElement | null>(null);
  const canvasImgBRef = useRef<HTMLCanvasElement | null>(null);
  const canvasResBRef = useRef<HTMLCanvasElement | null>(null);

  // 2. Stylometry State
  const [textA, setTextA] = useState(forensicCase.stylometryPair.sampleAText);
  const [textB, setTextB] = useState(forensicCase.stylometryPair.sampleBText);

  // 3. Crypto Bridge State
  const [cryptoForm, setCryptoForm] = useState<CryptoBridgeSample>(forensicCase.cryptoSample);

  // 4. Circadian State
  const [hoursInput, setHoursInput] = useState(forensicCase.circadianHoursUtc.join(', '));

  // 5. Logistics + OPSEC State
  const [reviewInput, setReviewInput] = useState(
    forensicCase.logisticsReviews.map((r) => r.reviewText).join('\n\n')
  );
  const [pgpA, setPgpA] = useState(forensicCase.opsecPair.pgpFingerprintA);
  const [pgpB, setPgpB] = useState(forensicCase.opsecPair.pgpFingerprintB);
  const [aliasA, setAliasA] = useState(forensicCase.opsecPair.aliasA);
  const [aliasB, setAliasB] = useState(forensicCase.opsecPair.aliasB);

  // 6. Bayesian Interactive Weights State
  const [simScores, setSimScores] = useState<SignalScores>(forensicCase.signalScores);

  // Sync lab inputs when active case changes
  useEffect(() => {
    setTextA(forensicCase.stylometryPair.sampleAText);
    setTextB(forensicCase.stylometryPair.sampleBText);
    setCryptoForm(forensicCase.cryptoSample);
    setHoursInput(forensicCase.circadianHoursUtc.join(', '));
    setReviewInput(forensicCase.logisticsReviews.map((r) => r.reviewText).join('\n\n'));
    setPgpA(forensicCase.opsecPair.pgpFingerprintA);
    setPgpB(forensicCase.opsecPair.pgpFingerprintB);
    setAliasA(forensicCase.opsecPair.aliasA);
    setAliasB(forensicCase.opsecPair.aliasB);
    setSimScores(forensicCase.signalScores);
    setPrnuScenario(forensicCase.prnuSeedA === forensicCase.prnuSeedB ? 'same' : 'different');
    setCustomFrameA(null);
    setCustomFrameB(null);
    setExifInfo({ a: null, b: null });
  }, [forensicCase]);

  // Compute PRNU & PDQ in volatile memory
  const prnuEvaluation = useMemo(() => {
    const frameA =
      prnuScenario === 'custom' && customFrameA
        ? customFrameA
        : generateSyntheticSensorFrame(forensicCase.prnuSeedA, 101, 64);
    const frameB =
      prnuScenario === 'custom' && customFrameB
        ? customFrameB
        : generateSyntheticSensorFrame(
            prnuScenario === 'same' ? forensicCase.prnuSeedA : forensicCase.prnuSeedA + 5519,
            209,
            64
          );

    const resA = extractPrnuResidual(frameA, 64, 64);
    const resB = extractPrnuResidual(frameB, 64, 64);
    const prnu = correlatePrnuResiduals(resA, resB);
    const hashA = computePdqHash256(frameA, 64);
    const hashB = computePdqHash256(frameB, 64);
    const pdq = comparePdqHashes(hashA, hashB);

    return { frameA, frameB, resA, resB, prnu, pdq };
  }, [prnuScenario, customFrameA, customFrameB, forensicCase.prnuSeedA]);

  useEffect(() => {
    if (activeLab !== 'prnu_pdq') return;
    drawGrayscaleToCanvas(canvasImgARef.current, prnuEvaluation.frameA, 64, false);
    drawGrayscaleToCanvas(canvasResARef.current, prnuEvaluation.resA, 64, true);
    drawGrayscaleToCanvas(canvasImgBRef.current, prnuEvaluation.frameB, 64, false);
    drawGrayscaleToCanvas(canvasResBRef.current, prnuEvaluation.resB, 64, true);
  }, [activeLab, prnuEvaluation]);

  const handleUploadImage = (slot: 'a' | 'b', file: File | undefined) => {
    if (!file) return;
    // Inspect raw bytes in volatile RAM for EXIF APP1 / PNG eXIf headers (workers/pdq_exif/)
    file.arrayBuffer().then((buf) => {
      const exif = inspectBinaryExifInRam(new Uint8Array(buf));
      setExifInfo((prev) => ({ ...prev, [slot]: exif }));
    });
    const reader = new FileReader();
    reader.onload = () => {
      const img = new Image();
      img.onload = () => {
        const off = document.createElement('canvas');
        off.width = 64;
        off.height = 64;
        const ctx = off.getContext('2d');
        if (!ctx) return;
        ctx.drawImage(img, 0, 0, 64, 64);
        const rgba = ctx.getImageData(0, 0, 64, 64).data;
        const gray = new Float32Array(64 * 64);
        for (let i = 0; i < 64 * 64; i++) {
          gray[i] = 0.299 * rgba[i * 4] + 0.587 * rgba[i * 4 + 1] + 0.114 * rgba[i * 4 + 2];
        }
        if (slot === 'a') {
          setCustomFrameA(gray);
          setCustomFileNames((prev) => ({ ...prev, a: file.name }));
        } else {
          setCustomFrameB(gray);
          setCustomFileNames((prev) => ({ ...prev, b: file.name }));
        }
        setPrnuScenario('custom');
      };
      img.src = String(reader.result);
    };
    reader.readAsDataURL(file);
  };

  const stylometryRes = useMemo(() => analyzeStylometry(textA, textB), [textA, textB]);
  const cryptoRes = useMemo(() => correlateCrossChainBridge(cryptoForm), [cryptoForm]);
  const gnnPredictions = useMemo(
    () => predictMultiHopLinks(forensicCase.nodes, forensicCase.edges),
    [forensicCase.nodes, forensicCase.edges]
  );

  const parsedHours = useMemo(
    () =>
      hoursInput
        .split(/[,\s]+/)
        .map((v) => Number(v))
        .filter((n) => Number.isFinite(n) && n >= 0 && n <= 24),
    [hoursInput]
  );
  const circadianRes = useMemo(() => analyzeCircadianRhythm(parsedHours), [parsedHours]);

  const logisticsRes = useMemo(
    () =>
      extractLogisticsTaxonomy(
        reviewInput
          .split(/\n+/)
          .map((s) => s.trim())
          .filter(Boolean)
      ),
    [reviewInput]
  );

  const opsecRes = useMemo(
    () =>
      analyzeOpsecPgpPivot({
        aliasA,
        pgpFingerprintA: pgpA,
        clearnetHandlesA: forensicCase.opsecPair.clearnetHandlesA,
        aliasB,
        pgpFingerprintB: pgpB,
        clearnetHandlesB: forensicCase.opsecPair.clearnetHandlesB,
      }),
    [aliasA, aliasB, pgpA, pgpB, forensicCase.opsecPair]
  );

  const bayesianRes = useMemo(() => computeBayesianFusion(simScores), [simScores]);

  return (
    <div className="space-y-6">
      {/* Lab Worker Segmented Selector */}
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 pb-4">
        <div>
          <h2 className="font-display text-lg font-bold text-slate-900">
            Eight-Signal Parallel Forensic Workers
          </h2>
          <p className="text-xs text-slate-500">
            Execute deterministic passive forensic engines directly in browser RAM and calibrate Bayesian fusion weights
          </p>
        </div>

        <div
          role="tablist"
          aria-label="Forensic lab worker modules"
          className="flex flex-wrap gap-1 rounded-lg border border-slate-200 bg-white p-1"
        >
          {LAB_TABS.map((tab) => (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={activeLab === tab.id}
              onClick={() => setActiveLab(tab.id)}
              className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                activeLab === tab.id
                  ? 'bg-slate-900 text-white'
                  : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {/* TAB 1: PRNU Camera Sensor DNA & PDQ Visual */}
      {activeLab === 'prnu_pdq' && (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200 bg-white p-4">
            <div className="space-y-0.5">
              <h3 className="font-display text-sm font-semibold text-slate-900">
                In-Memory PRNU Camera Sensor Fingerprinting & Meta PDQ 256-Bit Hash
              </h3>
              <p className="text-xs text-slate-500">
                Extracts silicon Photo Response Non-Uniformity noise residuals W = I − Denoise(I) in volatile RAM even when EXIF is stripped
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => setPrnuScenario('same')}
                className={`rounded-md px-3 py-1.5 text-xs font-medium border whitespace-nowrap ${
                  prnuScenario === 'same'
                    ? 'border-blue-700 bg-blue-700 text-white'
                    : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-50'
                }`}
              >
                Benchmark: Same Physical Sensor
              </button>
              <button
                type="button"
                onClick={() => setPrnuScenario('different')}
                className={`rounded-md px-3 py-1.5 text-xs font-medium border whitespace-nowrap ${
                  prnuScenario === 'different'
                    ? 'border-blue-700 bg-blue-700 text-white'
                    : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-50'
                }`}
              >
                Benchmark: Different Sensor
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
            {/* Image A & Residual */}
            <div className="rounded-lg border border-slate-200 bg-white p-4 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-slate-900 truncate">{customFileNames.a}</span>
                <label className="cursor-pointer text-xs font-medium text-blue-700 hover:underline whitespace-nowrap">
                  Upload Image A
                  <input
                    type="file"
                    accept="image/*"
                    className="sr-only"
                    onChange={(e) => handleUploadImage('a', e.target.files?.[0])}
                  />
                </label>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <p className="mb-1 text-[11px] text-slate-500">Luminance (64×64 RAM)</p>
                  <canvas
                    ref={canvasImgARef}
                    width={64}
                    height={64}
                    className="h-32 w-full rounded border border-slate-200 [image-rendering:pixelated]"
                  />
                </div>
                <div>
                  <p className="mb-1 text-[11px] text-slate-500">PRNU Noise Residual W(A)</p>
                  <canvas
                    ref={canvasResARef}
                    width={64}
                    height={64}
                    className="h-32 w-full rounded border border-slate-200 [image-rendering:pixelated]"
                  />
                </div>
              </div>
              <div>
                <p className="text-[11px] text-slate-500">256-Bit PDQ Perceptual Hash (A)</p>
                <p className="mt-0.5 break-all font-mono text-[11px] text-slate-700">
                  {prnuEvaluation.pdq.hashAHex}
                </p>
                <p className="mt-1.5 text-[11px] text-slate-500">
                  ExifTool RAM Scan: {exifInfo.a ? exifInfo.a.summary : 'EXIF APP1 stripped (synthetic darknet listing photo).'}
                </p>
              </div>
            </div>

            {/* Image B & Residual */}
            <div className="rounded-lg border border-slate-200 bg-white p-4 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-slate-900 truncate">{customFileNames.b}</span>
                <label className="cursor-pointer text-xs font-medium text-blue-700 hover:underline whitespace-nowrap">
                  Upload Image B
                  <input
                    type="file"
                    accept="image/*"
                    className="sr-only"
                    onChange={(e) => handleUploadImage('b', e.target.files?.[0])}
                  />
                </label>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <p className="mb-1 text-[11px] text-slate-500">Luminance (64×64 RAM)</p>
                  <canvas
                    ref={canvasImgBRef}
                    width={64}
                    height={64}
                    className="h-32 w-full rounded border border-slate-200 [image-rendering:pixelated]"
                  />
                </div>
                <div>
                  <p className="mb-1 text-[11px] text-slate-500">PRNU Noise Residual W(B)</p>
                  <canvas
                    ref={canvasResBRef}
                    width={64}
                    height={64}
                    className="h-32 w-full rounded border border-slate-200 [image-rendering:pixelated]"
                  />
                </div>
              </div>
              <div>
                <p className="text-[11px] text-slate-500">256-Bit PDQ Perceptual Hash (B)</p>
                <p className="mt-0.5 break-all font-mono text-[11px] text-slate-700">
                  {prnuEvaluation.pdq.hashBHex}
                </p>
                <p className="mt-1.5 text-[11px] text-slate-500">
                  ExifTool RAM Scan: {exifInfo.b ? exifInfo.b.summary : 'EXIF APP1 stripped & cropped (synthetic darknet listing photo).'}
                </p>
              </div>
            </div>

            {/* PRNU + PDQ Quantitative Verdict */}
            <div className="rounded-lg border border-slate-200 bg-white p-4 space-y-4">
              <div>
                <p className="text-xs text-slate-500">PRNU Hardware Sensor Verdict</p>
                <p
                  className={`mt-1 font-display text-base font-bold ${
                    prnuEvaluation.prnu.verdict === 'SAME_PHYSICAL_SENSOR'
                      ? 'text-teal-700'
                      : prnuEvaluation.prnu.verdict === 'PROBABLE_MATCH'
                        ? 'text-amber-700'
                        : 'text-slate-700'
                  }`}
                >
                  {prnuEvaluation.prnu.verdict.replace(/_/g, ' ')}
                </p>
              </div>

              <dl className="grid grid-cols-2 gap-3 border-t border-slate-200 pt-3 text-xs">
                <div>
                  <dt className="text-slate-500">Peak-to-Corr Energy (PCE)</dt>
                  <dd className="mt-0.5 font-mono text-lg font-semibold text-slate-900 tabular-nums">
                    {prnuEvaluation.prnu.pce}
                  </dd>
                  <span className="text-[11px] text-slate-400">Threshold ≥ 60.0</span>
                </div>
                <div>
                  <dt className="text-slate-500">Sensor Match Prob.</dt>
                  <dd className="mt-0.5 font-mono text-lg font-semibold text-slate-900 tabular-nums">
                    {(prnuEvaluation.prnu.sameSensorProbability * 100).toFixed(1)}%
                  </dd>
                  <span className="text-[11px] text-slate-400">NCC {prnuEvaluation.prnu.ncc}</span>
                </div>
                <div className="border-t border-slate-100 pt-2">
                  <dt className="text-slate-500">PDQ Hamming Dist.</dt>
                  <dd className="mt-0.5 font-mono text-base font-semibold text-slate-900 tabular-nums">
                    {prnuEvaluation.pdq.hammingDistance} / 256
                  </dd>
                </div>
                <div className="border-t border-slate-100 pt-2">
                  <dt className="text-slate-500">Visual Similarity</dt>
                  <dd className="mt-0.5 font-mono text-base font-semibold text-slate-900 tabular-nums">
                    {(prnuEvaluation.pdq.visualSimilarity * 100).toFixed(1)}%
                  </dd>
                </div>
              </dl>

              <p className="text-xs leading-relaxed text-slate-600">
                Notice how two photos of completely different scenes (high PDQ Hamming distance) still yield a high PRNU PCE when captured by the same silicon camera sensor.
              </p>
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: Anti-LLM & Cross-Lingual Stylometry */}
      {activeLab === 'stylometry' && (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
          <div className="space-y-4 rounded-lg border border-slate-200 bg-white p-5 lg:col-span-8">
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              <div>
                <label htmlFor="stylo-a" className="block text-xs font-semibold text-slate-800 mb-1.5">
                  Corpus Sample A · {forensicCase.stylometryPair.sampleALabel}
                </label>
                <textarea
                  id="stylo-a"
                  rows={8}
                  value={textA}
                  onChange={(e) => setTextA(e.target.value)}
                  className="w-full rounded-md border border-slate-300 bg-white p-3 text-sm leading-relaxed text-slate-800 focus:border-blue-600 focus:outline-none focus:ring-2 focus:ring-blue-600/20"
                />
                <p className="mt-1 font-mono text-xs text-slate-500 tabular-nums">
                  {stylometryRes.tokenCountA} tokens analyzed
                </p>
              </div>
              <div>
                <label htmlFor="stylo-b" className="block text-xs font-semibold text-slate-800 mb-1.5">
                  Corpus Sample B · {forensicCase.stylometryPair.sampleBLabel}
                </label>
                <textarea
                  id="stylo-b"
                  rows={8}
                  value={textB}
                  onChange={(e) => setTextB(e.target.value)}
                  className="w-full rounded-md border border-slate-300 bg-white p-3 text-sm leading-relaxed text-slate-800 focus:border-blue-600 focus:outline-none focus:ring-2 focus:ring-blue-600/20"
                />
                <p className="mt-1 font-mono text-xs text-slate-500 tabular-nums">
                  {stylometryRes.tokenCountB} tokens analyzed
                </p>
              </div>
            </div>
          </div>

          <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-4 lg:col-span-4">
            <div>
              <p className="text-xs text-slate-500">Authorship Attribution Score</p>
              <p className="mt-1 font-mono text-3xl font-semibold text-slate-900 tabular-nums">
                {(stylometryRes.compositeScore * 100).toFixed(1)}%
              </p>
              <p className="mt-1 text-xs text-slate-600">
                Weight in GhostPrint v2 Composite: 18% (workers/stylometry/)
              </p>
            </div>

            <dl className="space-y-2.5 border-t border-slate-200 pt-3 text-xs">
              <div className="flex justify-between">
                <dt className="text-slate-500">Burrows&apos; Delta Distance</dt>
                <dd className="font-mono font-semibold text-slate-900 tabular-nums">
                  {stylometryRes.burrowsDelta}
                </dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-slate-500">Char 3-Gram Cosine</dt>
                <dd className="font-mono font-semibold text-slate-900 tabular-nums">
                  {(stylometryRes.charNgramCosine * 100).toFixed(1)}%
                </dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-slate-500">Punctuation Cadence</dt>
                <dd className="font-mono font-semibold text-slate-900 tabular-nums">
                  {(stylometryRes.punctuationRhythmSimilarity * 100).toFixed(1)}%
                </dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-slate-500">Anti-LLM Paraphrase Resilience</dt>
                <dd className="font-mono font-semibold text-teal-700 tabular-nums">
                  {(stylometryRes.antiLlmResilience * 100).toFixed(1)}%
                </dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-slate-500">Detected Script Profile</dt>
                <dd className="font-medium text-slate-900">
                  {stylometryRes.detectedScripts.join(' / ')}
                  {stylometryRes.crossLingualMode ? ' (Cross-Lingual)' : ''}
                </dd>
              </div>
            </dl>

            <div className="border-t border-slate-200 pt-3">
              <p className="text-xs font-medium text-slate-700">Top Shared Character 3-Grams</p>
              <p className="mt-1.5 font-mono text-xs text-slate-600">
                {stylometryRes.sharedDistinctiveNgrams.map((g) => `"${g}"`).join(' · ') || 'None'}
              </p>
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: Cross-Chain Crypto & Bridge Timing */}
      {activeLab === 'crypto' && (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
          <div className="rounded-lg border border-slate-200 bg-white p-5 lg:col-span-7 space-y-4">
            <h3 className="font-display text-sm font-semibold text-slate-900">
              GraphSense + Cross-Chain Bridge Event Matcher
            </h3>
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label htmlFor="src-chain" className="block text-xs font-medium text-slate-600 mb-1">
                  Source Chain
                </label>
                <select
                  id="src-chain"
                  value={cryptoForm.sourceChain}
                  onChange={(e) =>
                    setCryptoForm((f) => ({
                      ...f,
                      sourceChain: e.target.value as CryptoBridgeSample['sourceChain'],
                    }))
                  }
                  className="w-full rounded-md border border-slate-300 px-3 py-2 text-xs text-slate-900"
                >
                  {['BTC', 'ETH', 'TRX', 'ARB', 'MATIC'].map((c) => (
                    <option key={c} value={c}>{c}</option>
                  ))}
                </select>
              </div>
              <div>
                <label htmlFor="dst-chain" className="block text-xs font-medium text-slate-600 mb-1">
                  Target Chain
                </label>
                <select
                  id="dst-chain"
                  value={cryptoForm.targetChain}
                  onChange={(e) =>
                    setCryptoForm((f) => ({
                      ...f,
                      targetChain: e.target.value as CryptoBridgeSample['targetChain'],
                    }))
                  }
                  className="w-full rounded-md border border-slate-300 px-3 py-2 text-xs text-slate-900"
                >
                  {['BTC', 'ETH', 'TRX', 'ARB', 'MATIC'].map((c) => (
                    <option key={c} value={c}>{c}</option>
                  ))}
                </select>
              </div>
              <div>
                <label htmlFor="dep-usd" className="block text-xs font-medium text-slate-600 mb-1">
                  Deposit Amount (USD)
                </label>
                <input
                  id="dep-usd"
                  type="number"
                  value={cryptoForm.depositAmountUsd}
                  onChange={(e) =>
                    setCryptoForm((f) => ({ ...f, depositAmountUsd: Number(e.target.value) }))
                  }
                  className="w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 tabular-nums"
                />
              </div>
              <div>
                <label htmlFor="wdr-usd" className="block text-xs font-medium text-slate-600 mb-1">
                  Withdrawal Amount (USD)
                </label>
                <input
                  id="wdr-usd"
                  type="number"
                  value={cryptoForm.withdrawalAmountUsd}
                  onChange={(e) =>
                    setCryptoForm((f) => ({ ...f, withdrawalAmountUsd: Number(e.target.value) }))
                  }
                  className="w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 tabular-nums"
                />
              </div>
              <div>
                <label htmlFor="dep-utc" className="block text-xs font-medium text-slate-600 mb-1">
                  Deposit Timestamp (UTC ISO)
                </label>
                <input
                  id="dep-utc"
                  type="text"
                  value={cryptoForm.depositUtc}
                  onChange={(e) => setCryptoForm((f) => ({ ...f, depositUtc: e.target.value }))}
                  className="w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900"
                />
              </div>
              <div>
                <label htmlFor="wdr-utc" className="block text-xs font-medium text-slate-600 mb-1">
                  Withdrawal Timestamp (UTC ISO)
                </label>
                <input
                  id="wdr-utc"
                  type="text"
                  value={cryptoForm.withdrawalUtc}
                  onChange={(e) => setCryptoForm((f) => ({ ...f, withdrawalUtc: e.target.value }))}
                  className="w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900"
                />
              </div>
            </div>

            <div className="flex flex-wrap gap-5 pt-1 text-xs">
              <label className="inline-flex items-center gap-2 text-slate-700">
                <input
                  type="checkbox"
                  checked={cryptoForm.sharedClusterTag}
                  onChange={(e) =>
                    setCryptoForm((f) => ({ ...f, sharedClusterTag: e.target.checked }))
                  }
                  className="rounded border-slate-300 text-blue-700"
                />
                GraphSense TagPack Cluster Overlap
              </label>
              <label className="inline-flex items-center gap-2 text-slate-700">
                <input
                  type="checkbox"
                  checked={cryptoForm.sameNoncePattern}
                  onChange={(e) =>
                    setCryptoForm((f) => ({ ...f, sameNoncePattern: e.target.checked }))
                  }
                  className="rounded border-slate-300 text-blue-700"
                />
                Matching Gas / Nonce Heuristic
              </label>
            </div>
          </div>

          <div className="rounded-lg border border-slate-200 bg-white p-5 lg:col-span-5 space-y-4">
            <div>
              <p className="text-xs text-slate-500">Cross-Chain Bridge Link Score (22% Weight)</p>
              <p className="mt-1 font-mono text-3xl font-semibold text-slate-900 tabular-nums">
                {(cryptoRes.compositeScore * 100).toFixed(1)}%
              </p>
              <p className="mt-1 text-xs font-semibold text-teal-700">
                {cryptoRes.verdict.replace(/_/g, ' ')}
              </p>
            </div>

            <dl className="grid grid-cols-2 gap-3 border-t border-slate-200 pt-3 text-xs">
              <div>
                <dt className="text-slate-500">Amount Fee / Slippage Δ</dt>
                <dd className="mt-0.5 font-mono text-base font-semibold text-slate-900 tabular-nums">
                  {cryptoRes.amountDeltaPct}%
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">Bridge Latency Window</dt>
                <dd className="mt-0.5 font-mono text-base font-semibold text-slate-900 tabular-nums">
                  {cryptoRes.latencyMinutes} min
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">Value Correlation</dt>
                <dd className="mt-0.5 font-mono font-semibold text-slate-900 tabular-nums">
                  {(cryptoRes.valueMatchScore * 100).toFixed(1)}%
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">Temporal Window Score</dt>
                <dd className="mt-0.5 font-mono font-semibold text-slate-900 tabular-nums">
                  {(cryptoRes.temporalWindowScore * 100).toFixed(1)}%
                </dd>
              </div>
            </dl>
            <p className="border-t border-slate-200 pt-3 text-xs leading-relaxed text-slate-600">
              {cryptoRes.explanation}
            </p>
            <p className="text-[11px] text-slate-500">
              Empirical reference (arXiv 2025): EVM cross-chain bridge correlation achieves up to 99.65% for deposits and 92.78% for withdrawals across DeFi liquidity pools.
            </p>
          </div>
        </div>
      )}

      {/* TAB 4: PyTorch Geometric Heterogeneous GNN Multi-Hop Predictor */}
      {activeLab === 'gnn' && (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
          <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-4 lg:col-span-8">
            <div>
              <h3 className="font-display text-sm font-semibold text-slate-900">
                PyTorch Geometric Heterogeneous GNN Multi-Hop Link Predictor (12% Weight)
              </h3>
              <p className="text-xs text-slate-500">
                Exports Neo4j GDS heterogeneous subgraphs (Alias, Wallet, DeviceSensor, PGPKey, LogisticsHub) to uncover 2-hop and 3-hop operational ties invisible to single-signal baselines
              </p>
            </div>

            {gnnPredictions.length === 0 ? (
              <div className="rounded-md border border-dashed border-slate-300 bg-slate-50 p-6 text-center text-xs text-slate-500">
                No multi-hop alias paths discovered in this case subgraph.
              </div>
            ) : (
              <div className="overflow-x-auto rounded-md border border-slate-200">
                <table className="w-full border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 bg-slate-50 text-slate-600">
                      <th className="px-3.5 py-2.5 font-semibold">Alias Pair</th>
                      <th className="px-3.5 py-2.5 font-semibold">Discovered Multi-Hop Path</th>
                      <th className="px-3.5 py-2.5 font-semibold">Hops</th>
                      <th className="px-3.5 py-2.5 text-right font-semibold">GNN Score</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200">
                    {gnnPredictions.map((pred) => (
                      <tr key={`${pred.aliasAId}-${pred.aliasBId}`}>
                        <td className="px-3.5 py-2.5 font-medium text-slate-900 whitespace-nowrap">
                          {pred.aliasALabel} ↔ {pred.aliasBLabel}
                        </td>
                        <td className="px-3.5 py-2.5 font-mono text-[11px] text-slate-700">
                          {pred.pathLabels.join(' -> ')}
                        </td>
                        <td className="px-3.5 py-2.5 font-mono text-slate-600 tabular-nums">
                          {pred.hopCount}-hop
                        </td>
                        <td className="px-3.5 py-2.5 text-right font-mono font-semibold text-teal-700 tabular-nums">
                          {(pred.gnnScore * 100).toFixed(1)}%
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-4 lg:col-span-4">
            <div>
              <p className="text-xs text-slate-500">Neo4j GDS Subgraph Tensor Summary</p>
              <p className="mt-1 font-mono text-2xl font-semibold text-slate-900 tabular-nums">
                {forensicCase.nodes.length} nodes · {forensicCase.edges.length} edges
              </p>
            </div>
            <dl className="space-y-2.5 border-t border-slate-200 pt-3 text-xs">
              <div className="flex justify-between">
                <dt className="text-slate-500">Direct Single-Hop Alias Edges</dt>
                <dd className="font-mono font-semibold text-slate-900 tabular-nums">
                  {
                    forensicCase.edges.filter((e) => {
                      const src = forensicCase.nodes.find((n) => n.id === e.source);
                      const dst = forensicCase.nodes.find((n) => n.id === e.target);
                      return src?.type === 'Alias' && dst?.type === 'Alias';
                    }).length
                  }
                </dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-slate-500">Multi-Hop Ties Discovered</dt>
                <dd className="font-mono font-semibold text-teal-700 tabular-nums">
                  {gnnPredictions.length}
                </dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-slate-500">Top GNN Link Confidence</dt>
                <dd className="font-mono font-semibold text-slate-900 tabular-nums">
                  {gnnPredictions[0] ? `${(gnnPredictions[0].gnnScore * 100).toFixed(1)}%` : 'N/A'}
                </dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-slate-500">Worker Module</dt>
                <dd className="font-mono text-slate-700">workers/gnn/</dd>
              </div>
            </dl>
            <p className="border-t border-slate-200 pt-3 text-xs leading-relaxed text-slate-600">
              Every predicted multi-hop tie remains fully explainable because each traversed Neo4j edge retains its source artifact SHA-256 hash and UTC timestamp.
            </p>
          </div>
        </div>
      )}

      {/* TAB 4: Circadian / Timezone Von Mises Curve */}
      {activeLab === 'circadian' && (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
          <div className="rounded-lg border border-slate-200 bg-white p-5 lg:col-span-8 space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h3 className="font-display text-sm font-semibold text-slate-900">
                  Von Mises 24-Hour UTC Activity Distribution
                </h3>
                <p className="text-xs text-slate-500">
                  Observed UTC post counts vs fitted circular Von Mises probability density
                </p>
              </div>
              <span className="font-mono text-xs text-slate-600 tabular-nums">
                n = {parsedHours.length} timestamps
              </span>
            </div>

            <div className="h-64 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={circadianRes.buckets} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                  <XAxis dataKey="label" tick={{ fontSize: 10, fill: '#64748b' }} interval={2} />
                  <YAxis tick={{ fontSize: 10, fill: '#64748b' }} />
                  <Tooltip />
                  <Area
                    type="monotone"
                    dataKey="vonMisesDensity"
                    name="Von Mises Curve"
                    stroke="#1d4ed8"
                    fill="#dbeafe"
                    strokeWidth={2}
                  />
                  <Area
                    type="step"
                    dataKey="observedCount"
                    name="Observed Posts"
                    stroke="#0f766e"
                    fill="#ccfbf1"
                    fillOpacity={0.5}
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>

            <div>
              <label htmlFor="utc-hours" className="block text-xs font-medium text-slate-600 mb-1">
                Observed Posting Hours (UTC 0–23, comma-separated)
              </label>
              <input
                id="utc-hours"
                type="text"
                value={hoursInput}
                onChange={(e) => setHoursInput(e.target.value)}
                className="w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900"
              />
            </div>
          </div>

          <div className="rounded-lg border border-slate-200 bg-white p-5 lg:col-span-4 space-y-4">
            <div>
              <p className="text-xs text-slate-500">Inferred Probable Timezone</p>
              <p className="mt-1 font-display text-lg font-bold text-slate-900">
                {circadianRes.inferredTimezoneLabel}
              </p>
            </div>

            <dl className="space-y-2.5 border-t border-slate-200 pt-3 text-xs">
              <div className="flex justify-between">
                <dt className="text-slate-500">Mean Active Hour (UTC)</dt>
                <dd className="font-mono font-semibold text-slate-900 tabular-nums">
                  {circadianRes.meanActiveHourUtc}:00 UTC
                </dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-slate-500">Inferred Sleep Trough</dt>
                <dd className="font-mono font-semibold text-slate-900 tabular-nums">
                  {circadianRes.sleepTroughHourUtc}:00 UTC
                </dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-slate-500">Concentration Parameter κ</dt>
                <dd className="font-mono font-semibold text-slate-900 tabular-nums">
                  {circadianRes.concentrationKappa}
                </dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-slate-500">Resultant Length R̄</dt>
                <dd className="font-mono font-semibold text-slate-900 tabular-nums">
                  {circadianRes.resultantLengthR}
                </dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-slate-500">Signal Confidence (8% Weight)</dt>
                <dd className="font-mono font-semibold text-teal-700 tabular-nums">
                  {(circadianRes.confidenceScore * 100).toFixed(1)}%
                </dd>
              </div>
            </dl>
          </div>
        </div>
      )}

      {/* TAB 5: Supply-Chain Logistics NLP & OPSEC/PGP Pivot */}
      {activeLab === 'logistics_opsec' && (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          {/* Logistics NLP */}
          <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-4">
            <div>
              <h3 className="font-display text-sm font-semibold text-slate-900">
                Supply-Chain & Logistics Taxonomy NLP (7% Weight)
              </h3>
              <p className="text-xs text-slate-500">
                Extracts transit windows, localized postal origins, stealth packaging, and drop cadences from public reviews
              </p>
            </div>
            <div>
              <label htmlFor="logistics-reviews" className="block text-xs font-medium text-slate-600 mb-1">
                Public Marketplace Reviews & Seller Policies
              </label>
              <textarea
                id="logistics-reviews"
                rows={6}
                value={reviewInput}
                onChange={(e) => setReviewInput(e.target.value)}
                className="w-full rounded-md border border-slate-300 p-3 text-xs leading-relaxed text-slate-800"
              />
            </div>

            <dl className="grid grid-cols-2 gap-3 border-t border-slate-200 pt-3 text-xs">
              <div>
                <dt className="text-slate-500">Median Transit Window</dt>
                <dd className="mt-0.5 font-mono text-base font-semibold text-slate-900 tabular-nums">
                  {logisticsRes.medianTransitDays !== null
                    ? `${logisticsRes.medianTransitDays} days`
                    : 'Not detected'}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">Logistics Overlap Score</dt>
                <dd className="mt-0.5 font-mono text-base font-semibold text-teal-700 tabular-nums">
                  {(logisticsRes.taxonomyOverlapScore * 100).toFixed(1)}%
                </dd>
              </div>
              <div className="col-span-2">
                <dt className="text-slate-500">Detected Postal Origins</dt>
                <dd className="mt-0.5 font-medium text-slate-900">
                  {logisticsRes.postalOrigins.join(' · ') || 'None detected'}
                </dd>
              </div>
              <div className="col-span-2">
                <dt className="text-slate-500">Packaging Techniques</dt>
                <dd className="mt-0.5 font-medium text-slate-900">
                  {logisticsRes.packagingTechniques.join(' · ') || 'None detected'}
                </dd>
              </div>
              <div className="col-span-2">
                <dt className="text-slate-500">Drop Schedules</dt>
                <dd className="mt-0.5 font-medium text-slate-900">
                  {logisticsRes.dropSchedules.join(' · ') || 'None detected'}
                </dd>
              </div>
            </dl>
          </div>

          {/* OPSEC & PGP Pivot */}
          <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-4">
            <div>
              <h3 className="font-display text-sm font-semibold text-slate-900">
                OPSEC & PGP Key Pivoting (5% Weight)
              </h3>
              <p className="text-xs text-slate-500">
                Evaluates GnuPG key fingerprints, subkey prefix overlap, and Sherlock / OnionScan-style handle reuse
              </p>
            </div>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label htmlFor="alias-a" className="block text-xs font-medium text-slate-600 mb-1">
                  Handle A
                </label>
                <input
                  id="alias-a"
                  type="text"
                  value={aliasA}
                  onChange={(e) => setAliasA(e.target.value)}
                  className="w-full rounded-md border border-slate-300 px-3 py-1.5 text-xs text-slate-900"
                />
              </div>
              <div>
                <label htmlFor="alias-b" className="block text-xs font-medium text-slate-600 mb-1">
                  Handle B
                </label>
                <input
                  id="alias-b"
                  type="text"
                  value={aliasB}
                  onChange={(e) => setAliasB(e.target.value)}
                  className="w-full rounded-md border border-slate-300 px-3 py-1.5 text-xs text-slate-900"
                />
              </div>
              <div className="sm:col-span-2">
                <label htmlFor="pgp-a" className="block text-xs font-medium text-slate-600 mb-1">
                  PGP Fingerprint A
                </label>
                <input
                  id="pgp-a"
                  type="text"
                  value={pgpA}
                  onChange={(e) => setPgpA(e.target.value)}
                  className="w-full rounded-md border border-slate-300 px-3 py-1.5 font-mono text-xs text-slate-900"
                />
              </div>
              <div className="sm:col-span-2">
                <label htmlFor="pgp-b" className="block text-xs font-medium text-slate-600 mb-1">
                  PGP Fingerprint B
                </label>
                <input
                  id="pgp-b"
                  type="text"
                  value={pgpB}
                  onChange={(e) => setPgpB(e.target.value)}
                  className="w-full rounded-md border border-slate-300 px-3 py-1.5 font-mono text-xs text-slate-900"
                />
              </div>
            </div>

            <dl className="grid grid-cols-2 gap-3 border-t border-slate-200 pt-3 text-xs">
              <div>
                <dt className="text-slate-500">OPSEC Verdict</dt>
                <dd className="mt-0.5 font-semibold text-teal-700">
                  {opsecRes.verdict.replace(/_/g, ' ')}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">Composite OPSEC Score</dt>
                <dd className="mt-0.5 font-mono text-base font-semibold text-slate-900 tabular-nums">
                  {(opsecRes.compositeScore * 100).toFixed(1)}%
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">PGP Cryptographic Match</dt>
                <dd className="mt-0.5 font-medium text-slate-900">
                  {opsecRes.pgpExactMatch
                    ? 'Exact Fingerprint Match'
                    : opsecRes.pgpSubkeyPrefixMatch
                      ? 'Subkey Prefix Match'
                      : 'No Key Match'}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">Shared Clearnet Pivots</dt>
                <dd className="mt-0.5 font-mono text-slate-800">
                  {opsecRes.sharedClearnetHandles.join(', ') || 'None'}
                </dd>
              </div>
            </dl>
          </div>
        </div>
      )}

      {/* TAB 6: Interactive Bayesian 8-Signal Fusion Simulator */}
      {activeLab === 'bayesian' && (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
          <div className="rounded-lg border border-slate-200 bg-white p-5 lg:col-span-7 space-y-4">
            <div className="flex items-center justify-between gap-3">
              <div>
                <h3 className="font-display text-sm font-semibold text-slate-900">
                  Interactive 8-Signal Bayesian Fusion Calibrator
                </h3>
                <p className="text-xs text-slate-500">
                  Test how GhostPrint v2 caps single-signal overlaps to eliminate false positives
                </p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() =>
                    setSimScores({
                      crypto: 0.96,
                      stylometry: 0.12,
                      prnu: 0,
                      pdqExif: 0,
                      gnn: 0,
                      circadian: 0,
                      logistics: 0,
                      opsec: 0,
                    })
                  }
                  className="rounded-md border border-slate-300 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap"
                >
                  Test Single-Signal Guardrail
                </button>
                <button
                  type="button"
                  onClick={() => onUpdateCaseScores(simScores)}
                  className="rounded-md bg-blue-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-800 whitespace-nowrap"
                >
                  Apply to Active Case
                </button>
              </div>
            </div>

            <div className="space-y-3 pt-1">
              {EIGHT_SIGNALS.map((sig) => (
                <div key={sig.key} className="grid grid-cols-12 items-center gap-3">
                  <label
                    htmlFor={`slider-${sig.key}`}
                    className="col-span-5 text-xs font-medium text-slate-700"
                  >
                    {sig.label}{' '}
                    <span className="font-mono text-slate-400">({Math.round(sig.weight * 100)}%)</span>
                  </label>
                  <input
                    id={`slider-${sig.key}`}
                    type="range"
                    min={0}
                    max={100}
                    value={Math.round(simScores[sig.key] * 100)}
                    onChange={(e) =>
                      setSimScores((prev) => ({
                        ...prev,
                        [sig.key]: Number(e.target.value) / 100,
                      }))
                    }
                    className="col-span-5 accent-blue-700"
                  />
                  <span className="col-span-2 text-right font-mono text-xs font-semibold text-slate-900 tabular-nums">
                    {Math.round(simScores[sig.key] * 100)}%
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-lg border border-slate-200 bg-white p-5 lg:col-span-5 space-y-4">
            <div className="grid grid-cols-2 gap-4">
              <div>
                <p className="text-xs text-slate-500">Bayesian Posterior</p>
                <p className="mt-1 font-mono text-3xl font-semibold text-slate-900 tabular-nums">
                  {bayesianRes.bayesianPosterior}%
                </p>
              </div>
              <div>
                <p className="text-xs text-slate-500">Corroborating Vectors</p>
                <p className="mt-1 font-mono text-3xl font-semibold text-slate-900 tabular-nums">
                  {bayesianRes.corroboratingCategories} / 6
                </p>
              </div>
            </div>

            <div className="rounded-md border border-slate-200 bg-slate-50 p-3 text-xs space-y-1">
              <p
                className={`font-semibold ${
                  bayesianRes.corroborationStatus === 'HIGH_CORROBORATED'
                    ? 'text-teal-700'
                    : bayesianRes.corroborationStatus === 'SINGLE_SIGNAL_CAPPED'
                      ? 'text-amber-700'
                      : 'text-slate-700'
                }`}
              >
                Status: {bayesianRes.corroborationStatus.replace(/_/g, ' ')}
              </p>
              <p className="text-slate-600 leading-relaxed">{bayesianRes.humanReviewNote}</p>
            </div>

            <div className="h-44 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={bayesianRes.contributions}
                  layout="vertical"
                  margin={{ top: 4, right: 16, left: 10, bottom: 0 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" horizontal={false} />
                  <XAxis type="number" domain={[0, 22]} tick={{ fontSize: 10, fill: '#64748b' }} />
                  <YAxis
                    type="category"
                    dataKey="key"
                    width={68}
                    tick={{ fontSize: 10, fill: '#334155' }}
                  />
                  <Tooltip />
                  <Bar dataKey="weightedContribution" name="Weighted Pts" fill="#1d4ed8" radius={[0, 3, 3, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
