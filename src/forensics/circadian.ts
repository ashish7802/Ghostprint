/**
 * Circadian / Timezone Forensics Worker (workers/circadian/)
 * Fits a Von Mises circular distribution over 24-hour UTC posting timestamps
 * to estimate operator mean active hour, concentration kappa, sleep trough,
 * and probable UTC timezone offset.
 */

export interface CircadianHourBucket {
  hourUtc: number;
  label: string;
  observedCount: number;
  vonMisesDensity: number;
}

export interface CircadianAnalysisResult {
  meanActiveHourUtc: number;
  sleepTroughHourUtc: number;
  resultantLengthR: number; // 0..1 (higher = tighter diurnal rhythm)
  concentrationKappa: number;
  inferredUtcOffsetHours: number;
  inferredTimezoneLabel: string;
  confidenceScore: number; // 0..1
  buckets: CircadianHourBucket[];
}

function estimateKappa(rBar: number): number {
  if (rBar < 0.53) {
    return 2 * rBar + Math.pow(rBar, 3) + (5 * Math.pow(rBar, 5)) / 6;
  }
  if (rBar < 0.85) {
    return -0.4 + 1.39 * rBar + 0.43 / (1 - rBar);
  }
  return 1 / (Math.pow(rBar, 3) - 4 * Math.pow(rBar, 2) + 3 * rBar + 0.001);
}

// Modified Bessel function of the first kind I_0(x) via power series (accurate for kappa <= 20)
function besselI0(x: number): number {
  let sum = 1;
  let term = 1;
  for (let k = 1; k <= 14; k++) {
    term *= (x * x) / (4 * k * k);
    sum += term;
  }
  return sum;
}

function formatUtcOffset(offset: number): string {
  const sign = offset >= 0 ? '+' : '';
  const regions: Record<number, string> = {
    [-8]: 'Pacific (US West)',
    [-7]: 'Mountain',
    [-6]: 'Central Americas',
    [-5]: 'Eastern Americas',
    [-4]: 'Atlantic',
    [0]: 'Western Europe / UK',
    [1]: 'Central Europe (CET)',
    [2]: 'Eastern Europe (EET)',
    [3]: 'Moscow / MSK',
    [4]: 'Gulf / Caucasus',
    [5]: 'West Asia',
    [8]: 'East Asia (CST/SGT)',
    [9]: 'Japan / Korea',
  };
  const region = regions[offset] ?? 'Global Band';
  return `UTC${sign}${offset} — ${region}`;
}

export function analyzeCircadianRhythm(hoursUtc: number[]): CircadianAnalysisResult {
  const counts = new Array<number>(24).fill(0);
  const validHours = hoursUtc.filter((h) => Number.isFinite(h)).map((h) => ((h % 24) + 24) % 24);

  let sumCos = 0;
  let sumSin = 0;
  for (const h of validHours) {
    const bucketIdx = Math.floor(h) % 24;
    counts[bucketIdx] += 1;
    const rad = (h / 24) * Math.PI * 2;
    sumCos += Math.cos(rad);
    sumSin += Math.sin(rad);
  }

  const n = Math.max(1, validHours.length);
  const cBar = sumCos / n;
  const sBar = sumSin / n;
  const rBar = Math.min(0.98, Math.sqrt(cBar * cBar + sBar * sBar));

  let meanRad = Math.atan2(sBar, cBar);
  if (meanRad < 0) meanRad += Math.PI * 2;
  const meanActiveHourUtc = Number(((meanRad / (Math.PI * 2)) * 24).toFixed(1));
  const sleepTroughHourUtc = Number(((meanActiveHourUtc + 12) % 24).toFixed(1));

  const kappa = Number(Math.min(12, estimateKappa(rBar)).toFixed(2));
  const denom = 2 * Math.PI * besselI0(kappa);

  // Typical human diurnal sleep trough centers near 04:00 local time
  // localHour = (utcHour + offset) mod 24 => offset = round(4 - sleepTroughUtc) wrapped to [-12, +12]
  let rawOffset = Math.round(4 - sleepTroughHourUtc);
  while (rawOffset > 12) rawOffset -= 24;
  while (rawOffset < -12) rawOffset += 24;

  const buckets: CircadianHourBucket[] = counts.map((count, hour) => {
    const theta = ((hour + 0.5) / 24) * Math.PI * 2;
    const density = (Math.exp(kappa * Math.cos(theta - meanRad)) / denom) * 24;
    return {
      hourUtc: hour,
      label: `${String(hour).padStart(2, '0')}:00`,
      observedCount: count,
      vonMisesDensity: Number((density * (validHours.length / 24)).toFixed(2)),
    };
  });

  // Confidence combines rhythm concentration rBar and sample count adequacy
  const sampleFactor = Math.min(1, validHours.length / 20);
  const confidenceScore = Number(Math.min(0.96, rBar * 0.78 + sampleFactor * 0.22).toFixed(3));

  return {
    meanActiveHourUtc,
    sleepTroughHourUtc,
    resultantLengthR: Number(rBar.toFixed(3)),
    concentrationKappa: kappa,
    inferredUtcOffsetHours: rawOffset,
    inferredTimezoneLabel: formatUtcOffset(rawOffset),
    confidenceScore,
    buckets,
  };
}
