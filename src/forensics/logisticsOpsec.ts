/**
 * Supply-Chain & Logistics Taxonomy NLP Worker (workers/logistics/)
 * and OPSEC / PGP Key Pivoting Worker (workers/opsec/)
 */

export interface LogisticsExtractionResult {
  transitDaysDetected: number[];
  medianTransitDays: number | null;
  postalOrigins: string[];
  packagingTechniques: string[];
  dropSchedules: string[];
  taxonomyOverlapScore: number; // 0..1
}

export interface OpsecPivotResult {
  pgpExactMatch: boolean;
  pgpSubkeyPrefixMatch: boolean;
  handleEditSimilarity: number; // 0..1
  sharedClearnetHandles: string[];
  compositeScore: number; // 0..1
  verdict: 'CRYPTOGRAPHIC_PGP_LINK' | 'HANDLE_OPSEC_PIVOT' | 'NO_OPSEC_OVERLAP';
}

const ORIGIN_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'NL (Netherlands PostNL)', regex: /\b(nl|netherlands|dutch|postnl|rotterdam|amsterdam)\b/i },
  { label: 'DE (Germany DHL/Deutsche Post)', regex: /\b(de|germany|german|dhl\.de|frankfurt|berlin|deutsche post)\b/i },
  { label: 'UK (Royal Mail 1st Class)', regex: /\b(uk|royal mail|london|manchester|british)\b/i },
  { label: 'USPS Priority Corridor', regex: /\b(usps|priority mail|midwest hub|east coast drop|usa domestic)\b/i },
  { label: 'PL / CZ Central EU Hub', regex: /\b(poland|warsaw|prague|czech|inpost)\b/i },
];

const PACKAGING_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'Double Vacuum-Sealed Mylar', regex: /\b(double vac|vacuum[- ]?seal|mylar|heat[- ]?seal)\b/i },
  { label: 'Moisture-Barrier / Foil Decoy', regex: /\b(moisture[- ]?barrier|anti[- ]?static|foil decoy|decoy box)\b/i },
  { label: 'Commercial Document Mailer', regex: /\b(business envelope|document mailer|printed invoice|return address label)\b/i },
  { label: 'Tamper-Evident Hologram Tape', regex: /\b(tamper[- ]?evident|hologram|wax seal|branded tape)\b/i },
];

const DROP_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'Tue/Thu Batch Dispatch', regex: /\b(tue(?:sday)?\s*(?:\/|&|and)\s*thu(?:rsday)?|twice weekly)\b/i },
  { label: '14:00 Cutoff Same-Day Drop', regex: /\b(cut[- ]?off|same[- ]?day dispatch|before 2\s?pm|before 14:00)\b/i },
  { label: 'Monday-Wednesday-Friday Cycle', regex: /\b(mon\/wed\/fri|mwf|three times a week)\b/i },
  { label: 'No Weekend Post Office Runs', regex: /\b(no weekend|weekdays only|mon-fri)\b/i },
];

export function extractLogisticsTaxonomy(reviewTexts: string[]): LogisticsExtractionResult {
  const combined = reviewTexts.join('\n');
  const transitDaysDetected: number[] = [];

  const dayRegex = /(\d{1,2})\s*(?:-|to)?\s*(\d{1,2})?\s*(?:business\s+|working\s+)?days?\b/gi;
  let m: RegExpExecArray | null;
  while ((m = dayRegex.exec(combined)) !== null) {
    const d1 = parseInt(m[1], 10);
    const d2 = m[2] ? parseInt(m[2], 10) : d1;
    if (d1 >= 1 && d1 <= 30) {
      transitDaysDetected.push(Math.round((d1 + d2) / 2));
    }
  }

  const sortedDays = [...transitDaysDetected].sort((a, b) => a - b);
  const medianTransitDays =
    sortedDays.length > 0 ? sortedDays[Math.floor(sortedDays.length / 2)] : null;

  const postalOrigins = ORIGIN_PATTERNS.filter((p) => p.regex.test(combined)).map((p) => p.label);
  const packagingTechniques = PACKAGING_PATTERNS.filter((p) => p.regex.test(combined)).map((p) => p.label);
  const dropSchedules = DROP_PATTERNS.filter((p) => p.regex.test(combined)).map((p) => p.label);

  // Compute taxonomic signature richness/overlap score
  const featureHits =
    (medianTransitDays !== null ? 0.25 : 0) +
    Math.min(0.28, postalOrigins.length * 0.22) +
    Math.min(0.27, packagingTechniques.length * 0.14) +
    Math.min(0.2, dropSchedules.length * 0.14);

  return {
    transitDaysDetected,
    medianTransitDays,
    postalOrigins,
    packagingTechniques,
    dropSchedules,
    taxonomyOverlapScore: Number(Math.min(0.98, featureHits).toFixed(3)),
  };
}

function levenshteinDistance(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array<number>(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

export function analyzeOpsecPgpPivot(params: {
  aliasA: string;
  pgpFingerprintA: string;
  clearnetHandlesA: string[];
  aliasB: string;
  pgpFingerprintB: string;
  clearnetHandlesB: string[];
}): OpsecPivotResult {
  const normPgpA = params.pgpFingerprintA.replace(/\s+/g, '').toUpperCase();
  const normPgpB = params.pgpFingerprintB.replace(/\s+/g, '').toUpperCase();

  const pgpExactMatch = normPgpA.length >= 16 && normPgpA === normPgpB;
  const pgpSubkeyPrefixMatch =
    !pgpExactMatch &&
    normPgpA.length >= 8 &&
    normPgpB.length >= 8 &&
    normPgpA.slice(0, 8) === normPgpB.slice(0, 8);

  const cleanA = params.aliasA.toLowerCase().replace(/[^a-z0-9]/g, '');
  const cleanB = params.aliasB.toLowerCase().replace(/[^a-z0-9]/g, '');
  const maxLen = Math.max(1, cleanA.length, cleanB.length);
  const handleEditSimilarity = Number(
    Math.max(0, 1 - levenshteinDistance(cleanA, cleanB) / maxLen).toFixed(3)
  );

  const setB = new Set(params.clearnetHandlesB.map((h) => h.trim().toLowerCase()).filter(Boolean));
  const sharedClearnetHandles = params.clearnetHandlesA
    .map((h) => h.trim())
    .filter((h) => h && setB.has(h.toLowerCase()));

  let compositeScore = handleEditSimilarity * 0.35;
  if (pgpExactMatch) {
    compositeScore = 0.99;
  } else if (pgpSubkeyPrefixMatch) {
    compositeScore = Math.max(compositeScore, 0.78);
  }
  if (sharedClearnetHandles.length > 0) {
    compositeScore = Math.min(0.99, compositeScore + 0.35 * Math.min(2, sharedClearnetHandles.length));
  }

  let verdict: OpsecPivotResult['verdict'] = 'NO_OPSEC_OVERLAP';
  if (pgpExactMatch || pgpSubkeyPrefixMatch) {
    verdict = 'CRYPTOGRAPHIC_PGP_LINK';
  } else if (sharedClearnetHandles.length > 0 || handleEditSimilarity >= 0.55) {
    verdict = 'HANDLE_OPSEC_PIVOT';
  }

  return {
    pgpExactMatch,
    pgpSubkeyPrefixMatch,
    handleEditSimilarity,
    sharedClearnetHandles,
    compositeScore: Number(Math.min(0.99, compositeScore).toFixed(3)),
    verdict,
  };
}
