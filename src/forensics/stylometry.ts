/**
 * Anti-LLM & Cross-Lingual Stylometry Worker (workers/stylometry/)
 * Combines Burrows' Delta (function-word z-score Manhattan distance) with
 * character 3-gram cadence cosine similarity and punctuation rhythm features.
 */

const FUNCTION_WORDS = [
  'the', 'and', 'to', 'of', 'a', 'in', 'for', 'is', 'on', 'that', 'with', 'as',
  'be', 'at', 'by', 'this', 'from', 'or', 'are', 'not', 'but', 'we', 'you', 'all',
  'your', 'our', 'will', 'only', 'if', 'no', 'after', 'before', 'via', 'per', 'within',
];

export interface StylometryResult {
  compositeScore: number; // 0..1
  burrowsDelta: number; // Lower = closer authorship
  burrowsSimilarity: number; // 0..1
  charNgramCosine: number; // 0..1
  punctuationRhythmSimilarity: number; // 0..1
  antiLlmResilience: number; // 0..1
  sharedDistinctiveNgrams: string[];
  detectedScripts: string[];
  crossLingualMode: boolean;
  tokenCountA: number;
  tokenCountB: number;
}

function detectScript(text: string): string {
  if (/[\u0400-\u04FF]/.test(text)) return 'Cyrillic';
  if (/[\u0600-\u06FF]/.test(text)) return 'Arabic';
  if (/[\u4E00-\u9FFF]/.test(text)) return 'CJK';
  if (/[äöüßÄÖÜ]/.test(text)) return 'Latin (DE)';
  return 'Latin';
}

function tokenizeWords(text: string): string[] {
  return text
    .toLowerCase()
    .replace(/[^\p{L}\p{N}'\s-]/gu, ' ')
    .split(/\s+/)
    .filter(Boolean);
}

function functionWordFrequencies(words: string[]): number[] {
  const total = Math.max(1, words.length);
  const counts = new Map<string, number>();
  for (const w of words) {
    counts.set(w, (counts.get(w) ?? 0) + 1);
  }
  return FUNCTION_WORDS.map((fw) => (counts.get(fw) ?? 0) / total);
}

function extractCharNgrams(text: string, n = 3): Map<string, number> {
  const normalized = text.toLowerCase().replace(/\s+/g, ' ').trim();
  const map = new Map<string, number>();
  if (normalized.length < n) return map;
  for (let i = 0; i <= normalized.length - n; i++) {
    const gram = normalized.slice(i, i + n);
    map.set(gram, (map.get(gram) ?? 0) + 1);
  }
  return map;
}

function cosineSimilarity(mapA: Map<string, number>, mapB: Map<string, number>): number {
  let dot = 0;
  let normA = 0;
  let normB = 0;

  for (const [k, v] of mapA.entries()) {
    normA += v * v;
    const vb = mapB.get(k);
    if (vb) dot += v * vb;
  }
  for (const v of mapB.values()) {
    normB += v * v;
  }

  if (normA === 0 || normB === 0) return 0;
  return dot / (Math.sqrt(normA) * Math.sqrt(normB));
}

function punctuationProfile(text: string): number[] {
  const len = Math.max(1, text.length);
  const chars = ['.', ',', ';', ':', '!', '?', '-', '/', '(', ')'];
  const avgSentenceLen =
    text
      .split(/[.!?]+/)
      .map((s) => s.trim())
      .filter(Boolean)
      .reduce((acc, s, _, arr) => acc + s.length / arr.length, 0) / 120;
  const digitRatio = (text.match(/\d/g)?.length ?? 0) / len;
  const upperRatio = (text.match(/\p{Lu}/gu)?.length ?? 0) / len;

  return [
    ...chars.map((c) => ((text.split(c).length - 1) / len) * 25),
    Math.min(1.5, avgSentenceLen),
    digitRatio * 10,
    upperRatio * 10,
  ];
}

function vectorCosine(a: number[], b: number[]): number {
  let dot = 0;
  let na = 0;
  let nb = 0;
  for (let i = 0; i < a.length; i++) {
    dot += a[i] * b[i];
    na += a[i] * a[i];
    nb += b[i] * b[i];
  }
  if (na === 0 || nb === 0) return 0;
  return dot / (Math.sqrt(na) * Math.sqrt(nb));
}

export function analyzeStylometry(textA: string, textB: string): StylometryResult {
  const wordsA = tokenizeWords(textA);
  const wordsB = tokenizeWords(textB);
  const scriptA = detectScript(textA);
  const scriptB = detectScript(textB);
  const crossLingualMode = scriptA !== scriptB;

  // Burrows' Delta approximation over function-word distribution
  const freqA = functionWordFrequencies(wordsA);
  const freqB = functionWordFrequencies(wordsB);

  let deltaSum = 0;
  for (let i = 0; i < FUNCTION_WORDS.length; i++) {
    const mean = (freqA[i] + freqB[i]) / 2;
    const std = Math.max(0.008, Math.sqrt(((freqA[i] - mean) ** 2 + (freqB[i] - mean) ** 2) / 2) + 0.015);
    const zA = (freqA[i] - mean) / std;
    const zB = (freqB[i] - mean) / std;
    deltaSum += Math.abs(zA - zB);
  }
  const burrowsDelta = Number((deltaSum / FUNCTION_WORDS.length).toFixed(3));
  const burrowsSimilarity = Math.max(0, Math.min(1, Math.exp(-burrowsDelta * 0.95)));

  // Character 3-gram cosine similarity (Unicode-aware, robust against paraphrasing)
  const ngramsA = extractCharNgrams(textA, 3);
  const ngramsB = extractCharNgrams(textB, 3);
  const charNgramCosine = cosineSimilarity(ngramsA, ngramsB);

  // Punctuation + structural cadence similarity (persists even across language translation)
  const pA = punctuationProfile(textA);
  const pB = punctuationProfile(textB);
  const punctuationRhythmSimilarity = vectorCosine(pA, pB);

  // Word-length distribution cosine (language-independent syntactic cadence)
  const wordLenHist = (words: string[]): number[] => {
    const bins = new Array<number>(8).fill(0);
    const total = Math.max(1, words.length);
    for (const w of words) {
      bins[Math.min(7, Math.max(0, w.length - 1))] += 1 / total;
    }
    return bins;
  };
  const structuralCadence = vectorCosine(wordLenHist(wordsA), wordLenHist(wordsB));

  // Identify top distinctive overlapping 3-grams (excluding pure spaces)
  const sharedPairs: Array<[string, number]> = [];
  for (const [gram, countA] of ngramsA.entries()) {
    const countB = ngramsB.get(gram);
    if (countB && gram.trim().length >= 2 && !/^\s|\s$/.test(gram)) {
      sharedPairs.push([gram, Math.min(countA, countB)]);
    }
  }
  sharedPairs.sort((a, b) => b[1] - a[1]);
  const sharedDistinctiveNgrams = sharedPairs.slice(0, 8).map(([g]) => g);

  // Anti-LLM & Cross-Lingual resilience weights structural cadence higher when scripts differ
  const antiLlmResilience = crossLingualMode
    ? Math.min(1, punctuationRhythmSimilarity * 0.55 + structuralCadence * 0.45)
    : Math.min(1, charNgramCosine * 0.62 + punctuationRhythmSimilarity * 0.38);

  const compositeScore = crossLingualMode
    ? Math.max(
        0,
        Math.min(
          1,
          punctuationRhythmSimilarity * 0.46 + structuralCadence * 0.38 + charNgramCosine * 0.16
        )
      )
    : Math.max(
        0,
        Math.min(
          1,
          burrowsSimilarity * 0.34 + charNgramCosine * 0.44 + punctuationRhythmSimilarity * 0.22
        )
      );

  return {
    compositeScore: Number(compositeScore.toFixed(3)),
    burrowsDelta,
    burrowsSimilarity: Number(burrowsSimilarity.toFixed(3)),
    charNgramCosine: Number(charNgramCosine.toFixed(3)),
    punctuationRhythmSimilarity: Number(punctuationRhythmSimilarity.toFixed(3)),
    antiLlmResilience: Number(antiLlmResilience.toFixed(3)),
    sharedDistinctiveNgrams,
    detectedScripts: Array.from(new Set([scriptA, scriptB])),
    crossLingualMode,
    tokenCountA: wordsA.length,
    tokenCountB: wordsB.length,
  };
}
