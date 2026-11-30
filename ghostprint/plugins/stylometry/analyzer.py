"""Burrows' Delta, character 3-5 n-grams, punctuation quirks & Anti-LLM guardrail."""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any

from ghostprint.plugins.base import BaseAnalyzer, SignalCategory, SignalResult

_WORD_RE = re.compile(r"\w+", re.UNICODE)
_SENTENCE_SPLIT_RE = re.compile(r"[.!?]+")

FUNCTION_WORDS: tuple[str, ...] = (
    "the",
    "and",
    "of",
    "to",
    "in",
    "for",
    "with",
    "on",
    "at",
    "by",
    "from",
    "via",
    "is",
    "are",
    "was",
    "be",
    "this",
    "that",
    "we",
    "our",
    "you",
    "your",
    "all",
    "only",
    "no",
    "not",
    "if",
    "or",
    "as",
    "will",
    "can",
    "always",
)

_LLM_MARKERS: tuple[str, ...] = (
    "furthermore",
    "moreover",
    "additionally",
    "in conclusion",
    "it is important to note",
    "comprehensive",
    "seamless",
    "utilize",
    "ensure",
    "paramount",
)


def _tokenize_words(text: str) -> list[str]:
    return [w.lower() for w in _WORD_RE.findall(text)]


def burrows_delta(text_a: str, text_b: str) -> float:
    """Compute simplified Burrows' Delta over FUNCTION_WORDS between two texts."""
    words_a = _tokenize_words(text_a)
    words_b = _tokenize_words(text_b)
    if not words_a or not words_b:
        return 10.0

    cnt_a = Counter(words_a)
    cnt_b = Counter(words_b)
    len_a = float(len(words_a))
    len_b = float(len(words_b))

    diffs: list[float] = []
    for fw in FUNCTION_WORDS:
        fa = cnt_a[fw] / len_a
        fb = cnt_b[fw] / len_b
        # Pooled std estimate (Laplace-smoothed) across the two samples
        mean = 0.5 * (fa + fb)
        std = math.sqrt(0.5 * ((fa - mean) ** 2 + (fb - mean) ** 2) + 1e-4)
        diffs.append(abs(fa - fb) / std)
    return sum(diffs) / len(FUNCTION_WORDS)


def char_ngram_cosine(text_a: str, text_b: str, n_min: int = 3, n_max: int = 5) -> float:
    """Compute cosine similarity of character n-grams (3..5) across two texts."""
    norm_a = re.sub(r"\s+", " ", text_a.strip().lower())
    norm_b = re.sub(r"\s+", " ", text_b.strip().lower())
    if len(norm_a) < n_min or len(norm_b) < n_min:
        return 0.0

    def extract(s: str) -> Counter[str]:
        grams: Counter[str] = Counter()
        for n in range(n_min, n_max + 1):
            for i in range(max(0, len(s) - n + 1)):
                grams[s[i : i + n]] += 1
        return grams

    ga = extract(norm_a)
    gb = extract(norm_b)
    dot = sum(v * gb[k] for k, v in ga.items() if k in gb)
    mag_a = math.sqrt(sum(v * v for v in ga.values()))
    mag_b = math.sqrt(sum(v * v for v in gb.values()))
    if mag_a == 0.0 or mag_b == 0.0:
        return 0.0
    return dot / (mag_a * mag_b)


def _punctuation_quirk_similarity(text_a: str, text_b: str) -> float:
    def profile(t: str) -> tuple[float, float, float]:
        n = max(1, len(t))
        return (
            t.count("  ") / n * 100.0,
            t.count("...") / n * 100.0,
            t.count("!") / n * 100.0,
        )

    pa, pb = profile(text_a), profile(text_b)
    dist = sum(abs(x - y) for x, y in zip(pa, pb, strict=True))
    return math.exp(-dist)


def estimate_llm_rewrite_probability(text: str) -> float:
    """Heuristic Anti-LLM detector using sentence burstiness and boilerplate density."""
    sentences = [s.strip() for s in _SENTENCE_SPLIT_RE.split(text) if s.strip()]
    lower = text.lower()
    marker_hits = sum(1 for m in _LLM_MARKERS if m in lower)

    if len(sentences) >= 3:
        lengths = [len(_tokenize_words(s)) for s in sentences]
        mean_len = sum(lengths) / len(lengths)
        var = sum((x - mean_len) ** 2 for x in lengths) / len(lengths)
        cv = math.sqrt(var) / max(1.0, mean_len)
        # LLMs tend to have uniform sentence lengths (low CV < 0.25)
        uniformity_score = max(0.0, min(1.0, (0.35 - cv) / 0.35))
    else:
        uniformity_score = 0.0

    marker_score = min(1.0, marker_hits / 2.0)
    return min(1.0, round(0.70 * marker_score + 0.30 * uniformity_score, 4))


class StylometryAnalyzer(BaseAnalyzer):
    """Authorship attribution analyzer with automatic Anti-LLM weight downgrade."""

    name = "stylometry_analyzer"
    category = SignalCategory.STYLOMETRY

    def analyze(self, subject_a: Any, subject_b: Any = None, **kwargs: Any) -> SignalResult:
        if not isinstance(subject_a, str) or not isinstance(subject_b, str):
            raise TypeError("StylometryAnalyzer requires two text strings")

        delta = burrows_delta(subject_a, subject_b)
        delta_sim = math.exp(-delta / 1.5)
        ngram_sim = char_ngram_cosine(subject_a, subject_b, 3, 5)
        quirk_sim = _punctuation_quirk_similarity(subject_a, subject_b)

        raw_score = min(1.0, max(0.0, 0.35 * delta_sim + 0.50 * ngram_sim + 0.15 * quirk_sim))

        llm_a = estimate_llm_rewrite_probability(subject_a)
        llm_b = estimate_llm_rewrite_probability(subject_b)
        llm_max = max(llm_a, llm_b)

        weight_multiplier = 0.25 if llm_max >= 0.65 else 1.0
        min_words = min(len(_tokenize_words(subject_a)), len(_tokenize_words(subject_b)))
        confidence = min(1.0, min_words / 30.0)

        return SignalResult(
            plugin_name=self.name,
            category=self.category,
            score=round(raw_score, 4),
            weight_multiplier=weight_multiplier,
            confidence=round(confidence, 4),
            explanation=(
                f"BurrowsDelta={delta:.2f}, CharNgram={ngram_sim:.2f}, "
                f"LLMProb={llm_max:.2f}, WeightMult={weight_multiplier:.2f}"
            ),
            evidence={
                "burrows_delta": round(delta, 4),
                "char_ngram_cosine": round(ngram_sim, 4),
                "quirk_similarity": round(quirk_sim, 4),
                "llm_probability": llm_max,
                "llm_downgraded": weight_multiplier < 1.0,
            },
        )
