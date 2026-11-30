"""RFC-001: Cross-platform handle similarity (leetspeak, homoglyph, Jaro-Winkler)."""

from __future__ import annotations

import re
from typing import Any

from ghostprint.plugins.base import BaseAnalyzer, SignalCategory, SignalResult

_LEET_MAP = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "8": "b",
        "@": "a",
        "$": "s",
    }
)

_HOMOGLYPH_MAP = str.maketrans(
    {
        "а": "a",  # Cyrillic
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "х": "x",
        "у": "y",
        "і": "i",
    }
)

_GENERIC_HANDLES: frozenset[str] = frozenset(
    {
        "admin",
        "support",
        "vendor",
        "shop",
        "store",
        "crypto",
        "darknet",
        "market",
        "escrow",
        "help",
        "official",
    }
)

_SUFFIX_RE = re.compile(r"(?:_?(?:official|ops|shop|market|v\d+|\d{2,4}))+$")


def normalize_handle(handle: str) -> str:
    """Normalize leetspeak, Cyrillic homoglyphs, separators, and common suffixes."""
    s = handle.strip().lower().lstrip("@")
    s = s.translate(_HOMOGLYPH_MAP).translate(_LEET_MAP)
    s = _SUFFIX_RE.sub("", s)
    return re.sub(r"[^a-z0-9]", "", s)


def _jaro_winkler(s1: str, s2: str) -> float:
    if s1 == s2:
        return 1.0
    len1, len2 = len(s1), len(s2)
    if len1 == 0 or len2 == 0:
        return 0.0
    match_dist = max(0, max(len1, len2) // 2 - 1)

    s1_matches = [False] * len1
    s2_matches = [False] * len2
    matches = 0
    for i in range(len1):
        start = max(0, i - match_dist)
        end = min(i + match_dist + 1, len2)
        for j in range(start, end):
            if not s2_matches[j] and s1[i] == s2[j]:
                s1_matches[i] = True
                s2_matches[j] = True
                matches += 1
                break
    if matches == 0:
        return 0.0

    t = 0
    k = 0
    for i in range(len1):
        if not s1_matches[i]:
            continue
        while not s2_matches[k]:
            k += 1
        if s1[i] != s2[k]:
            t += 1
        k += 1
    transpositions = t / 2.0
    jaro = (matches / len1 + matches / len2 + (matches - transpositions) / matches) / 3.0

    prefix = 0
    for c1, c2 in zip(s1, s2, strict=False):
        if c1 == c2 and prefix < 4:
            prefix += 1
        else:
            break
    return jaro + 0.1 * prefix * (1.0 - jaro)


class HandleSimilarityAnalyzer(BaseAnalyzer):
    """RFC-001 analyzer for cross-platform handle mutations."""

    name = "handle_similarity_analyzer"
    category = SignalCategory.PGP_OPSEC

    def analyze(self, subject_a: Any, subject_b: Any = None, **kwargs: Any) -> SignalResult:
        if not isinstance(subject_a, str) or not isinstance(subject_b, str):
            raise TypeError("HandleSimilarityAnalyzer requires two handle strings")

        na = normalize_handle(subject_a)
        nb = normalize_handle(subject_b)

        if na in _GENERIC_HANDLES or nb in _GENERIC_HANDLES:
            return SignalResult(
                plugin_name=self.name,
                category=self.category,
                score=0.10,
                weight_multiplier=0.10,
                explanation=f"Generic role handle suppressed ({na!r} vs {nb!r})",
                evidence={"norm_a": na, "norm_b": nb, "generic_suppressed": True},
            )

        jw = _jaro_winkler(na, nb)
        length_factor = min(1.0, min(len(na), len(nb)) / 6.0)
        score = round(jw * length_factor, 4)

        return SignalResult(
            plugin_name=self.name,
            category=self.category,
            score=score,
            explanation=f"Normalized handles {na!r} vs {nb!r}: JaroWinkler={jw:.3f}",
            evidence={"norm_a": na, "norm_b": nb, "jaro_winkler": round(jw, 4)},
        )
