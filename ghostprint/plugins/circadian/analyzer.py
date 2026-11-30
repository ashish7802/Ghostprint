"""24-hour circadian activity histogram, sleep-window & UTC offset inference."""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from ghostprint.plugins.base import BaseAnalyzer, SignalCategory, SignalResult


@dataclass(frozen=True)
class CircadianProfile:
    sample_count: int
    histogram_24h: tuple[int, ...]
    sleep_window_start_utc: int
    sleep_window_end_utc: int
    inferred_utc_offset: int
    concentration_r: float


def _parse_utc_hour(ts: str | int | datetime) -> int:
    if isinstance(ts, int):
        return ts % 24
    if isinstance(ts, datetime):
        dt = ts.astimezone(UTC) if ts.tzinfo else ts.replace(tzinfo=UTC)
        return dt.hour
    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).hour


def build_24h_histogram(timestamps: Sequence[str | int | datetime]) -> list[int]:
    """Build a 24-bin UTC hour histogram from ISO timestamps, datetimes, or integer hours."""
    hist = [0] * 24
    for ts in timestamps:
        hist[_parse_utc_hour(ts)] += 1
    return hist


def analyze_circadian_timestamps(timestamps: Sequence[str | int | datetime]) -> CircadianProfile:
    """Estimate sleep window, probable UTC offset, and circular concentration."""
    hist = build_24h_histogram(timestamps)
    n = sum(hist)
    if n == 0:
        return CircadianProfile(
            sample_count=0,
            histogram_24h=tuple(hist),
            sleep_window_start_utc=0,
            sleep_window_end_utc=6,
            inferred_utc_offset=0,
            concentration_r=0.0,
        )

    # Circular 6-hour minimum-activity sleep window
    best_start = 0
    best_sum = float("inf")
    for start in range(24):
        window_sum = sum(hist[(start + k) % 24] for k in range(6))
        if window_sum < best_sum:
            best_sum = float(window_sum)
            best_start = start

    sleep_end = (best_start + 6) % 24
    sleep_mid = (best_start + 3.0) % 24.0
    # Typical local sleep midpoint ~04:00 local time
    raw_offset = round(4.0 - sleep_mid)
    if raw_offset > 12:
        raw_offset -= 24
    elif raw_offset < -12:
        raw_offset += 24

    # Circular mean resultant length R in [0, 1]
    cos_sum = sum(count * math.cos(2.0 * math.pi * h / 24.0) for h, count in enumerate(hist))
    sin_sum = sum(count * math.sin(2.0 * math.pi * h / 24.0) for h, count in enumerate(hist))
    r_val = math.sqrt(cos_sum**2 + sin_sum**2) / n

    return CircadianProfile(
        sample_count=n,
        histogram_24h=tuple(hist),
        sleep_window_start_utc=best_start,
        sleep_window_end_utc=sleep_end,
        inferred_utc_offset=raw_offset,
        concentration_r=round(r_val, 4),
    )


def _hist_cosine(h1: tuple[int, ...], h2: tuple[int, ...]) -> float:
    dot = sum(a * b for a, b in zip(h1, h2, strict=True))
    m1 = math.sqrt(sum(a * a for a in h1))
    m2 = math.sqrt(sum(b * b for b in h2))
    if m1 == 0.0 or m2 == 0.0:
        return 0.0
    return dot / (m1 * m2)


class CircadianAnalyzer(BaseAnalyzer):
    """Compare operational circadian rhythms across two timestamp corpora."""

    name = "circadian_rhythm_analyzer"
    category = SignalCategory.CIRCADIAN

    def analyze(self, subject_a: Any, subject_b: Any = None, **kwargs: Any) -> SignalResult:
        if not isinstance(subject_a, list) or not isinstance(subject_b, list):
            raise TypeError("CircadianAnalyzer requires two lists of timestamps/hours")

        prof_a = analyze_circadian_timestamps(subject_a)
        prof_b = analyze_circadian_timestamps(subject_b)
        cos_sim = _hist_cosine(prof_a.histogram_24h, prof_b.histogram_24h)
        offset_diff = abs(prof_a.inferred_utc_offset - prof_b.inferred_utc_offset)
        offset_sim = max(0.0, 1.0 - offset_diff / 6.0)
        score = min(1.0, round(0.65 * cos_sim + 0.35 * offset_sim, 4))

        min_samples = min(prof_a.sample_count, prof_b.sample_count)
        min_r = min(prof_a.concentration_r, prof_b.concentration_r)
        confidence = min(1.0, (min_samples / 12.0) * max(0.2, min_r * 2.0))

        return SignalResult(
            plugin_name=self.name,
            category=self.category,
            score=score,
            confidence=round(confidence, 4),
            explanation=(
                f"UTC offsets: A={prof_a.inferred_utc_offset:+d}, "
                f"B={prof_b.inferred_utc_offset:+d}, HistCosine={cos_sim:.2f}"
            ),
            evidence={
                "offset_a": prof_a.inferred_utc_offset,
                "offset_b": prof_b.inferred_utc_offset,
                "sleep_a": f"{prof_a.sleep_window_start_utc:02d}-{prof_a.sleep_window_end_utc:02d}",
                "sleep_b": f"{prof_b.sleep_window_start_utc:02d}-{prof_b.sleep_window_end_utc:02d}",
                "hist_cosine": round(cos_sim, 4),
            },
        )
