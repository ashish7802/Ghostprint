"""Unit tests for Circadian & Operational Rhythm Analyzer."""

from __future__ import annotations

from ghostprint.plugins.circadian.analyzer import (
    CircadianAnalyzer,
    analyze_circadian_timestamps,
)


def test_circadian_infers_cet_utc_plus_1_and_separates_us_est() -> None:
    # Active 08:00-22:00 UTC -> sleep ~00:00-06:00 UTC -> UTC+1
    eu_hours = [8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22]
    # Active 14:00-04:00 UTC -> sleep ~06:00-12:00 UTC -> UTC-5
    us_hours = [14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 0, 1, 2, 3, 4]

    prof_eu = analyze_circadian_timestamps(eu_hours)
    prof_us = analyze_circadian_timestamps(us_hours)

    assert 0 <= prof_eu.inferred_utc_offset <= 2
    assert -6 <= prof_us.inferred_utc_offset <= -4

    analyzer = CircadianAnalyzer()
    same = analyzer.analyze(eu_hours, [9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21])
    diff = analyzer.analyze(eu_hours, us_hours)
    assert same.score > diff.score
    assert same.score >= 0.85
