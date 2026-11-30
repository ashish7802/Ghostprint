"""RFC-002: Passive Tor v3 .onion service availability correlation."""

from __future__ import annotations

import math
from collections.abc import Sequence
from typing import Any

from ghostprint.plugins.base import BaseAnalyzer, SignalCategory, SignalResult


class UptimeCorrelationAnalyzer(BaseAnalyzer):
    """Correlate passive binary uptime/downtime vectors across .onion services."""

    name = "uptime_correlation_analyzer"
    category = SignalCategory.ONION_OPSEC

    def analyze(self, subject_a: Any, subject_b: Any = None, **kwargs: Any) -> SignalResult:
        if not isinstance(subject_a, Sequence) or not isinstance(subject_b, Sequence):
            raise TypeError("UptimeCorrelationAnalyzer requires two binary uptime sequences")
        if len(subject_a) != len(subject_b) or len(subject_a) < 10:
            return SignalResult(
                plugin_name=self.name,
                category=self.category,
                score=0.0,
                explanation="Aligned uptime vectors must have equal length >= 10",
            )

        vec_a = [1 if int(x) else 0 for x in subject_a]
        vec_b = [1 if int(x) else 0 for x in subject_b]

        down_a = sum(1 for x in vec_a if x == 0)
        down_b = sum(1 for x in vec_b if x == 0)
        if down_a < 2 or down_b < 2:
            return SignalResult(
                plugin_name=self.name,
                category=self.category,
                score=0.0,
                explanation="Insufficient downtime variance (<2 outages) to avoid 100%-uptime FP",
                evidence={"down_a": down_a, "down_b": down_b},
            )

        tp_down = sum(1 for a, b in zip(vec_a, vec_b, strict=True) if a == 0 and b == 0)
        union_down = sum(1 for a, b in zip(vec_a, vec_b, strict=True) if a == 0 or b == 0)
        jaccard_down = tp_down / union_down if union_down > 0 else 0.0

        # Matthews correlation coefficient (Phi)
        tp = sum(1 for a, b in zip(vec_a, vec_b, strict=True) if a == 1 and b == 1)
        tn = tp_down
        fp = sum(1 for a, b in zip(vec_a, vec_b, strict=True) if a == 1 and b == 0)
        fn = sum(1 for a, b in zip(vec_a, vec_b, strict=True) if a == 0 and b == 1)
        denom = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
        phi = ((tp * tn) - (fp * fn)) / denom if denom > 0 else 0.0

        score = min(1.0, max(0.0, round(0.5 * jaccard_down + 0.5 * max(0.0, phi), 4)))
        return SignalResult(
            plugin_name=self.name,
            category=self.category,
            score=score,
            explanation=f"DowntimeJaccard={jaccard_down:.2f}, Phi={phi:.2f}",
            evidence={"jaccard_down": round(jaccard_down, 4), "phi": round(phi, 4)},
        )
