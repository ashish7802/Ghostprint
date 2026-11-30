"""Unified plugin interfaces for GhostPrint v3 collectors and forensic analyzers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any


class SignalCategory(StrEnum):
    """Canonical 8-signal forensic categories."""

    CRYPTO = "crypto"
    STYLOMETRY = "stylometry"
    PRNU = "prnu"
    PDQ_EXIF = "pdq_exif"
    GRAPH_PATH = "graph_path"
    CIRCADIAN = "circadian"
    PGP_OPSEC = "pgp_opsec"
    ONION_OPSEC = "onion_opsec"


@dataclass(frozen=True)
class EvidenceArtifact:
    """Normalized passive artifact ingested by a collector."""

    artifact_id: str
    source_type: str
    source_uri: str
    collected_utc: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    payload: dict[str, Any] = field(default_factory=dict)
    sha256: str = ""


@dataclass(frozen=True)
class SignalResult:
    """Auditable forensic score produced by a BaseAnalyzer."""

    plugin_name: str
    category: SignalCategory
    score: float  # [0.0, 1.0]
    weight_multiplier: float = 1.0  # e.g., downgraded if LLM-rewritten
    confidence: float = 1.0
    explanation: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not 0.0 <= self.score <= 1.0:
            raise ValueError(f"Signal score must be in [0.0, 1.0], got {self.score}")
        if not 0.0 <= self.weight_multiplier <= 1.0:
            raise ValueError(
                f"weight_multiplier must be in [0.0, 1.0], got {self.weight_multiplier}"
            )


class BaseCollector(ABC):
    """Abstract base class for passive OSINT collectors."""

    name: str = "base_collector"

    @abstractmethod
    def collect(self, target: str, **kwargs: Any) -> list[EvidenceArtifact]:
        """Passively collect artifacts for a target without active exploitation."""


class BaseAnalyzer(ABC):
    """Abstract base class for deterministic, auditable forensic analyzers."""

    name: str = "base_analyzer"
    category: SignalCategory

    @abstractmethod
    def analyze(self, subject_a: Any, subject_b: Any = None, **kwargs: Any) -> SignalResult:
        """Analyze artifacts and return a mathematically auditable SignalResult."""
