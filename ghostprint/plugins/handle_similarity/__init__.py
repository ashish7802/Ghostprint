"""Cross-platform handle similarity plugin (RFC-001)."""

from ghostprint.plugins.handle_similarity.analyzer import (
    HandleSimilarityAnalyzer,
    normalize_handle,
)

__all__ = ["HandleSimilarityAnalyzer", "normalize_handle"]
