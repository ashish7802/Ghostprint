"""Unit tests for PRNU wrapper and RAM-only JPEG DQT/EXIF forensics."""

from __future__ import annotations

import io

from PIL import Image

from ghostprint.plugins.media_forensics.forensics import (
    JpegForensicsAnalyzer,
    detect_exif_xmp_anomalies_in_ram,
    extract_jpeg_dqt_tables_in_ram,
)


def _make_jpeg_bytes(quality: int, color: tuple[int, int, int]) -> bytes:
    buf = io.BytesIO()
    img = Image.new("RGB", (64, 64), color=color)
    img.save(buf, format="JPEG", quality=quality)
    return buf.getvalue()


def test_extract_jpeg_dqt_tables_and_anomalies_in_ram() -> None:
    jpg_q85_a = _make_jpeg_bytes(85, (120, 40, 200))
    jpg_q85_b = _make_jpeg_bytes(85, (10, 200, 30))
    jpg_q50 = _make_jpeg_bytes(50, (120, 40, 200))

    dqt_a = extract_jpeg_dqt_tables_in_ram(jpg_q85_a)
    dqt_b = extract_jpeg_dqt_tables_in_ram(jpg_q85_b)
    dqt_50 = extract_jpeg_dqt_tables_in_ram(jpg_q50)

    assert len(dqt_a) >= 1
    assert dqt_a == dqt_b
    assert dqt_a != dqt_50

    anom = detect_exif_xmp_anomalies_in_ram(jpg_q85_a)
    assert anom["is_jpeg"] is True
    assert anom["metadata_stripped"] is True

    analyzer = JpegForensicsAnalyzer()
    same_q = analyzer.analyze(jpg_q85_a, jpg_q85_b)
    diff_q = analyzer.analyze(jpg_q85_a, jpg_q50)
    assert same_q.score > diff_q.score
    assert "identical_jpeg_dqt_tables" in same_q.evidence["reasons"]
