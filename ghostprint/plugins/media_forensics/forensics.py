"""PRNU Sensor DNA wrapper and RAM-only JPEG DQT + EXIF/XMP forensics."""

from __future__ import annotations

import hashlib
from typing import Any

from ghostprint.plugins.base import BaseAnalyzer, SignalCategory, SignalResult
from ghostprint.plugins.media_forensics.prnu import (
    PCE_MATCH_THRESHOLD,
    compute_pce,
    extract_wavelet_prnu_residual,
)

_SOFTWARE_MARKERS: tuple[bytes, ...] = (
    b"Adobe Photoshop",
    b"GIMP",
    b"ImageMagick",
    b"Lavf",
    b"Pillow",
)


def extract_jpeg_dqt_tables_in_ram(image_bytes: bytes) -> dict[int, list[int]]:
    """Parse JPEG 0xFFDB (DQT) markers strictly in RAM; returns {table_id: values}."""
    if len(image_bytes) < 4 or image_bytes[:2] != b"\xff\xd8":
        return {}

    tables: dict[int, list[int]] = {}
    idx = 2
    n = len(image_bytes)
    while idx + 3 < n:
        if image_bytes[idx] != 0xFF:
            idx += 1
            continue
        while idx < n and image_bytes[idx] == 0xFF:
            idx += 1
        if idx >= n:
            break
        marker = image_bytes[idx]
        idx += 1

        if marker in (0xD8, 0xD9) or (0xD0 <= marker <= 0xD7):
            continue
        if marker == 0xDA:  # Start of Scan — image entropy data follows
            break
        if idx + 2 > n:
            break
        seg_len = int.from_bytes(image_bytes[idx : idx + 2], "big")
        seg_start = idx + 2
        seg_end = idx + seg_len
        if seg_len < 2 or seg_end > n:
            break

        if marker == 0xDB:  # DQT
            pos = seg_start
            while pos < seg_end:
                pq_tq = image_bytes[pos]
                pos += 1
                precision = (pq_tq >> 4) & 0x0F
                table_id = pq_tq & 0x0F
                val_bytes = 64 * (2 if precision else 1)
                if pos + val_bytes > seg_end:
                    break
                if precision == 0:
                    vals = list(image_bytes[pos : pos + 64])
                else:
                    vals = [
                        int.from_bytes(image_bytes[pos + 2 * k : pos + 2 * k + 2], "big")
                        for k in range(64)
                    ]
                tables[table_id] = vals
                pos += val_bytes

        idx = seg_end
    return tables


def dqt_fingerprint(tables: dict[int, list[int]]) -> str:
    """Compute a deterministic SHA-256 fingerprint of extracted JPEG DQT tables."""
    if not tables:
        return ""
    canonical = ";".join(f"{tid}:{','.join(str(v) for v in tables[tid])}" for tid in sorted(tables))
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def detect_exif_xmp_anomalies_in_ram(image_bytes: bytes) -> dict[str, Any]:
    """Inspect JPEG APP1 EXIF/XMP headers and editing software markers in RAM."""
    is_jpeg = len(image_bytes) >= 2 and image_bytes[:2] == b"\xff\xd8"
    exif_present = b"Exif\x00\x00" in image_bytes[:65536]
    xmp_present = b"http://ns.adobe.com/xap/1.0/" in image_bytes[:65536]
    editors = [m.decode("ascii") for m in _SOFTWARE_MARKERS if m in image_bytes[:65536]]
    return {
        "is_jpeg": is_jpeg,
        "exif_present": exif_present,
        "xmp_present": xmp_present,
        "metadata_stripped": is_jpeg and not exif_present and not xmp_present,
        "editing_software_markers": editors,
    }


class PrnuSensorAnalyzer(BaseAnalyzer):
    """PRNU Wavelet Wiener sensor attribution analyzer (wrapping workers/prnu)."""

    name = "prnu_sensor_analyzer"
    category = SignalCategory.PRNU

    def analyze(self, subject_a: Any, subject_b: Any = None, **kwargs: Any) -> SignalResult:
        if not isinstance(subject_a, (bytes, bytearray)) or not isinstance(
            subject_b, (bytes, bytearray)
        ):
            raise TypeError("PrnuSensorAnalyzer requires two image byte buffers")

        res_a = extract_wavelet_prnu_residual(bytes(subject_a))
        res_b = extract_wavelet_prnu_residual(bytes(subject_b))
        pce = compute_pce(res_a, res_b)
        # Logistic calibration centered at PCE_MATCH_THRESHOLD (60.0)
        score = min(1.0, max(0.0, pce / (PCE_MATCH_THRESHOLD * 1.5)))
        if pce >= PCE_MATCH_THRESHOLD:
            score = max(score, 0.85)

        return SignalResult(
            plugin_name=self.name,
            category=self.category,
            score=round(score, 4),
            explanation=f"PRNU Wavelet db4 PCE={pce:.2f} (threshold={PCE_MATCH_THRESHOLD})",
            evidence={"pce": round(pce, 4), "threshold": PCE_MATCH_THRESHOLD},
        )


class JpegForensicsAnalyzer(BaseAnalyzer):
    """RAM-only JPEG DQT table & EXIF/XMP anomaly analyzer."""

    name = "jpeg_dqt_exif_analyzer"
    category = SignalCategory.PDQ_EXIF

    def analyze(self, subject_a: Any, subject_b: Any = None, **kwargs: Any) -> SignalResult:
        if not isinstance(subject_a, (bytes, bytearray)) or not isinstance(
            subject_b, (bytes, bytearray)
        ):
            raise TypeError("JpegForensicsAnalyzer requires two image byte buffers")

        bytes_a, bytes_b = bytes(subject_a), bytes(subject_b)
        dqt_a = extract_jpeg_dqt_tables_in_ram(bytes_a)
        dqt_b = extract_jpeg_dqt_tables_in_ram(bytes_b)
        fp_a, fp_b = dqt_fingerprint(dqt_a), dqt_fingerprint(dqt_b)
        anom_a = detect_exif_xmp_anomalies_in_ram(bytes_a)
        anom_b = detect_exif_xmp_anomalies_in_ram(bytes_b)

        score = 0.0
        reasons: list[str] = []
        if fp_a and fp_a == fp_b:
            score += 0.65
            reasons.append("identical_jpeg_dqt_tables")
        if anom_a["editing_software_markers"] and (
            anom_a["editing_software_markers"] == anom_b["editing_software_markers"]
        ):
            score += 0.25
            reasons.append("shared_editing_software_marker")
        if anom_a["metadata_stripped"] and anom_b["metadata_stripped"]:
            score += 0.10
            reasons.append("both_metadata_stripped")

        return SignalResult(
            plugin_name=self.name,
            category=self.category,
            score=min(1.0, round(score, 4)),
            explanation="JPEG DQT/EXIF: " + (", ".join(reasons) if reasons else "no match"),
            evidence={
                "dqt_fp_a": fp_a,
                "dqt_fp_b": fp_b,
                "anomalies_a": anom_a,
                "anomalies_b": anom_b,
                "reasons": reasons,
            },
        )
