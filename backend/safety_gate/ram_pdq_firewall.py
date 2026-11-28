"""GhostPrint v2 — Gate 2 RAM-Only Meta PDQ Media Safety Firewall.

Non-negotiable rule: Zero bytes are written to disk prior to volatile RAM
256-bit PDQ perceptual hash verification against blocklist feeds.
"""

from __future__ import annotations

import hashlib
import io
import logging
import os
from dataclasses import dataclass
from typing import Iterable, Optional

logger = logging.getLogger(__name__)

try:
    import numpy as np
    import pdqhash
    from PIL import Image
except ImportError:  # pragma: no cover - optional heavy imaging deps in minimal test runners
    np = None  # type: ignore
    pdqhash = None  # type: ignore
    Image = None  # type: ignore

DEFAULT_HAMMING_THRESHOLD = 31


@dataclass(frozen=True)
class RamGateVerdict:
    disposition: str  # "PASSED_SEALED" | "DROPPED_IN_RAM"
    pdq_hash_hex: str
    min_hamming_distance: int
    bytes_written_disk: int
    reason: str


def hamming_distance_hex(hex_a: str, hex_b: str) -> int:
    """Compute exact bitwise Hamming distance between two 256-bit hex PDQ hashes."""
    int_a = int(hex_a.strip(), 16)
    int_b = int(hex_b.strip(), 16)
    return (int_a ^ int_b).bit_count()


def compute_pdq_hex_in_ram(media_bytes: bytes) -> str:
    """Compute 256-bit Meta PDQ hash strictly from an in-memory BytesIO stream."""
    stream = io.BytesIO(media_bytes)
    try:
        if pdqhash is not None and Image is not None and np is not None:
            with Image.open(stream) as img:
                rgb = np.asarray(img.convert("RGB"))
            hash_vec, _quality = pdqhash.compute(rgb)
            bits = "".join("1" if int(b) else "0" for b in hash_vec)
            return f"{int(bits, 2):064x}"

        env = os.environ.get("GHOSTPRINT_ENV", "production").strip()
        if env != "unit_test_no_media":
            raise RuntimeError(
                "FATAL: Native Meta PDQ library missing — refusing to ingest media without perceptual safety filter"
            )

        logger.warning(
            "========================================================================\n"
            "WARNING: GHOSTPRINT_ENV=unit_test_no_media — native pdqhash wheel missing.\n"
            "Falling back to SHA-256 digest. NEVER USE THIS MODE IN PRODUCTION.\n"
            "========================================================================"
        )
        return hashlib.sha256(stream.getvalue()).hexdigest()
    finally:
        stream.seek(0)
        stream.truncate(0)
        stream.close()


def inspect_media_in_ram(
    media_payload: bytearray,
    blocklist_hashes: Iterable[str],
    *,
    override_pdq_hex: Optional[str] = None,
    threshold: int = DEFAULT_HAMMING_THRESHOLD,
) -> RamGateVerdict:
    """Inspect a volatile RAM bytearray against Meta PDQ blocklist hashes.

    If min Hamming distance <= threshold, immediately zeroes the bytearray in place,
    writes 0 bytes to disk, and returns DROPPED_IN_RAM.
    """
    pdq_hex = override_pdq_hex.strip().lower() if override_pdq_hex else compute_pdq_hex_in_ram(bytes(media_payload))

    min_distance = 256
    for blocked in blocklist_hashes:
        dist = hamming_distance_hex(pdq_hex, blocked)
        if dist < min_distance:
            min_distance = dist

    if min_distance <= threshold:
        # Zero volatile RAM buffer in place — 0 bytes ever persisted to disk
        for idx in range(len(media_payload)):
            media_payload[idx] = 0
        return RamGateVerdict(
            disposition="DROPPED_IN_RAM",
            pdq_hash_hex=pdq_hex,
            min_hamming_distance=min_distance,
            bytes_written_disk=0,
            reason=(
                f"Blocked in volatile RAM: 256-bit PDQ Hamming distance {min_distance} "
                f"<= {threshold}. Buffer scrubbed; 0 bytes written to disk."
            ),
        )

    return RamGateVerdict(
        disposition="PASSED_SEALED",
        pdq_hash_hex=pdq_hex,
        min_hamming_distance=min_distance,
        bytes_written_disk=0,  # Raw media is never stored; only metadata/hashes are persisted
        reason=(
            f"Cleared volatile RAM PDQ gate (min Hamming distance {min_distance} > {threshold}). "
            "Safe for downstream PRNU/EXIF RAM workers."
        ),
    )
