"""GhostPrint v2 — Gate 2 RAM-Only Meta PDQ Media Safety Firewall.

Non-negotiable rule: Zero bytes are written to disk prior to volatile RAM
256-bit PDQ perceptual hash verification against blocklist feeds.
"""

from __future__ import annotations

import hashlib
import io
import json
import logging
import os
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

np: Any = None
pdqhash: Any = None
Image: Any = None
try:
    import numpy as _np
    import pdqhash as _pdqhash
    from PIL import Image as _Image

    np = _np
    pdqhash = _pdqhash
    Image = _Image
except ImportError:  # pragma: no cover - optional heavy imaging deps in minimal test runners
    pass

DEFAULT_HAMMING_THRESHOLD = 31


@dataclass(frozen=True)
class RamGateVerdict:
    disposition: str  # "PASSED_SEALED" | "DROPPED_IN_RAM"
    pdq_hash_hex: str
    min_hamming_distance: int
    bytes_written_disk: int
    reason: str
    payload_sha256: str = ""
    timestamp_utc: str = ""


def _scrub_bytes_io(stream: io.BytesIO) -> None:
    """Overwrite an in-memory BytesIO buffer with 0x00 before truncating and closing."""
    size = stream.getbuffer().nbytes
    if size > 0:
        stream.seek(0)
        stream.write(b"\x00" * size)
    stream.seek(0)
    stream.truncate(0)
    stream.close()


def zero_bytearray_in_place(buf: bytearray) -> None:
    """Explicitly overwrite every byte in a mutable bytearray with 0x00."""
    n = len(buf)
    if n > 0:
        buf[:] = b"\x00" * n


def append_hash_only_audit_log(
    log_path: Path,
    verdict: RamGateVerdict,
) -> None:
    """Append a hash-only audit record (zero raw media bytes) to an append-only JSONL file."""
    record = {
        "timestamp_utc": verdict.timestamp_utc or datetime.now(UTC).isoformat(),
        "disposition": verdict.disposition,
        "pdq_hash_hex": verdict.pdq_hash_hex,
        "payload_sha256": verdict.payload_sha256,
        "min_hamming_distance": verdict.min_hamming_distance,
        "bytes_written_disk": 0,
    }
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True) + "\n")


def hamming_distance_hex(hex_a: str, hex_b: str) -> int:
    """Compute exact bitwise Hamming distance between two 256-bit hex PDQ hashes."""
    int_a = int(hex_a.strip(), 16)
    int_b = int(hex_b.strip(), 16)
    return (int_a ^ int_b).bit_count()


def compute_pdq_hex_in_ram(media_bytes: bytes | bytearray | memoryview) -> str:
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
                "FATAL: Native Meta PDQ library missing — refusing to ingest media "
                "without perceptual safety filter"
            )

        logger.warning(
            "========================================================================\n"
            "WARNING: GHOSTPRINT_ENV=unit_test_no_media — native pdqhash wheel missing.\n"
            "Falling back to SHA-256 digest. NEVER USE THIS MODE IN PRODUCTION.\n"
            "========================================================================"
        )
        return hashlib.sha256(stream.getbuffer()).hexdigest()
    finally:
        _scrub_bytes_io(stream)


def inspect_media_in_ram(
    media_payload: bytearray,
    blocklist_hashes: Iterable[str],
    *,
    override_pdq_hex: str | None = None,
    threshold: int = DEFAULT_HAMMING_THRESHOLD,
    audit_log_path: Path | None = None,
    audit_callback: Callable[[RamGateVerdict], None] | None = None,
) -> RamGateVerdict:
    """Inspect a volatile RAM bytearray against Meta PDQ blocklist hashes.

    If min Hamming distance <= threshold, immediately zeroes the bytearray in place,
    writes 0 bytes to disk, and returns DROPPED_IN_RAM.
    """
    payload_sha256 = hashlib.sha256(memoryview(media_payload)).hexdigest()
    now_utc = datetime.now(UTC).isoformat()
    pdq_hex = (
        override_pdq_hex.strip().lower()
        if override_pdq_hex
        else compute_pdq_hex_in_ram(memoryview(media_payload))
    )

    min_distance = 256
    for blocked in blocklist_hashes:
        dist = hamming_distance_hex(pdq_hex, blocked)
        min_distance = min(min_distance, dist)

    if min_distance <= threshold:
        # Zero volatile RAM buffer in place — 0 bytes ever persisted to disk
        zero_bytearray_in_place(media_payload)
        verdict = RamGateVerdict(
            disposition="DROPPED_IN_RAM",
            pdq_hash_hex=pdq_hex,
            min_hamming_distance=min_distance,
            bytes_written_disk=0,
            reason=(
                f"Blocked in volatile RAM: 256-bit PDQ Hamming distance {min_distance} "
                f"<= {threshold}. Buffer scrubbed; 0 bytes written to disk."
            ),
            payload_sha256=payload_sha256,
            timestamp_utc=now_utc,
        )
    else:
        verdict = RamGateVerdict(
            disposition="PASSED_SEALED",
            pdq_hash_hex=pdq_hex,
            min_hamming_distance=min_distance,
            bytes_written_disk=0,  # Raw media is never stored; only metadata/hashes are persisted
            reason=(
                f"Cleared volatile RAM PDQ gate (min Hamming distance {min_distance} > "
                f"{threshold}). Safe for downstream PRNU/EXIF RAM workers."
            ),
            payload_sha256=payload_sha256,
            timestamp_utc=now_utc,
        )

    if audit_log_path is not None:
        append_hash_only_audit_log(audit_log_path, verdict)
    if audit_callback is not None:
        audit_callback(verdict)
    return verdict
