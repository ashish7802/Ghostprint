"""Phase 1 tests: Hardened RAM-Only PDQ safety gate and hash-only audit log."""

from __future__ import annotations

import json
import os
from pathlib import Path

from backend.safety_gate.ram_pdq_firewall import (
    inspect_media_in_ram,
    zero_bytearray_in_place,
)


def test_zero_bytearray_in_place_scrubs_all_bytes() -> None:
    buf = bytearray(b"sensitive_media_payload_1234567890")
    zero_bytearray_in_place(buf)
    assert all(b == 0 for b in buf)


def test_ram_pdq_blocklist_hit_writes_zero_media_and_logs_hash_only(tmp_path: Path) -> None:
    os.environ["GHOSTPRINT_ENV"] = "unit_test_no_media"
    audit_path = tmp_path / "ram_gate_audit.jsonl"
    secret_bytes = bytearray(b"BLOCKLISTED_SAMPLE_IMAGE_BYTES_XYZ")
    blocked_pdq = "f" * 64

    verdict = inspect_media_in_ram(
        secret_bytes,
        blocklist_hashes=[blocked_pdq],
        override_pdq_hex=blocked_pdq,
        audit_log_path=audit_path,
    )

    assert verdict.disposition == "DROPPED_IN_RAM"
    assert verdict.bytes_written_disk == 0
    assert all(b == 0 for b in secret_bytes)

    lines = audit_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["disposition"] == "DROPPED_IN_RAM"
    assert record["pdq_hash_hex"] == blocked_pdq
    assert record["bytes_written_disk"] == 0
    assert "BLOCKLISTED_SAMPLE" not in lines[0]
