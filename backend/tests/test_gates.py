"""GhostPrint v2 — Python Gate 2 & Gate 4 Verification Unit Tests."""

from __future__ import annotations

import logging
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forensics.bayesian_fusion import SIGNAL_WEIGHTS, compute_bayesian_fusion
from safety_gate import ram_pdq_firewall
from safety_gate.ram_pdq_firewall import inspect_media_in_ram


class TestGhostPrintPythonGates(unittest.TestCase):
    def test_signal_weights_sum_to_one(self) -> None:
        self.assertAlmostEqual(sum(SIGNAL_WEIGHTS.values()), 1.0, places=6)

    def test_single_signal_bayesian_cap_enforced(self) -> None:
        scores = {
            "crypto": 0.99,
            "stylometry": 0.05,
            "prnu": 0.0,
            "pdqExif": 0.0,
            "gnn": 0.0,
            "circadian": 0.0,
            "logistics": 0.0,
            "opsec": 0.0,
        }
        out = compute_bayesian_fusion(scores)
        self.assertEqual(out.corroboration_status, "SINGLE_SIGNAL_CAPPED")
        self.assertLessEqual(out.bayesian_posterior, 48.0)

    def test_multi_category_attribution_high_posterior(self) -> None:
        scores = {
            "crypto": 0.93,
            "stylometry": 0.86,
            "prnu": 0.94,
            "pdqExif": 0.78,
            "gnn": 0.89,
            "circadian": 0.81,
            "logistics": 0.85,
            "opsec": 0.92,
        }
        out = compute_bayesian_fusion(scores)
        self.assertEqual(out.corroboration_status, "HIGH_CORROBORATED")
        self.assertGreater(out.bayesian_posterior, 90.0)

    def test_ram_pdq_firewall_drops_blocklist_hit_with_zero_disk_writes(self) -> None:
        blocked_hash = "deadbeef" * 8
        buf = bytearray(b"synthetic-blocked-media-test-payload")
        with tempfile.TemporaryDirectory() as tmpdir:
            before_files = set(os.listdir(tmpdir))
            verdict = inspect_media_in_ram(buf, [blocked_hash], override_pdq_hex=blocked_hash)
            after_files = set(os.listdir(tmpdir))

            self.assertEqual(verdict.disposition, "DROPPED_IN_RAM")
            self.assertEqual(verdict.bytes_written_disk, 0)
            self.assertEqual(before_files, after_files)
            # Confirm volatile buffer was scrubbed to 0x00 in place
            self.assertTrue(all(b == 0 for b in buf))
            self.assertEqual(len(list(Path(tmpdir).iterdir())), 0)

    def test_ram_pdq_firewall_passes_clean_media(self) -> None:
        blocked_hash = "00000000" * 8
        clean_hash = "ffffffff" * 8
        buf = bytearray(b"clean-osint-catalog-image-bytes")
        verdict = inspect_media_in_ram(buf, [blocked_hash], override_pdq_hex=clean_hash)
        self.assertEqual(verdict.disposition, "PASSED_SEALED")
        self.assertGreater(verdict.min_hamming_distance, 31)

    def test_ram_pdq_firewall_fails_closed_when_pdqhash_missing_in_production(self) -> None:
        buf = bytearray(b"synthetic-image-bytes-no-pdqhash")
        with tempfile.TemporaryDirectory() as tmpdir:
            with (
                patch.object(ram_pdq_firewall, "pdqhash", None),
                patch.dict(os.environ, {"GHOSTPRINT_ENV": "production"}, clear=False),
            ):
                with self.assertRaises(RuntimeError) as ctx:
                    inspect_media_in_ram(buf, ["00000000" * 8])
                self.assertIn("FATAL: Native Meta PDQ library missing", str(ctx.exception))
            self.assertEqual(len(list(Path(tmpdir).iterdir())), 0)

    def test_ram_pdq_firewall_allows_sha256_fallback_only_in_unit_test_no_media(self) -> None:
        buf = bytearray(b"synthetic-image-bytes-unit-test")
        with (
            patch.object(ram_pdq_firewall, "pdqhash", None),
            patch.dict(os.environ, {"GHOSTPRINT_ENV": "unit_test_no_media"}, clear=False),
        ):
            with self.assertLogs(ram_pdq_firewall.logger, level=logging.WARNING) as logs:
                verdict = inspect_media_in_ram(buf, ["00000000" * 8])
            self.assertEqual(verdict.disposition, "PASSED_SEALED")
            self.assertEqual(verdict.bytes_written_disk, 0)
            self.assertEqual(len(verdict.pdq_hash_hex), 64)
            self.assertTrue(any("unit_test_no_media" in msg for msg in logs.output))


if __name__ == "__main__":
    unittest.main()
