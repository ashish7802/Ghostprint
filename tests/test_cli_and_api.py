"""Unit tests for Typer CLI and 127.0.0.1 FastAPI endpoints."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from ghostprint.cli import app

runner = CliRunner()


def test_cli_offline_scan_correlate_export_stix_and_pdf(tmp_path: Path) -> None:
    dump = tmp_path / "leak.txt"
    onion = "c" * 56 + ".onion"
    dump.write_text(
        f"Mirror at http://{onion} send BTC to bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        encoding="utf-8",
    )
    stix_out = tmp_path / "report.json"
    pdf_out = tmp_path / "dossier.pdf"
    db_out = tmp_path / "test.db"

    res = runner.invoke(
        app,
        [
            "scan",
            onion,
            "--tor-only",
            "--correlate",
            "--offline-file",
            str(dump),
            "--export-stix",
            str(stix_out),
            "--export-pdf",
            str(pdf_out),
            "--db",
            str(db_out),
        ],
    )
    assert res.exit_code == 0, res.output
    assert stix_out.exists()
    assert pdf_out.exists()
    bundle = json.loads(stix_out.read_text(encoding="utf-8"))
    assert bundle["type"] == "bundle"

    verify_res = runner.invoke(app, ["verify-custody", "--db", str(db_out)])
    assert verify_res.exit_code == 0
    assert "VALID" in verify_res.output


def test_cli_serve_refuses_non_loopback_host() -> None:
    res = runner.invoke(app, ["serve", "--host", "0.0.0.0"])
    assert res.exit_code == 2
