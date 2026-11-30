"""End-to-end CLI tests for doctor, scan, track-actor, compare, crypto-trace, watch, export."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from ghostprint.api.server import app as api_app
from ghostprint.cli import app

runner = CliRunner()


def test_cli_doctor_passes_kill_switch_and_sqlite(tmp_path: Path) -> None:
    db_out = tmp_path / "doc.db"
    res = runner.invoke(app, ["doctor", "--db", str(db_out)])
    assert res.exit_code == 0, res.output
    assert "Clearnet Leak Kill-Switch" in res.output
    assert "SQLite Custody Ledger" in res.output


def test_cli_end_to_end_scan_track_compare_export(tmp_path: Path) -> None:
    db_out = tmp_path / "e2e.db"
    market_a = tmp_path / "market_a.html"
    market_b = tmp_path / "market_b.html"

    market_a.write_text(
        """
        <html><body>
        <h1>Vendor: ShadowVendor_EU</h1>
        <p>2026-11-20T10:00:00Z 2026-11-20T12:00:00Z 2026-11-20T14:00:00Z</p>
        <p>Fast EU tracked dispatch via PostNL double vacuum-sealed mylar. Encrypt with PGP.</p>
        <p>BTC: bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4</p>
        </body></html>
        """,
        encoding="utf-8",
    )
    market_b.write_text(
        """
        <html><body>
        <h1>Vendor: Sh4d0wV3nd0r_v2</h1>
        <p>2026-11-21T10:30:00Z 2026-11-21T12:30:00Z 2026-11-21T14:30:00Z</p>
        <p>Fast EU tracked dispatch via PostNL double vacuum-sealed mylar. Encrypt with PGP.</p>
        <p>BTC: bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4</p>
        </body></html>
        """,
        encoding="utf-8",
    )

    r1 = runner.invoke(
        app, ["scan", "marketA.onion", "--offline-file", str(market_a), "--db", str(db_out)]
    )
    r2 = runner.invoke(
        app, ["scan", "marketB.onion", "--offline-file", str(market_b), "--db", str(db_out)]
    )
    assert r1.exit_code == 0, r1.output
    assert r2.exit_code == 0, r2.output

    track_res = runner.invoke(app, ["track-actor", "ShadowVendor_EU", "--db", str(db_out)])
    assert track_res.exit_code == 0, track_res.output
    assert "Sh4d0wV3nd0r_v2" in track_res.output

    cid_a = f"CASE-{hashlib.sha256(b'marketA.onion').hexdigest()[:8].upper()}"
    cid_b = f"CASE-{hashlib.sha256(b'marketB.onion').hexdigest()[:8].upper()}"
    cmp_res = runner.invoke(app, ["compare", cid_a, cid_b, "--db", str(db_out)])
    assert cmp_res.exit_code == 0, cmp_res.output
    assert "Verdict:" in cmp_res.output

    # Extract case IDs via verify-custody + export
    verify_res = runner.invoke(app, ["verify-custody", "--db", str(db_out)])
    assert verify_res.exit_code == 0
    assert "VALID" in verify_res.output


def test_fastapi_local_endpoints(tmp_path: Path, monkeypatch: object) -> None:
    db_out = tmp_path / "api.db"
    monkeypatch.setenv("GHOSTPRINT_DB_PATH", str(db_out))  # type: ignore[attr-defined]
    client = TestClient(api_app)
    assert client.get("/api/v1/health").json()["status"] == "ok"
    assert client.get("/api/v1/cases").json()["cases"] == []
    assert client.get("/api/v1/custody/verify").json()["valid"] is True


def test_cli_crypto_trace_watch_and_export(tmp_path: Path) -> None:
    db_out = tmp_path / "trace.db"
    tx_file = tmp_path / "txs.json"
    tx_file.write_text(
        json.dumps(
            [
                {
                    "txid": "tx1",
                    "inputs": ["bc1q_start"],
                    "outputs": [
                        {"address": "1VendorPay", "amount_sat": 1_000_000},
                        {"address": "bc1q_chg1", "amount_sat": 8_943_210},
                    ],
                }
            ]
        ),
        encoding="utf-8",
    )
    tr_res = runner.invoke(
        app,
        ["crypto-trace", "bc1q_start", "--offline-txs", str(tx_file), "--db", str(db_out)],
    )
    assert tr_res.exit_code == 0, tr_res.output
    assert "bc1q_chg1" in tr_res.output

    leak_file = tmp_path / "leak.txt"
    onion = "c" * 56 + ".onion"
    leak_file.write_text(f"Mirror: http://{onion} @leak_ops", encoding="utf-8")
    w_res = runner.invoke(
        app, ["watch", str(leak_file), "--type", "ransomware", "--db", str(db_out)]
    )
    assert w_res.exit_code == 0, w_res.output

    stix_out = tmp_path / "out.json"
    pdf_out = tmp_path / "out.pdf"
    # Export the crypto trace case
    import hashlib

    cid = f"CRYPTO-{hashlib.sha256(b'bc1q_start').hexdigest()[:8].upper()}"
    ex_res = runner.invoke(
        app, ["export", cid, "--stix", str(stix_out), "--pdf", str(pdf_out), "--db", str(db_out)]
    )
    assert ex_res.exit_code == 0, ex_res.output
    assert stix_out.exists() and pdf_out.exists()


def test_cli_serve_refuses_non_loopback_host() -> None:
    res = runner.invoke(app, ["serve", "--host", "0.0.0.0"])
    assert res.exit_code == 2
