"""GhostPrint v3 — 1-Command Typer + Rich CLI."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from ghostprint.core.export.dossier import export_signed_pdf_dossier, export_stix21_json
from ghostprint.core.fusion.bayesian import compute_llr_fusion
from ghostprint.network.tor_client import TorConfig
from ghostprint.plugins.base import SignalCategory, SignalResult
from ghostprint.plugins.collectors.iocs import extract_iocs, ingest_iocs_to_store
from ghostprint.plugins.onion_opsec.scanner import OnionOpsecCollector
from ghostprint.storage.sqlite_store import LocalForensicStore

app = typer.Typer(
    name="ghostprint",
    help="GhostPrint v3 — Passive OSINT & Multi-Modal Forensic Attribution Engine",
    no_args_is_help=True,
)
console = Console()


@app.command()
def scan(  # noqa: PLR0917
    target: Annotated[str, typer.Argument(help="Target .onion host, URL, or alias identifier")],
    tor_only: Annotated[
        bool, typer.Option("--tor-only/--no-tor-only", help="Enforce Tor SOCKS5")
    ] = True,
    correlate: Annotated[bool, typer.Option("--correlate", help="Run Bayesian LLR fusion")] = False,
    export_stix: Annotated[
        Path | None, typer.Option("--export-stix", help="Write STIX 2.1 JSON")
    ] = None,
    export_pdf: Annotated[
        Path | None, typer.Option("--export-pdf", help="Write Ed25519 PDF dossier")
    ] = None,
    offline_file: Annotated[
        Path | None,
        typer.Option("--offline-file", help="Offline HTML/text dump instead of live Tor fetch"),
    ] = None,
    db_path: Annotated[Path, typer.Option("--db", help="SQLite store path")] = Path(
        "data/ghostprint_v3.db"
    ),
) -> None:
    """Passively scan a target over Tor (or offline file), extract IOCs, and optionally export."""
    store = LocalForensicStore(db_path)
    case_id = f"CASE-{hashlib.sha256(target.encode()).hexdigest()[:8].upper()}"
    try:
        store.create_case(case_id, f"Passive Scan: {target}", target)
        store.add_node(case_id, "target_root", target, "Target")

        raw_text = ""
        indicators: list[str] = []
        signals: list[SignalResult] = []

        if offline_file is not None:
            raw_text = offline_file.read_text(encoding="utf-8", errors="replace")
            iocs = extract_iocs(raw_text)
            added = ingest_iocs_to_store(store, case_id, "target_root", iocs)
            indicators.extend(iocs.onion_urls)
            indicators.extend(iocs.btc_addresses)
            indicators.extend(iocs.eth_addresses)
            indicators.extend(iocs.xmr_addresses)
            store.append_custody_event(
                case_id,
                "OFFLINE_INGEST",
                hashlib.sha256(raw_text.encode("utf-8")).hexdigest(),
                {"target": target, "iocs_added": added},
            )
            signals.append(
                SignalResult(
                    "ioc_extractor",
                    SignalCategory.ONION_OPSEC,
                    score=min(1.0, 0.20 * max(1, added)) if added else 0.10,
                    explanation=f"Extracted {added} IOC(s) from offline dump",
                )
            )
        else:
            collector = OnionOpsecCollector(TorConfig(tor_only=tor_only))
            artifacts = collector.collect(target)
            for art in artifacts:
                store.append_custody_event(
                    case_id,
                    "TOR_PASSIVE_COLLECT",
                    art.sha256 or hashlib.sha256(target.encode()).hexdigest(),
                    art.payload,
                )
                if art.payload.get("status_leaks"):
                    signals.append(
                        SignalResult(
                            "onion_opsec_collector",
                            SignalCategory.ONION_OPSEC,
                            score=0.65,
                            explanation=f"Status leak: {art.payload['status_leaks']}",
                        )
                    )

        verdict = compute_llr_fusion(signals) if correlate or signals else compute_llr_fusion([])

        table = Table(title=f"GhostPrint v3 Scan — {case_id}")
        table.add_column("Field", style="cyan")
        table.add_column("Value", style="white")
        table.add_row("Target", target)
        table.add_row("Tor-Only Kill-Switch", str(tor_only))
        table.add_row(
            "Bayesian Posterior", f"{verdict.posterior_pct:.2f}% ({verdict.verdict_label})"
        )
        table.add_row("Indicators Extracted", str(len(indicators)))
        console.print(table)

        if export_stix is not None:
            export_stix.parent.mkdir(parents=True, exist_ok=True)
            export_stix.write_text(
                export_stix21_json(case_id, target, verdict, indicators),
                encoding="utf-8",
            )
            console.print(f"[green]STIX 2.1 bundle written to {export_stix}[/green]")

        if export_pdf is not None:
            dossier = export_signed_pdf_dossier(case_id, target, verdict, signals)
            export_pdf.parent.mkdir(parents=True, exist_ok=True)
            export_pdf.write_bytes(dossier.pdf_bytes)
            sig_path = export_pdf.with_suffix(".sig.json")
            sig_path.write_text(
                f'{{"pdf_sha256": "{dossier.pdf_sha256}", '
                f'"signature_b64": "{dossier.signature_b64}"}}',
                encoding="utf-8",
            )
            console.print(f"[green]Signed PDF dossier written to {export_pdf}[/green]")
    finally:
        store.close()


@app.command("verify-custody")
def verify_custody(
    db_path: Annotated[Path, typer.Option("--db", help="SQLite store path")] = Path(
        "data/ghostprint_v3.db"
    ),
) -> None:
    """Verify the SHA-256 hash chain in the append-only custody_ledger."""
    store = LocalForensicStore(db_path)
    try:
        valid, count = store.verify_custody_chain()
        if valid:
            console.print(f"[green]Custody chain VALID ({count} records verified)[/green]")
        else:
            console.print(f"[red]Custody chain TAMPERED at record id={count}[/red]")
            raise typer.Exit(code=1)
    finally:
        store.close()


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind address (strictly 127.0.0.1)"),
    port: int = typer.Option(8000, "--port", help="HTTP port"),
) -> None:
    """Start the lightweight GhostPrint v3 local dashboard API (127.0.0.1 only)."""
    if host not in ("127.0.0.1", "::1", "localhost"):
        console.print("[red]Refusing to bind dashboard API to non-loopback address.[/red]")
        raise typer.Exit(code=2)
    import uvicorn

    uvicorn.run("ghostprint.api.server:app", host=host, port=port, reload=False)


if __name__ == "__main__":
    app()
