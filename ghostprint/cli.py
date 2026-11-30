"""GhostPrint v3 — Full Operational Investigator CLI (Typer + Rich)."""

from __future__ import annotations

import hashlib
import json
import re
import socket
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urljoin

import typer
from rich.console import Console
from rich.table import Table

from ghostprint.core.correlator import compare_case_profiles
from ghostprint.core.export.dossier import export_signed_pdf_dossier, export_stix21_json
from ghostprint.core.fusion.bayesian import compute_llr_fusion
from ghostprint.network.tor_client import (
    ClearnetLeakBlockedError,
    TorConfig,
    TorHttpClient,
    TorKillSwitch,
    check_tor_socks5,
    rotate_circuit,
)
from ghostprint.plugins.base import SignalCategory, SignalResult
from ghostprint.plugins.collectors.iocs import extract_iocs, ingest_iocs_to_store
from ghostprint.plugins.collectors.watchers import (
    PasteCollector,
    RansomwareLeakCollector,
    TelegramChannelCollector,
)
from ghostprint.plugins.crypto_tracer.tracer import (
    UtxoOutput,
    UtxoTransaction,
    cluster_common_input_ownership,
    detect_change_output,
    trace_peel_chain,
)
from ghostprint.plugins.market_profiler.profiler import (
    MarketProfilerCollector,
    parse_market_listing_html,
)
from ghostprint.plugins.onion_opsec.scanner import OnionOpsecCollector
from ghostprint.storage.sqlite_store import LocalForensicStore

app = typer.Typer(
    name="ghostprint",
    help="GhostPrint v3 — Passive OSINT & Multi-Modal Darknet Attribution Engine",
    no_args_is_help=True,
)
console = Console()
_LINK_RE = re.compile(r'href=["\']([^"\']+)["\']', re.IGNORECASE)


def _persist_profile_and_iocs(  # noqa: PLR0917
    store: LocalForensicStore,
    case_id: str,
    target: str,
    title: str,
    profile_payload: dict[str, Any],
    raw_text: str,
) -> int:
    alias = str(profile_payload.get("vendor_handle") or target)
    store.create_case(case_id, title, alias, metadata=profile_payload)
    store.update_case_metadata(case_id, profile_payload)
    root_id = f"{case_id}:root"
    store.add_node(case_id, root_id, alias, "Alias", {"target": target})
    iocs = extract_iocs(raw_text)
    added = ingest_iocs_to_store(store, case_id, root_id, iocs)
    store.append_custody_event(
        case_id,
        "PASSIVE_INGEST",
        hashlib.sha256(raw_text.encode("utf-8", errors="replace")).hexdigest(),
        {"target": target, "alias": alias, "iocs_added": added},
    )
    return added


@app.command()
def doctor(
    tor_port: Annotated[int, typer.Option("--tor-port", help="Tor SOCKS5 port")] = 9050,
    control_port: Annotated[int, typer.Option("--control-port", help="Tor ControlPort")] = 9051,
    rotate: Annotated[bool, typer.Option("--rotate", help="Test SIGNAL NEWNYM")] = False,
    db_path: Annotated[Path, typer.Option("--db", help="SQLite store path")] = Path(
        "data/ghostprint_v3.db"
    ),
) -> None:
    """Verify Tor SOCKS5, ControlPort, SQLite custody integrity, and zero-leak kill-switch."""
    cfg = TorConfig(socks_port=tor_port, control_port=control_port, tor_only=True)
    socks_ok, socks_msg = check_tor_socks5(cfg)

    ctrl_msg = "Skipped (pass --rotate to test NEWNYM)"
    if rotate:
        _, ctrl_msg = rotate_circuit(cfg)

    leak_blocked = False
    try:
        with TorKillSwitch(allowed_loopback_ports=cfg.allowed_ports()):
            socket.getaddrinfo("example.com", 80)
    except ClearnetLeakBlockedError:
        leak_blocked = True

    store = LocalForensicStore(db_path)
    try:
        integrity_row = store.conn.execute("PRAGMA integrity_check").fetchone()
        sqlite_ok = integrity_row is not None and str(integrity_row[0]).lower() == "ok"
        chain_ok, chain_count = store.verify_custody_chain()
    finally:
        store.close()

    table = Table(title="GhostPrint v3 System Doctor")
    table.add_column("Check", style="cyan")
    table.add_column("Status", style="bold")
    table.add_column("Details", style="white")
    table.add_row(
        "Tor SOCKS5 Egress",
        "[green]PASS[/green]" if socks_ok else "[yellow]WARN[/yellow]",
        socks_msg,
    )
    table.add_row("Tor ControlPort", "[cyan]INFO[/cyan]", ctrl_msg)
    table.add_row(
        "Clearnet Leak Kill-Switch",
        "[green]PASS[/green]" if leak_blocked else "[red]FAIL[/red]",
        "Clearnet DNS/socket blocked" if leak_blocked else "Clearnet NOT blocked!",
    )
    table.add_row(
        "SQLite Custody Ledger",
        "[green]PASS[/green]" if (sqlite_ok and chain_ok) else "[red]FAIL[/red]",
        f"integrity={sqlite_ok}, hash_chain={chain_ok} ({chain_count} records)",
    )
    console.print(table)
    if not leak_blocked or not sqlite_ok or not chain_ok:
        raise typer.Exit(code=1)


@app.command()
def scan(  # noqa: PLR0917
    target: Annotated[str, typer.Argument(help="Target .onion host, URL, or alias")],
    tor_only: Annotated[
        bool, typer.Option("--tor-only/--no-tor-only", help="Enforce Tor SOCKS5")
    ] = True,
    depth: Annotated[int, typer.Option("--depth", help="Passive crawl depth (1..3)")] = 1,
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
    """Passively scan a .onion market/vendor page or offline dump and extract all signals."""
    store = LocalForensicStore(db_path)
    case_id = f"CASE-{hashlib.sha256(target.encode()).hexdigest()[:8].upper()}"
    cfg = TorConfig(tor_only=tor_only, rate_limit_seconds=0.5)
    try:
        signals: list[SignalResult] = []
        indicators: list[str] = []
        profile_payload: dict[str, Any] = {}
        raw_text = ""

        if offline_file is not None:
            raw_html = offline_file.read_text(encoding="utf-8", errors="replace")
            raw_text = raw_html
            profile = parse_market_listing_html(raw_html)
            profile_payload = {
                "vendor_handle": profile.vendor_handle,
                "buyer_handles": list(profile.buyer_handles),
                "shipping_corridors": list(profile.shipping_corridors),
                "btc_addresses": list(profile.btc_addresses),
                "eth_addresses": list(profile.eth_addresses),
                "xmr_addresses": list(profile.xmr_addresses),
                "pgp_fingerprints": list(profile.pgp_fingerprints),
                "pgp_blocks": list(profile.pgp_blocks),
                "timestamps_utc": list(profile.timestamps_utc),
                "clean_text": profile.clean_text,
                "media_hashes": list(profile.media_hashes),
            }
        else:
            base_url = target if target.startswith(("http://", "https://")) else f"http://{target}"
            opsec_arts = OnionOpsecCollector(cfg).collect(base_url)
            opsec_payload = opsec_arts[0].payload if opsec_arts else {}
            if opsec_payload.get("status_leaks"):
                signals.append(
                    SignalResult(
                        "onion_opsec_collector",
                        SignalCategory.ONION_OPSEC,
                        score=0.65,
                        explanation=f"Status leak: {opsec_payload['status_leaks']}",
                    )
                )

            media_buffers: list[bytearray] = []
            with TorHttpClient(cfg) as client:
                visited: set[str] = set()
                queue: list[tuple[str, int]] = [(base_url, 1)]
                combined_html: list[str] = []
                img_urls: list[str] = []
                while queue:
                    url, cur_depth = queue.pop(0)
                    if url in visited or cur_depth > max(1, min(depth, 3)):
                        continue
                    visited.add(url)
                    page_html = client.get(url).text
                    combined_html.append(page_html)
                    for img_src in re.findall(
                        r'<img[^>]+src=["\']([^"\']+)["\']', page_html, flags=re.IGNORECASE
                    )[:5]:
                        img_urls.append(urljoin(url, img_src))
                    if cur_depth < depth:
                        for href in _LINK_RE.findall(page_html)[:10]:
                            nxt = urljoin(url, href)
                            if nxt not in visited:
                                queue.append((nxt, cur_depth + 1))

                for img_url in img_urls[:5]:
                    img_resp = client.get(img_url)
                    if img_resp.status_code == 200 and img_resp.content:
                        media_buffers.append(bytearray(img_resp.content))

            raw_text = "\n".join(combined_html)
            mkt_arts = MarketProfilerCollector(cfg).collect(
                base_url, raw_html=raw_text, media_buffers=media_buffers
            )
            profile_payload = mkt_arts[0].payload if mkt_arts else {}
            profile_payload["onion_snapshot"] = opsec_payload

        added = _persist_profile_and_iocs(
            store, case_id, target, f"Passive Scan: {target}", profile_payload, raw_text
        )
        indicators.extend(profile_payload.get("btc_addresses", []))
        indicators.extend(profile_payload.get("eth_addresses", []))
        indicators.extend(profile_payload.get("xmr_addresses", []))
        if added > 0:
            signals.append(
                SignalResult(
                    "market_profiler",
                    SignalCategory.PGP_OPSEC,
                    score=min(1.0, 0.25 * added),
                    explanation=f"Extracted {added} IOC(s) & profile attributes",
                )
            )

        verdict = compute_llr_fusion(signals) if (correlate or signals) else compute_llr_fusion([])
        table = Table(title=f"GhostPrint v3 Scan — {case_id}")
        table.add_column("Field", style="cyan")
        table.add_column("Value", style="white")
        table.add_row("Case ID", case_id)
        table.add_row("Vendor Handle", str(profile_payload.get("vendor_handle") or "—"))
        table.add_row("Buyer Handles", str(len(profile_payload.get("buyer_handles", []))))
        table.add_row("PGP Fingerprints", str(len(profile_payload.get("pgp_fingerprints", []))))
        table.add_row("Crypto Wallets", str(len(indicators)))
        table.add_row(
            "Bayesian Posterior", f"{verdict.posterior_pct:.2f}% ({verdict.verdict_label})"
        )
        console.print(table)

        if export_stix is not None:
            export_stix.parent.mkdir(parents=True, exist_ok=True)
            export_stix.write_text(
                export_stix21_json(case_id, target, verdict, indicators), encoding="utf-8"
            )
            console.print(f"[green]STIX 2.1 bundle written to {export_stix}[/green]")
        if export_pdf is not None:
            dossier = export_signed_pdf_dossier(case_id, target, verdict, signals)
            export_pdf.parent.mkdir(parents=True, exist_ok=True)
            export_pdf.write_bytes(dossier.pdf_bytes)
            console.print(f"[green]Signed PDF dossier written to {export_pdf}[/green]")
    finally:
        store.close()


@app.command("track-actor")
def track_actor(
    query: Annotated[str, typer.Argument(help="Handle, PGP fingerprint, wallet, or Case ID")],
    db_path: Annotated[Path, typer.Option("--db", help="SQLite store path")] = Path(
        "data/ghostprint_v3.db"
    ),
    min_posterior: Annotated[float, typer.Option("--min-posterior", help="Min %")] = 0.0,
) -> None:
    """Cross-case entity resolution to detect vendor/buyer rebranding across markets."""
    store = LocalForensicStore(db_path)
    try:
        cases = store.list_cases()
        if not cases:
            console.print("[yellow]No cases found in database.[/yellow]")
            return

        needle = query.strip().lower()
        seed = next(
            (
                c
                for c in cases
                if c["case_id"].lower() == needle
                or c["primary_alias"].lower() == needle
                or needle in json.dumps(c["metadata"]).lower()
            ),
            None,
        )
        if seed is None:
            seed = {
                "case_id": "QUERY",
                "primary_alias": query,
                "metadata": {"vendor_handle": query},
            }

        ranked: list[tuple[float, dict[str, Any], list[SignalResult], Any]] = []
        for candidate in cases:
            if candidate["case_id"] == seed["case_id"]:
                continue
            signals, verdict = compare_case_profiles(seed, candidate, store=store)
            if verdict.posterior_pct >= min_posterior:
                ranked.append((verdict.posterior_pct, candidate, signals, verdict))

        ranked.sort(key=lambda x: x[0], reverse=True)
        table = Table(title=f"GhostPrint v3 Actor Tracking — Seed: {seed['primary_alias']}")
        table.add_column("Candidate Case", style="cyan")
        table.add_column("Alias", style="white")
        table.add_column("Posterior", style="bold")
        table.add_column("LLR Breakdown", style="green")
        for pct, cand, sigs, verdict in ranked:
            breakdown = ", ".join(
                f"{s.category.value}={s.score:.2f}"
                f"(llr={verdict.per_signal_llr.get(s.category.value, 0.0)})"
                for s in sigs
            )
            table.add_row(cand["case_id"], cand["primary_alias"], f"{pct:.2f}%", breakdown)
        console.print(table)
    finally:
        store.close()


@app.command()
def compare(
    case_a_id: Annotated[str, typer.Argument(help="First Case ID")],
    case_b_id: Annotated[str, typer.Argument(help="Second Case ID")],
    db_path: Annotated[Path, typer.Option("--db", help="SQLite store path")] = Path(
        "data/ghostprint_v3.db"
    ),
) -> None:
    """Direct head-to-head forensic comparison between two stored vendor/buyer profiles."""
    store = LocalForensicStore(db_path)
    try:
        ca = store.get_case(case_a_id)
        cb = store.get_case(case_b_id)
        if ca is None or cb is None:
            console.print("[red]One or both Case IDs not found.[/red]")
            raise typer.Exit(code=1)

        signals, verdict = compare_case_profiles(ca, cb, store=store)
        table = Table(title=f"Head-to-Head Comparison: {case_a_id} vs {case_b_id}")
        table.add_column("Signal", style="cyan")
        table.add_column("Score", style="white")
        table.add_column("LLR", style="green")
        table.add_column("Explanation", style="white")
        for sig in signals:
            llr = verdict.per_signal_llr.get(sig.category.value, 0.0)
            table.add_row(sig.category.value, f"{sig.score:.3f}", f"{llr:+.3f}", sig.explanation)
        console.print(table)
        console.print(
            f"[bold]Verdict:[/bold] {verdict.verdict_label} | "
            f"Posterior={verdict.posterior_pct:.2f}% | "
            f"Single-Category Capped={verdict.single_category_capped}"
        )
    finally:
        store.close()


@app.command("crypto-trace")
def crypto_trace(
    address: Annotated[str, typer.Argument(help="BTC or ETH address to trace passively")],
    tor_only: Annotated[
        bool, typer.Option("--tor-only/--no-tor-only", help="Enforce Tor SOCKS5")
    ] = True,
    hops: Annotated[int, typer.Option("--hops", help="Peel-chain hops")] = 2,
    offline_txs: Annotated[
        Path | None, typer.Option("--offline-txs", help="Optional JSON list of UTXO txs")
    ] = None,
    db_path: Annotated[Path, typer.Option("--db", help="SQLite store path")] = Path(
        "data/ghostprint_v3.db"
    ),
) -> None:
    """Passively trace UTXO clusters, change addresses & peel chains over Tor or offline JSON."""
    txs: list[UtxoTransaction] = []
    if offline_txs is not None:
        raw_list = json.loads(offline_txs.read_text(encoding="utf-8"))
        for item in raw_list:
            txs.append(
                UtxoTransaction(
                    txid=str(item["txid"]),
                    input_addresses=tuple(item["inputs"]),
                    outputs=tuple(
                        UtxoOutput(str(o["address"]), int(o["amount_sat"])) for o in item["outputs"]
                    ),
                )
            )
    else:
        api_base = "https://blockstream.info/api"
        with TorHttpClient(TorConfig(tor_only=tor_only)) as client:
            resp = client.get(f"{api_base}/address/{address}/txs")
            for item in resp.json()[:25]:
                inps = tuple(
                    str(v.get("prevout", {}).get("scriptpubkey_address", ""))
                    for v in item.get("vin", [])
                    if v.get("prevout", {}).get("scriptpubkey_address")
                )
                outs = tuple(
                    UtxoOutput(
                        str(v.get("scriptpubkey_address", "")),
                        int(v.get("value", 0)),
                    )
                    for v in item.get("vout", [])
                    if v.get("scriptpubkey_address")
                )
                txs.append(UtxoTransaction(str(item["txid"]), inps, outs))

    clusters = cluster_common_input_ownership(txs)
    peel = trace_peel_chain(txs, address)[: max(1, hops + 1)]
    changes = [chg for tx in txs if (chg := detect_change_output(tx)) is not None]

    store = LocalForensicStore(db_path)
    case_id = f"CRYPTO-{hashlib.sha256(address.encode()).hexdigest()[:8].upper()}"
    try:
        store.create_case(case_id, f"Crypto Trace: {address}", address)
        store.add_node(case_id, address, address, "Wallet")
        for idx, hop_addr in enumerate(peel[1:], start=1):
            store.add_node(case_id, hop_addr, hop_addr, "Wallet")
            store.add_edge(
                case_id, f"peel-{idx}", peel[idx - 1], hop_addr, "PEEL_HOP", "crypto", 0.85
            )
        store.append_custody_event(
            case_id,
            "CRYPTO_TRACE",
            hashlib.sha256(address.encode()).hexdigest(),
            {"address": address, "clusters": len(clusters), "peel_chain": peel},
        )
    finally:
        store.close()

    table = Table(title=f"GhostPrint v3 Crypto Trace — {address}")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="white")
    table.add_row("Transactions Analyzed", str(len(txs)))
    table.add_row("CIO Clusters (CoinJoin-safe)", str(len(clusters)))
    table.add_row("Change Outputs Detected", str(len(changes)))
    table.add_row("Peel Chain", " -> ".join(peel))
    console.print(table)


@app.command()
def watch(
    source: Annotated[str, typer.Argument(help="Feed URL (.onion/https) or local file path")],
    feed_type: Annotated[
        str, typer.Option("--type", help="Feed type: ransomware|paste|telegram|market")
    ] = "ransomware",
    tor_only: Annotated[
        bool, typer.Option("--tor-only/--no-tor-only", help="Enforce Tor SOCKS5")
    ] = True,
    db_path: Annotated[Path, typer.Option("--db", help="SQLite store path")] = Path(
        "data/ghostprint_v3.db"
    ),
) -> None:
    """Ingest IOCs, handles, and PGP blocks from leak sites, pastes, Telegram, or markets."""
    src_path = Path(source)
    raw_content = (
        src_path.read_text(encoding="utf-8", errors="replace") if src_path.exists() else None
    )
    cfg = TorConfig(tor_only=tor_only)

    if feed_type == "ransomware":
        arts = RansomwareLeakCollector(cfg).collect(source, raw_content=raw_content)
    elif feed_type == "paste":
        arts = PasteCollector(cfg).collect(source, raw_content=raw_content)
    elif feed_type == "telegram":
        if raw_content is None:
            console.print("[red]Telegram watcher requires local JSON export file.[/red]")
            raise typer.Exit(code=2)
        arts = TelegramChannelCollector().collect(source, raw_json=raw_content)
    elif feed_type == "market":
        arts = MarketProfilerCollector(cfg).collect(source, raw_html=raw_content)
    else:
        console.print(f"[red]Unsupported --type {feed_type!r}[/red]")
        raise typer.Exit(code=2)

    store = LocalForensicStore(db_path)
    case_id = f"WATCH-{hashlib.sha256(source.encode()).hexdigest()[:8].upper()}"
    try:
        payload = arts[0].payload if arts else {}
        text_for_iocs = raw_content or json.dumps(payload)
        added = _persist_profile_and_iocs(
            store, case_id, source, f"Watch ({feed_type}): {source}", payload, text_for_iocs
        )
        console.print(f"[green]Ingested {feed_type} feed into {case_id} ({added} IOCs)[/green]")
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
def export(
    case_id: Annotated[str, typer.Argument(help="Case ID to export")],
    pdf: Annotated[Path | None, typer.Option("--pdf", help="Output Ed25519 PDF dossier")] = None,
    stix: Annotated[Path | None, typer.Option("--stix", help="Output STIX 2.1 JSON")] = None,
    db_path: Annotated[Path, typer.Option("--db", help="SQLite store path")] = Path(
        "data/ghostprint_v3.db"
    ),
) -> None:
    """Export an Ed25519-signed forensic PDF dossier and/or STIX 2.1 bundle for a stored case."""
    store = LocalForensicStore(db_path)
    try:
        case = store.get_case(case_id)
        if case is None:
            console.print(f"[red]Case {case_id!r} not found.[/red]")
            raise typer.Exit(code=1)
        meta = case["metadata"]
        indicators = (
            list(meta.get("btc_addresses", []))
            + list(meta.get("eth_addresses", []))
            + list(meta.get("xmr_addresses", []))
        )
        sig = SignalResult(
            "stored_case",
            SignalCategory.PGP_OPSEC,
            score=0.60 if indicators else 0.25,
            explanation=f"Stored profile for {case['primary_alias']}",
        )
        verdict = compute_llr_fusion([sig])
        if stix is not None:
            stix.parent.mkdir(parents=True, exist_ok=True)
            stix.write_text(
                export_stix21_json(case_id, case["primary_alias"], verdict, indicators),
                encoding="utf-8",
            )
            console.print(f"[green]STIX 2.1 written to {stix}[/green]")
        if pdf is not None:
            dossier = export_signed_pdf_dossier(case_id, case["primary_alias"], verdict, [sig])
            pdf.parent.mkdir(parents=True, exist_ok=True)
            pdf.write_bytes(dossier.pdf_bytes)
            console.print(f"[green]Signed PDF written to {pdf}[/green]")
    finally:
        store.close()


@app.command()
def serve(
    host: Annotated[
        str, typer.Option("--host", help="Bind address (strictly 127.0.0.1)")
    ] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port", help="HTTP port")] = 8000,
) -> None:
    """Start the lightweight GhostPrint v3 local dashboard API (127.0.0.1 only)."""
    if host not in ("127.0.0.1", "::1", "localhost"):
        console.print("[red]Refusing to bind dashboard API to non-loopback address.[/red]")
        raise typer.Exit(code=2)
    import uvicorn

    uvicorn.run("ghostprint.api.server:app", host=host, port=port, reload=False)


if __name__ == "__main__":
    app()
