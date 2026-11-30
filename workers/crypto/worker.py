"""GhostPrint v2 — Gate 4 Cross-Chain Crypto & GraphSense Bridge Correlation Worker.

Queries GraphSense REST API for address cluster metadata and evaluates EVM/BTC/TRX
cross-chain bridge timing and amount-delta windows (arXiv:2504.15449 methodology).
"""

from __future__ import annotations

import asyncio
import json
import os
from datetime import datetime

import httpx
import nats
from neo4j import AsyncGraphDatabase


def score_bridge_correlation(
    deposit_usd: float,
    withdrawal_usd: float,
    deposit_utc: str,
    withdrawal_utc: str,
    shared_tagpack: bool,
) -> float:
    delta_pct = abs(deposit_usd - withdrawal_usd) / max(deposit_usd, 1.0) * 100.0
    t0 = datetime.fromisoformat(deposit_utc.replace("Z", "+00:00"))
    t1 = datetime.fromisoformat(withdrawal_utc.replace("Z", "+00:00"))
    latency_min = abs((t1 - t0).total_seconds()) / 60.0

    amount_score = max(0.0, 1.0 - delta_pct / 5.0)
    time_score = max(0.0, 1.0 - latency_min / 60.0)
    tag_bonus = 0.15 if shared_tagpack else 0.0
    return round(min(0.99, 0.45 * amount_score + 0.40 * time_score + tag_bonus), 4)


async def fetch_graphsense_cluster(client: httpx.AsyncClient, currency: str, address: str) -> dict:
    base_url = os.getenv("GRAPHSENSE_API_URL", "").strip()
    api_key = os.getenv("GRAPHSENSE_API_KEY", "").strip()
    if not base_url:
        return {}
    headers = {"Authorization": api_key} if api_key else {}
    resp = await client.get(
        f"{base_url.rstrip('/')}/{currency}/addresses/{address}/entity", headers=headers
    )
    return resp.json() if resp.status_code == 200 else {}


async def run_worker() -> None:
    nc = await nats.connect(os.environ["NATS_URL"])
    js = nc.jetstream()
    neo = AsyncGraphDatabase.driver(
        os.environ["NEO4J_URI"],
        auth=(os.environ.get("NEO4J_USER", "neo4j"), os.environ["NEO4J_PASSWORD"]),
    )

    async with httpx.AsyncClient(timeout=10.0) as client:

        async def handle_msg(msg) -> None:
            event = json.loads(msg.data.decode("utf-8"))
            src = event.get("source_address")
            dst = event.get("target_address")
            if not src or not dst:
                await msg.ack()
                return

            src_entity = await fetch_graphsense_cluster(
                client, event.get("source_chain", "eth").lower(), src
            )
            dst_entity = await fetch_graphsense_cluster(
                client, event.get("target_chain", "eth").lower(), dst
            )
            shared_tag = bool(
                src_entity.get("entity") and src_entity.get("entity") == dst_entity.get("entity")
            )
            score = score_bridge_correlation(
                float(event.get("deposit_usd", 0.0)),
                float(event.get("withdrawal_usd", 0.0)),
                str(event.get("deposit_utc", event["utc_timestamp"])),
                str(event.get("withdrawal_utc", event["utc_timestamp"])),
                shared_tag,
            )

            async with neo.session() as session:
                await session.run(
                    """
                    MERGE (a:Wallet {address: $src})
                    MERGE (b:Wallet {address: $dst})
                    MERGE (a)-[r:BRIDGE_CORRELATED]->(b)
                    SET r.score = $score,
                        r.evidence_sha256 = $sha256,
                        r.method = 'graphsense+evm-bridge-window',
                        r.utc_timestamp = $utc
                    """,
                    src=src,
                    dst=dst,
                    score=score,
                    sha256=event["sha256_digest"],
                    utc=event["utc_timestamp"],
                )
            await msg.ack()

        await js.subscribe("artifact.crypto", durable="worker-crypto", cb=handle_msg)
        await asyncio.Future()


if __name__ == "__main__":
    asyncio.run(run_worker())
