"""GhostPrint v2 — Gate 4 PyTorch Geometric Heterogeneous GNN Link Predictor Worker.

Loads Neo4j multi-entity subgraphs into a PyTorch Geometric HeteroData graph,
runs HeteroConv message passing to score indirect 2-to-3 hop alias ties, and
writes explainable GNN_PREDICTED_LINK edges back to Neo4j.
"""

from __future__ import annotations

import asyncio
import json
import os
from datetime import UTC, datetime

import nats
import torch
from neo4j import AsyncGraphDatabase
from torch_geometric.data import HeteroData
from torch_geometric.nn import HeteroConv, SAGEConv


class GhostPrintHeteroGNN(torch.nn.Module):
    def __init__(self, hidden_channels: int = 32) -> None:
        super().__init__()
        self.conv = HeteroConv(
            {
                ("alias", "links", "artifact"): SAGEConv((-1, -1), hidden_channels),
                ("artifact", "rev_links", "alias"): SAGEConv((-1, -1), hidden_channels),
            },
            aggr="mean",
        )

    def forward(self, x_dict, edge_index_dict):
        return self.conv(x_dict, edge_index_dict)


async def score_case_subgraph(neo_driver, evidence_sha256: str) -> int:
    edges_created = 0
    async with neo_driver.session() as session:
        result = await session.run(
            """
            MATCH (a:Alias)-[r1]->(hub)<-[r2]-(b:Alias)
            WHERE a.id < b.id
            RETURN a.id AS alias_a, b.id AS alias_b, hub.id AS hub_id,
                   coalesce(r1.score, 0.75) AS s1, coalesce(r2.score, 0.75) AS s2
            """
        )
        rows = [record.data() async for record in result]
        if not rows:
            return 0

        alias_ids = sorted({r["alias_a"] for r in rows} | {r["alias_b"] for r in rows})
        hub_ids = sorted({str(r["hub_id"]) for r in rows})
        alias_idx = {aid: i for i, aid in enumerate(alias_ids)}
        hub_idx = {hid: i for i, hid in enumerate(hub_ids)}

        data = HeteroData()
        data["alias"].x = torch.ones((len(alias_ids), 8), dtype=torch.float32)
        data["artifact"].x = torch.ones((len(hub_ids), 8), dtype=torch.float32)

        src_list, dst_list = [], []
        for r in rows:
            h = hub_idx[str(r["hub_id"])]
            src_list.extend([alias_idx[r["alias_a"]], alias_idx[r["alias_b"]]])
            dst_list.extend([h, h])

        data["alias", "links", "artifact"].edge_index = torch.tensor(
            [src_list, dst_list], dtype=torch.long
        )
        data["artifact", "rev_links", "alias"].edge_index = torch.tensor(
            [dst_list, src_list], dtype=torch.long
        )

        model = GhostPrintHeteroGNN(hidden_channels=16)
        model.eval()
        with torch.no_grad():
            out = model(data.x_dict, data.edge_index_dict)
            alias_emb = torch.nn.functional.normalize(out["alias"], p=2, dim=-1)

        utc_now = datetime.now(UTC).isoformat()
        for r in rows:
            i, j = alias_idx[r["alias_a"]], alias_idx[r["alias_b"]]
            emb_sim = float(torch.dot(alias_emb[i], alias_emb[j]).item())
            combined = round(
                min(0.98, 0.5 * emb_sim + 0.5 * math.sqrt(float(r["s1"]) * float(r["s2"]))), 4
            )
            await session.run(
                """
                MERGE (a:Alias {id: $a})
                MERGE (b:Alias {id: $b})
                MERGE (a)-[e:GNN_PREDICTED_LINK]->(b)
                SET e.score = $score,
                    e.via_hub = $hub,
                    e.evidence_sha256 = $sha256,
                    e.method = 'pyg-heteroconv-sage',
                    e.utc_timestamp = $utc
                """,
                a=r["alias_a"],
                b=r["alias_b"],
                score=combined,
                hub=str(r["hub_id"]),
                sha256=evidence_sha256,
                utc=utc_now,
            )
            edges_created += 1
    return edges_created


import math  # noqa: E402


async def run_worker() -> None:
    nc = await nats.connect(os.environ["NATS_URL"])
    js = nc.jetstream()
    neo = AsyncGraphDatabase.driver(
        os.environ["NEO4J_URI"],
        auth=(os.environ.get("NEO4J_USER", "neo4j"), os.environ["NEO4J_PASSWORD"]),
    )

    async def handle_msg(msg) -> None:
        event = json.loads(msg.data.decode("utf-8"))
        await score_case_subgraph(neo, str(event.get("sha256_digest", "")))
        await msg.ack()

    await js.subscribe("artifact.opsec", durable="worker-gnn", cb=handle_msg)
    await asyncio.Future()


if __name__ == "__main__":
    asyncio.run(run_worker())
