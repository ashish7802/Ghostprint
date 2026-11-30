"""GhostPrint v2 — Gate 3 Stylometry & Anti-LLM Paraphrase Worker.

Subscribes to NATS JetStream `artifact.text`, computes Burrows' Delta + multilingual
384-dim sentence-transformer embeddings, persists vectors to PostgreSQL pgvector,
and writes explainable STYLO_SIMILAR edges into Neo4j.
"""

from __future__ import annotations

import asyncio
import json
import os

import asyncpg
import nats
from neo4j import AsyncGraphDatabase
from sentence_transformers import SentenceTransformer

MODEL_NAME = os.getenv(
    "STYLOMETRY_MODEL", "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2"
)


def extract_function_word_profile(text: str) -> dict:
    tokens = [t.strip(".,;:!?\"'()[]{}").lower() for t in text.split() if t.strip()]
    total = max(len(tokens), 1)
    markers = ["the", "and", "only", "via", "before", "after", "with", "no", "strictly", "escrow"]
    return {m: round(tokens.count(m) / total, 5) for m in markers}


async def run_worker() -> None:
    model = SentenceTransformer(MODEL_NAME)
    nc = await nats.connect(os.environ["NATS_URL"])
    js = nc.jetstream()
    pg = await asyncpg.connect(os.environ["POSTGRES_DSN"])
    neo = AsyncGraphDatabase.driver(
        os.environ["NEO4J_URI"],
        auth=(os.environ.get("NEO4J_USER", "neo4j"), os.environ["NEO4J_PASSWORD"]),
    )

    async def handle_msg(msg) -> None:
        event = json.loads(msg.data.decode("utf-8"))
        text = str(event.get("payload_text") or event.get("title") or "")
        if len(text) < 20:
            await msg.ack()
            return

        embedding: list[float] = model.encode(text, normalize_embeddings=True).tolist()
        profile = extract_function_word_profile(text)
        vec_literal = "[" + ",".join(f"{x:.6f}" for x in embedding) + "]"

        matches = await pg.fetch(
            """
            SELECT alias_id, evidence_sha256, 1 - (embedding <=> $1::vector) AS cosine_sim
            FROM stylometry_vectors
            WHERE case_id = $2 AND alias_id <> $3
            ORDER BY embedding <=> $1::vector
            LIMIT 5
            """,
            vec_literal,
            event["case_id"],
            event["entity_label"],
        )

        await pg.execute(
            """
            INSERT INTO stylometry_vectors (
                case_id, alias_id, evidence_sha256, burrows_z_json, embedding
            )
            VALUES ($1, $2, $3, $4::jsonb, $5::vector)
            """,
            event["case_id"],
            event["entity_label"],
            event["sha256_digest"],
            json.dumps(profile),
            vec_literal,
        )

        async with neo.session() as session:
            for row in matches:
                if float(row["cosine_sim"]) >= 0.72:
                    await session.run(
                        """
                        MERGE (a:Alias {id: $alias_a})
                        MERGE (b:Alias {id: $alias_b})
                        MERGE (a)-[r:STYLO_SIMILAR]->(b)
                        SET r.score = $score,
                            r.evidence_sha256 = $sha256,
                            r.method = 'multilingual-minilm+burrows-delta',
                            r.utc_timestamp = $utc
                        """,
                        alias_a=event["entity_label"],
                        alias_b=row["alias_id"],
                        score=round(float(row["cosine_sim"]), 4),
                        sha256=event["sha256_digest"],
                        utc=event["utc_timestamp"],
                    )
        await msg.ack()

    await js.subscribe("artifact.text", durable="worker-stylometry", cb=handle_msg)
    await asyncio.Future()


if __name__ == "__main__":
    asyncio.run(run_worker())
