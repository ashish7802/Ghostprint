"""GhostPrint v2 — Production FastAPI Ingestion & Attribution Gateway.

Zero-Mock Contract: If PostgreSQL, Neo4j, or NATS JetStream is unreachable,
endpoints return HTTP 503 — never silently falling back to static fixtures.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import FastAPI, HTTPException
from forensics.bayesian_fusion import compute_bayesian_fusion
from pydantic import BaseModel, Field
from safety_gate.ram_pdq_firewall import inspect_media_in_ram

asyncpg: Any = None
nats: Any = None
AsyncGraphDatabase: Any = None
try:
    import asyncpg as _asyncpg
    import nats as _nats
    from neo4j import AsyncGraphDatabase as _AsyncGraphDatabase

    asyncpg = _asyncpg
    nats = _nats
    AsyncGraphDatabase = _AsyncGraphDatabase
except ImportError:  # pragma: no cover
    pass

app = FastAPI(title="GhostPrint v2 Production API Gateway", version="2.0.0")


class IngestRequest(BaseModel):
    case_id: str = Field(..., min_length=2, max_length=120)
    source_channel: str = Field(..., min_length=2, max_length=200)
    artifact_type: Literal["text", "media", "crypto", "opsec"]
    entity_label: str = Field(..., min_length=1, max_length=160)
    payload_text: str = Field(..., min_length=1, max_length=8000)
    media_base64: str | None = None


class BayesianRequest(BaseModel):
    scores: dict[str, float]


async def _get_pg_pool() -> Any:
    dsn = os.getenv("POSTGRES_DSN")
    if not dsn or asyncpg is None:
        raise HTTPException(status_code=503, detail="PostgreSQL DSN or asyncpg driver unavailable.")
    try:
        return await asyncpg.connect(dsn)
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"PostgreSQL unreachable: {exc}") from exc


async def _publish_nats(subject: str, payload: dict[str, Any]) -> None:
    nats_url = os.getenv("NATS_URL")
    if not nats_url or nats is None:
        raise HTTPException(status_code=503, detail="NATS JetStream client unavailable.")
    try:
        nc = await nats.connect(nats_url, connect_timeout=3)
        js = nc.jetstream()
        await js.publish(subject, json.dumps(payload).encode("utf-8"))
        await nc.close()
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"NATS JetStream unreachable: {exc}") from exc


@app.get("/api/v1/health")
async def health() -> dict[str, Any]:
    conn = await _get_pg_pool()
    try:
        count = await conn.fetchval("SELECT COUNT(*) FROM audit_ledger")
        return {"status": "ok", "audit_ledger_rows": count}
    finally:
        await conn.close()


@app.post("/api/v1/forensics/bayesian")
async def score_bayesian(req: BayesianRequest) -> dict[str, Any]:
    result = compute_bayesian_fusion(req.scores)
    return {
        "weighted_composite": result.weighted_composite,
        "bayesian_posterior": result.bayesian_posterior,
        "corroborating_signals": result.corroborating_signals,
        "corroborating_categories": result.corroborating_categories,
        "corroboration_status": result.corroboration_status,
        "contributions": result.contributions,
    }


@app.post("/api/v1/ingest")
async def ingest_artifact(req: IngestRequest) -> dict[str, Any]:
    conn = await _get_pg_pool()
    try:
        utc_now = datetime.now(UTC).isoformat()
        nats_topic = f"artifact.{req.artifact_type}"
        canonical = (
            f"case={req.case_id};type={req.artifact_type};"
            f"label={req.entity_label};payload={req.payload_text}"
        )
        sha256_digest = hashlib.sha256(
            f"{utc_now}|{req.source_channel}|{canonical}".encode()
        ).hexdigest()

        disposition = "PASSED_SEALED"
        pdq_hash_256 = None
        bytes_written_disk = len(canonical.encode("utf-8"))
        reason = "Sealed with SHA-256 into append-only PostgreSQL audit_ledger."

        if req.artifact_type == "media":
            raw_bytes = bytearray(
                base64.b64decode(req.media_base64)
                if req.media_base64
                else canonical.encode("utf-8")
            )
            rows = await conn.fetch("SELECT pdq_hash_256 FROM pdq_blocklist")
            blocklist = [r["pdq_hash_256"] for r in rows]
            verdict = inspect_media_in_ram(raw_bytes, blocklist)
            disposition = verdict.disposition
            pdq_hash_256 = verdict.pdq_hash_hex
            bytes_written_disk = verdict.bytes_written_disk
            reason = verdict.reason

        audit_id = f"AUD-{uuid.uuid4().hex[:10].upper()}"
        await conn.execute(
            """
            INSERT INTO audit_ledger (
                id, case_id, utc_timestamp, source_channel, artifact_type, nats_topic,
                summary, sha256_digest, pdq_hash_256, disposition, bytes_written_disk, raw_canonical
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
            """,
            audit_id,
            req.case_id,
            utc_now,
            req.source_channel,
            req.artifact_type,
            nats_topic,
            f"{req.entity_label}: {req.payload_text[:96]}",
            sha256_digest,
            pdq_hash_256,
            disposition,
            bytes_written_disk,
            canonical,
        )

        if disposition == "PASSED_SEALED":
            await _publish_nats(
                nats_topic,
                {
                    "audit_id": audit_id,
                    "case_id": req.case_id,
                    "entity_label": req.entity_label,
                    "sha256_digest": sha256_digest,
                    "pdq_hash_256": pdq_hash_256,
                    "utc_timestamp": utc_now,
                    "payload_text": req.payload_text,
                },
            )

        return {
            "audit_id": audit_id,
            "disposition": disposition,
            "bytes_written_disk": bytes_written_disk,
            "sha256_digest": sha256_digest,
            "pdq_hash_256": pdq_hash_256,
            "nats_topic": nats_topic,
            "reason": reason,
        }
    finally:
        await conn.close()
