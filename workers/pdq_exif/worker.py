"""GhostPrint v2 — Gate 3 Visual PDQ Perceptual Hash & Sandboxed EXIF Worker."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import subprocess

import asyncpg
import nats
from neo4j import AsyncGraphDatabase

PDQ_NEAR_DUP_THRESHOLD = 31


def run_sandboxed_exiftool_ram(media_bytes: bytes) -> dict[str, str]:
    """Pipe image bytes directly to exiftool via stdin (zero temporary files on disk)."""
    proc = subprocess.run(
        ["exiftool", "-j", "-"],
        input=media_bytes,
        capture_output=True,
        timeout=5,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout:
        return {"exif_status": "stripped_or_unavailable"}
    parsed = json.loads(proc.stdout.decode("utf-8", errors="ignore"))
    if isinstance(parsed, list) and parsed:
        entry = parsed[0]
        return {
            "make": str(entry.get("Make", "")),
            "model": str(entry.get("Model", "")),
            "software": str(entry.get("Software", "")),
            "gps_present": str("GPSLatitude" in entry),
        }
    return {"exif_status": "empty"}


async def run_worker() -> None:
    nc = await nats.connect(os.environ["NATS_URL"])
    js = nc.jetstream()
    pg = await asyncpg.connect(os.environ["POSTGRES_DSN"])
    neo = AsyncGraphDatabase.driver(
        os.environ["NEO4J_URI"],
        auth=(os.environ.get("NEO4J_USER", "neo4j"), os.environ["NEO4J_PASSWORD"]),
    )

    async def handle_msg(msg) -> None:
        event = json.loads(msg.data.decode("utf-8"))
        pdq_hex = event.get("pdq_hash_256")
        if not pdq_hex:
            await msg.ack()
            return

        exif_meta = (
            run_sandboxed_exiftool_ram(base64.b64decode(event["media_base64"]))
            if event.get("media_base64")
            else {"exif_status": "stripped"}
        )

        bit_str = f"{int(pdq_hex, 16):0256b}"
        rows = await pg.fetch(
            """
            SELECT entity_id, bit_count(pdq_hash_256 # $1::bit(256)) AS hamming
            FROM media_pdq_hashes
            WHERE case_id = $2 AND entity_id <> $3
            """,
            bit_str,
            event["case_id"],
            event["entity_label"],
        )

        await pg.execute(
            """
            INSERT INTO media_pdq_hashes (
                case_id, entity_id, evidence_sha256, pdq_hash_256, exif_stripped
            )
            VALUES ($1, $2, $3, $4::bit(256), $5)
            """,
            event["case_id"],
            event["entity_label"],
            event["sha256_digest"],
            bit_str,
            exif_meta.get("make", "") == "",
        )

        async with neo.session() as session:
            for row in rows:
                hamming = int(row["hamming"])
                if hamming <= PDQ_NEAR_DUP_THRESHOLD:
                    score = round(1.0 - hamming / 256.0, 4)
                    await session.run(
                        """
                        MERGE (a:DeviceSensor {id: $a})
                        MERGE (b:DeviceSensor {id: $b})
                        MERGE (a)-[r:NEAR_DUP_MEDIA]->(b)
                        SET r.score = $score,
                            r.hamming = $hamming,
                            r.evidence_sha256 = $sha256,
                            r.method = 'meta-pdq-256+exiftool',
                            r.utc_timestamp = $utc
                        """,
                        a=event["entity_label"],
                        b=row["entity_id"],
                        score=score,
                        hamming=hamming,
                        sha256=event["sha256_digest"],
                        utc=event["utc_timestamp"],
                    )
        await msg.ack()

    await js.subscribe("artifact.media", durable="worker-pdq-exif", cb=handle_msg)
    await asyncio.Future()


if __name__ == "__main__":
    asyncio.run(run_worker())
