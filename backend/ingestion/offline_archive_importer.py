"""GhostPrint v2 — Gate 2 Offline Legal Archive Importer (Gwern / munhouiani CSV)."""

from __future__ import annotations

import asyncio
import csv
import hashlib
import json
import os
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path

import asyncpg
import nats


async def import_csv_archive(csv_path: Path, case_id: str) -> int:
    dsn = os.environ["POSTGRES_DSN"]
    nats_url = os.environ["NATS_URL"]

    conn = await asyncpg.connect(dsn)
    nc = await nats.connect(nats_url)
    js = nc.jetstream()
    count = 0

    try:
        with csv_path.open("r", encoding="utf-8", newline="") as fh:
            reader = csv.DictReader(fh)
            for idx, row in enumerate(reader, start=1):
                vendor = (row.get("vendor") or row.get("alias") or f"vendor_{idx}").strip()
                market = (row.get("market") or "OfflineArchive").strip()
                title = (row.get("title") or row.get("listing") or "").strip()
                utc_now = datetime.now(UTC).isoformat()
                source_channel = f"Offline Legal Archive ({csv_path.name})"
                canonical = (
                    f"case={case_id};row={idx};vendor={vendor};market={market};title={title}"
                )
                sha256_hex = hashlib.sha256(
                    f"{utc_now}|{source_channel}|{canonical}".encode()
                ).hexdigest()
                audit_id = f"AUD-OFF-{uuid.uuid4().hex[:8].upper()}"

                await conn.execute(
                    """
                    INSERT INTO audit_ledger (
                        id, case_id, utc_timestamp, source_channel, artifact_type, nats_topic,
                        summary, sha256_digest, disposition, bytes_written_disk, raw_canonical
                    ) VALUES (
                        $1, $2, $3, $4, 'text', 'artifact.text', $5, $6, 'PASSED_SEALED', $7, $8
                    )
                    """,
                    audit_id,
                    case_id,
                    utc_now,
                    source_channel,
                    f"{vendor} @ {market}: {title[:80]}",
                    sha256_hex,
                    len(canonical.encode("utf-8")),
                    canonical,
                )

                await js.publish(
                    "artifact.text",
                    json.dumps(
                        {
                            "audit_id": audit_id,
                            "case_id": case_id,
                            "vendor": vendor,
                            "market": market,
                            "title": title,
                            "sha256_digest": sha256_hex,
                            "utc_timestamp": utc_now,
                        }
                    ).encode("utf-8"),
                )
                count += 1
    finally:
        await nc.close()
        await conn.close()
    return count


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: python -m ingestion.offline_archive_importer <csv_path> <case_id>")
        sys.exit(1)
    total = asyncio.run(import_csv_archive(Path(sys.argv[1]), sys.argv[2]))
    print(f"Sealed and published {total} legal archive records to PostgreSQL + NATS JetStream.")
