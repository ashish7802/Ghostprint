"""GhostPrint v2 — Gate 3 Circadian Rhythm & Timezone Estimation Worker (Von Mises)."""

from __future__ import annotations

import asyncio
import json
import math
import os
from typing import List

import nats
import numpy as np
from neo4j import AsyncGraphDatabase
from scipy.stats import vonmises


def fit_circadian_utc_profile(hours_utc: List[float]) -> dict:
    angles = np.array([(h % 24.0) * (2.0 * math.pi / 24.0) for h in hours_utc], dtype=np.float64)
    kappa, loc, _scale = vonmises.fit(angles, fscale=1)
    peak_hour_utc = (loc % (2.0 * math.pi)) * (24.0 / (2.0 * math.pi))
    trough_hour_utc = (peak_hour_utc + 12.0) % 24.0
    estimated_offset = round((15.0 - peak_hour_utc + 12.0) % 24.0 - 12.0)
    return {
        "kappa": round(float(kappa), 4),
        "peak_hour_utc": round(float(peak_hour_utc), 2),
        "trough_hour_utc": round(float(trough_hour_utc), 2),
        "estimated_utc_offset": int(estimated_offset),
    }


async def run_worker() -> None:
    nc = await nats.connect(os.environ["NATS_URL"])
    js = nc.jetstream()
    neo = AsyncGraphDatabase.driver(
        os.environ["NEO4J_URI"],
        auth=(os.environ.get("NEO4J_USER", "neo4j"), os.environ["NEO4J_PASSWORD"]),
    )
    alias_profiles: dict[str, dict] = {}

    async def handle_msg(msg) -> None:
        event = json.loads(msg.data.decode("utf-8"))
        hours = event.get("hours_utc")
        alias = event.get("entity_label")
        if not alias or not isinstance(hours, list) or len(hours) < 5:
            await msg.ack()
            return

        profile = fit_circadian_utc_profile([float(h) for h in hours])
        async with neo.session() as session:
            for other_alias, other_prof in alias_profiles.items():
                if other_alias == alias:
                    continue
                hour_diff = abs(profile["peak_hour_utc"] - other_prof["peak_hour_utc"])
                circular_diff = min(hour_diff, 24.0 - hour_diff)
                if circular_diff <= 2.5:
                    score = round(max(0.55, 1.0 - circular_diff / 6.0), 4)
                    await session.run(
                        """
                        MERGE (a:Alias {id: $a})
                        MERGE (b:Alias {id: $b})
                        MERGE (a)-[r:TIMEZONE_ALIGNED]->(b)
                        SET r.score = $score,
                            r.utc_offset_a = $off_a,
                            r.evidence_sha256 = $sha256,
                            r.method = 'scipy-vonmises-circular',
                            r.utc_timestamp = $utc
                        """,
                        a=alias,
                        b=other_alias,
                        score=score,
                        off_a=profile["estimated_utc_offset"],
                        sha256=event["sha256_digest"],
                        utc=event["utc_timestamp"],
                    )
        alias_profiles[alias] = profile
        await msg.ack()

    await js.subscribe("artifact.text", durable="worker-circadian", cb=handle_msg)
    await asyncio.Future()


if __name__ == "__main__":
    asyncio.run(run_worker())
