"""GhostPrint v2 — Gate 3 RAM-Only Wavelet Wiener PRNU Camera Sensor Worker.

Subscribes to NATS JetStream `artifact.media`, extracts Wavelet (db4) Wiener
PRNU noise residuals strictly in volatile RAM, computes Normalized Cross-Correlation
and Peak-to-Correlation Energy (PCE >= 60 threshold), and writes SAME_SENSOR edges.
"""

from __future__ import annotations

import asyncio
import base64
import io
import json
import os

import nats
import numpy as np
import pywt
from neo4j import AsyncGraphDatabase
from PIL import Image
from scipy.signal import correlate2d

PCE_MATCH_THRESHOLD = 60.0


def extract_wavelet_prnu_residual(image_bytes: bytes) -> np.ndarray:
    """Extract high-pass silicon PRNU noise residual using 2D Daubechies-4 wavelet denoising."""
    stream = io.BytesIO(image_bytes)
    try:
        with Image.open(stream) as img:
            gray = np.asarray(img.convert("L").resize((256, 256)), dtype=np.float32)
    finally:
        stream.seek(0)
        stream.truncate(0)
        stream.close()

    coeffs = pywt.wavedec2(gray, wavelet="db4", level=3)
    approx, *details = coeffs
    denoised_details = []
    sigma_sq = 4.0
    for cH, cV, cD in details:
        def _wiener(band: np.ndarray) -> np.ndarray:
            local_var = np.maximum(band ** 2 - sigma_sq, 0.0)
            return band * (local_var / (local_var + sigma_sq + 1e-6))

        denoised_details.append((_wiener(cH), _wiener(cV), _wiener(cD)))

    denoised = pywt.waverec2([approx, *denoised_details], wavelet="db4")[:256, :256]
    residual = gray - denoised
    residual -= np.mean(residual)
    return residual


def compute_pce(res_a: np.ndarray, res_b: np.ndarray) -> float:
    corr = correlate2d(res_a[:64, :64], res_b[:64, :64], mode="same")
    peak = float(np.max(np.abs(corr)))
    energy = float(np.mean(corr ** 2)) + 1e-9
    return round((peak ** 2) / energy, 2)


async def run_worker() -> None:
    nc = await nats.connect(os.environ["NATS_URL"])
    js = nc.jetstream()
    neo = AsyncGraphDatabase.driver(
        os.environ["NEO4J_URI"],
        auth=(os.environ.get("NEO4J_USER", "neo4j"), os.environ["NEO4J_PASSWORD"]),
    )
    sensor_cache: dict[str, np.ndarray] = {}

    async def handle_msg(msg) -> None:
        event = json.loads(msg.data.decode("utf-8"))
        b64 = event.get("media_base64")
        if not b64:
            await msg.ack()
            return

        residual = extract_wavelet_prnu_residual(base64.b64decode(b64))
        entity_id = event["entity_label"]

        async with neo.session() as session:
            for other_id, other_res in sensor_cache.items():
                if other_id == entity_id:
                    continue
                pce = compute_pce(residual, other_res)
                if pce >= PCE_MATCH_THRESHOLD:
                    score = min(0.99, round(pce / 150.0, 4))
                    await session.run(
                        """
                        MERGE (a:DeviceSensor {id: $a})
                        MERGE (b:DeviceSensor {id: $b})
                        MERGE (a)-[r:SAME_SENSOR]->(b)
                        SET r.score = $score,
                            r.pce = $pce,
                            r.evidence_sha256 = $sha256,
                            r.method = 'pywavelets-db4-wiener-pce',
                            r.utc_timestamp = $utc
                        """,
                        a=entity_id,
                        b=other_id,
                        score=score,
                        pce=pce,
                        sha256=event["sha256_digest"],
                        utc=event["utc_timestamp"],
                    )
        sensor_cache[entity_id] = residual
        await msg.ack()

    await js.subscribe("artifact.media", durable="worker-prnu", cb=handle_msg)
    await asyncio.Future()


if __name__ == "__main__":
    asyncio.run(run_worker())
