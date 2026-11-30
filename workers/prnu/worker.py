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
from typing import Any

import numpy as np
import pywt
from PIL import Image

PCE_MATCH_THRESHOLD = 60.0


def _native_center_crop(img: Image.Image) -> np.ndarray:
    """Extract a strict native-resolution center crop without any resizing/interpolation.

    Uses 512x512 when both dimensions are >= 512px, otherwise the largest
    power-of-two square crop that fits inside the native image dimensions.
    """
    gray_img = img.convert("L")
    width, height = gray_img.size
    min_dim = min(width, height)
    if min_dim < 16:
        raise ValueError(f"Image too small for native PRNU crop: {width}x{height}")

    crop_size = 512 if min_dim >= 512 else (1 << (min_dim.bit_length() - 1))
    left = (width - crop_size) // 2
    top = (height - crop_size) // 2
    cropped = gray_img.crop((left, top, left + crop_size, top + crop_size))
    return np.asarray(cropped, dtype=np.float32)


def extract_wavelet_prnu_residual(image_bytes: bytes) -> np.ndarray:
    """Extract high-pass silicon PRNU noise residual using 2D Daubechies-4 wavelet denoising."""
    stream = io.BytesIO(image_bytes)
    try:
        with Image.open(stream) as img:
            gray = _native_center_crop(img)
    finally:
        stream.seek(0)
        stream.truncate(0)
        stream.close()

    h, w = gray.shape
    level = min(3, pywt.dwt_max_level(min(h, w), "db4"))
    coeffs = pywt.wavedec2(gray, wavelet="db4", level=level)
    approx, *details = coeffs
    denoised_details = []
    sigma_sq = 4.0
    for cH, cV, cD in details:
        def _wiener(band: np.ndarray) -> np.ndarray:
            local_var = np.maximum(band ** 2 - sigma_sq, 0.0)
            return band * (local_var / (local_var + sigma_sq + 1e-6))

        denoised_details.append((_wiener(cH), _wiener(cV), _wiener(cD)))

    denoised = pywt.waverec2([approx, *denoised_details], wavelet="db4")[:h, :w]
    residual = gray - denoised
    # Row-mean and column-mean zero-centering suppresses JPEG 8x8 block & linear banding artifacts
    residual -= np.mean(residual, axis=1, keepdims=True)
    residual -= np.mean(residual, axis=0, keepdims=True)
    return np.asarray(residual, dtype=np.float32)


def _center_align_pair(res_a: np.ndarray, res_b: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    h = min(res_a.shape[0], res_b.shape[0])
    w = min(res_a.shape[1], res_b.shape[1])

    def _crop(arr: np.ndarray) -> np.ndarray:
        ah, aw = arr.shape
        top = (ah - h) // 2
        left = (aw - w) // 2
        return arr[top : top + h, left : left + w]

    return _crop(res_a), _crop(res_b)


def compute_pce(res_a: np.ndarray, res_b: np.ndarray) -> float:
    """Compute 2D FFT normalized cross-correlation Peak-to-Correlation Energy (PCE)."""
    a, b = _center_align_pair(res_a, res_b)
    a = a - np.mean(a)
    b = b - np.mean(b)
    h, w = a.shape

    fa = np.fft.rfft2(a)
    fb = np.fft.rfft2(b)
    cc = np.fft.irfft2(fa * np.conj(fb), s=(h, w))

    norm = float(np.sqrt(np.sum(a ** 2) * np.sum(b ** 2))) + 1e-12
    cc_norm = cc / norm

    # Evaluate aligned zero-shift peak (negative correlation cannot produce a positive PCE match)
    peak_val = float(cc_norm[0, 0])
    signed_peak_sq = peak_val * abs(peak_val)

    mask = np.ones((h, w), dtype=bool)
    for dy in range(-5, 6):
        for dx in range(-5, 6):
            mask[dy % h, dx % w] = False

    energy = float(np.mean(cc_norm[mask] ** 2)) + 1e-12
    return round(float(signed_peak_sq / energy), 2)


async def run_worker() -> None:
    import nats
    from neo4j import AsyncGraphDatabase

    nc = await nats.connect(os.environ["NATS_URL"])
    js = nc.jetstream()
    neo = AsyncGraphDatabase.driver(
        os.environ["NEO4J_URI"],
        auth=(os.environ.get("NEO4J_USER", "neo4j"), os.environ["NEO4J_PASSWORD"]),
    )
    sensor_cache: dict[str, np.ndarray] = {}

    async def handle_msg(msg: Any) -> None:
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
