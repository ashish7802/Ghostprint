"""GhostPrint v3 Phase 0 — PRNU Native-Resolution Center Crop & PCE Verification Tests."""

from __future__ import annotations

import inspect
import io
import sys
from pathlib import Path

import numpy as np
from PIL import Image

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ghostprint.plugins.media_forensics import prnu as prnu_worker  # noqa: E402


def _make_jpeg_bytes(
    sensor_seed: int,
    scene_seed: int,
    width: int = 800,
    height: int = 600,
    quality: int = 85,
) -> bytes:
    """Synthesize a realistic EXIF-stripped JPEG photo with a per-pixel silicon PRNU pattern."""
    sensor_rng = np.random.default_rng(sensor_seed)
    scene_rng = np.random.default_rng(scene_seed)

    # Microscopic silicon PRNU multiplicative pattern K(y, x)
    prnu_k = sensor_rng.normal(0.0, 0.018, size=(height, width)).astype(np.float32)

    # Smooth low-frequency scene illumination (different photo / background)
    yy, xx = np.mgrid[0:height, 0:width].astype(np.float32)
    fx = 0.015 + float(scene_rng.uniform(0.0, 0.02))
    fy = 0.012 + float(scene_rng.uniform(0.0, 0.02))
    phase = float(scene_rng.uniform(0.0, 2.0 * np.pi))
    scene = (
        125.0
        + 45.0 * np.sin(xx * fx + phase) * np.cos(yy * fy - phase * 0.5)
        + 15.0 * np.cos((xx + yy) * 0.01 + phase)
    )
    shot_noise = scene_rng.normal(0.0, 1.2, size=(height, width)).astype(np.float32)
    img_arr = np.clip(scene * (1.0 + prnu_k) + shot_noise, 0, 255).astype(np.uint8)

    # Encode as EXIF-stripped JPEG in volatile BytesIO
    buf = io.BytesIO()
    Image.fromarray(img_arr, mode="L").save(buf, format="JPEG", quality=quality)
    return buf.getvalue()


def test_prnu_worker_contains_zero_resizing() -> None:
    source = inspect.getsource(prnu_worker)
    assert ".resize(" not in source, (
        "PRNU worker must never resize/resample pixels before wavelet denoising"
    )


def test_prnu_native_center_crop_dimensions() -> None:
    img_large = _make_jpeg_bytes(sensor_seed=101, scene_seed=1, width=800, height=600)
    res_large = prnu_worker.extract_wavelet_prnu_residual(img_large)
    assert res_large.shape == (512, 512)

    img_medium = _make_jpeg_bytes(sensor_seed=101, scene_seed=2, width=400, height=320)
    res_medium = prnu_worker.extract_wavelet_prnu_residual(img_medium)
    assert res_medium.shape == (256, 256)


def test_prnu_same_phone_vs_different_phone_jpeg_pce() -> None:
    phone_a_photo1 = _make_jpeg_bytes(
        sensor_seed=4242, scene_seed=11, width=800, height=600, quality=85
    )
    phone_a_photo2 = _make_jpeg_bytes(
        sensor_seed=4242, scene_seed=99, width=800, height=600, quality=85
    )
    phone_b_photo = _make_jpeg_bytes(
        sensor_seed=7777, scene_seed=55, width=800, height=600, quality=85
    )

    res_a1 = prnu_worker.extract_wavelet_prnu_residual(phone_a_photo1)
    res_a2 = prnu_worker.extract_wavelet_prnu_residual(phone_a_photo2)
    res_b = prnu_worker.extract_wavelet_prnu_residual(phone_b_photo)

    same_phone_pce = prnu_worker.compute_pce(res_a1, res_a2)
    diff_phone_pce = prnu_worker.compute_pce(res_a1, res_b)

    assert same_phone_pce >= 60.0, f"Expected same-phone PCE >= 60, got {same_phone_pce}"
    assert diff_phone_pce < 15.0, f"Expected different-phone PCE < 15, got {diff_phone_pce}"
