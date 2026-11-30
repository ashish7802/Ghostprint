"""RAM-Only Wavelet (db4) Wiener PRNU Camera Sensor DNA Extractor & PCE."""

from __future__ import annotations

import io
from typing import Any

import numpy as np
import pywt
from PIL import Image

PCE_MATCH_THRESHOLD = 60.0


def _native_center_crop(img: Image.Image) -> np.ndarray[Any, Any]:
    """Extract a strict native-resolution center crop without any resizing/interpolation."""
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


def extract_wavelet_prnu_residual(image_bytes: bytes) -> np.ndarray[Any, Any]:
    """Extract high-pass silicon PRNU noise residual using 2D Daubechies-4 wavelet denoising."""
    stream = io.BytesIO(image_bytes)
    try:
        with Image.open(stream) as img:
            gray = _native_center_crop(img)
    finally:
        size = stream.getbuffer().nbytes
        if size > 0:
            stream.seek(0)
            stream.write(b"\x00" * size)
        stream.seek(0)
        stream.truncate(0)
        stream.close()

    h, w = gray.shape
    level = min(3, pywt.dwt_max_level(min(h, w), "db4"))
    coeffs = pywt.wavedec2(gray, wavelet="db4", level=level)
    approx, *details = coeffs
    denoised_details = []
    sigma_sq = 4.0
    for c_h, c_v, c_d in details:

        def _wiener(band: np.ndarray[Any, Any]) -> np.ndarray[Any, Any]:
            local_var = np.maximum(band**2 - sigma_sq, 0.0)
            return np.asarray(band * (local_var / (local_var + sigma_sq + 1e-6)), dtype=np.float32)

        denoised_details.append((_wiener(c_h), _wiener(c_v), _wiener(c_d)))

    denoised = pywt.waverec2([approx, *denoised_details], wavelet="db4")[:h, :w]
    residual = gray - denoised
    residual -= np.mean(residual, axis=1, keepdims=True)
    residual -= np.mean(residual, axis=0, keepdims=True)
    return np.asarray(residual, dtype=np.float32)


def _center_align_pair(
    res_a: np.ndarray[Any, Any], res_b: np.ndarray[Any, Any]
) -> tuple[np.ndarray[Any, Any], np.ndarray[Any, Any]]:
    h = min(res_a.shape[0], res_b.shape[0])
    w = min(res_a.shape[1], res_b.shape[1])

    def _crop(arr: np.ndarray[Any, Any]) -> np.ndarray[Any, Any]:
        ah, aw = arr.shape
        top = (ah - h) // 2
        left = (aw - w) // 2
        return arr[top : top + h, left : left + w]

    return _crop(res_a), _crop(res_b)


def compute_pce(res_a: np.ndarray[Any, Any], res_b: np.ndarray[Any, Any]) -> float:
    """Compute 2D FFT normalized cross-correlation Peak-to-Correlation Energy (PCE)."""
    a, b = _center_align_pair(res_a, res_b)
    a = a - np.mean(a)
    b = b - np.mean(b)
    h, w = a.shape

    fa = np.fft.rfft2(a)
    fb = np.fft.rfft2(b)
    cc = np.fft.irfft2(fa * np.conj(fb), s=(h, w))

    norm = float(np.sqrt(np.sum(a**2) * np.sum(b**2))) + 1e-12
    cc_norm = cc / norm

    peak_val = float(cc_norm[0, 0])
    signed_peak_sq = peak_val * abs(peak_val)

    mask = np.ones((h, w), dtype=bool)
    for dy in range(-5, 6):
        for dx in range(-5, 6):
            mask[dy % h, dx % w] = False

    energy = float(np.mean(cc_norm[mask] ** 2)) + 1e-12
    return round(float(signed_peak_sq / energy), 2)
