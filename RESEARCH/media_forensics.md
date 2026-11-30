# Research Brief: PRNU Camera Sensor DNA & JPEG DQT Forensics

## 1. Methodology
1. **PRNU Camera Sensor DNA (`workers/prnu/worker.py`):** Uses 2D Daubechies-4 (`db4`) wavelet denoising with local Wiener filtering on native-resolution center crops (no resizing/interpolation) and 2D FFT Normalized Cross-Correlation Peak-to-Correlation Energy (`PCE >= 60.0`).
2. **JPEG Quantization Table (DQT) Fingerprinting:** Even when platforms strip EXIF/APP1 metadata, the JPEG `0xFFDB` DQT tables remain embedded in the bitstream. Different camera firmware (Apple, Samsung, Pixel) and editing pipelines (Photoshop, GIMP, Pillow/libjpeg) use distinct luminance/chrominance quantization matrices.
3. **EXIF/XMP Anomaly Detection:** Scans `APP1` segments in RAM (`io.BytesIO`) for stripped-metadata signatures vs editing software markers (`Photoshop`, `GIMP`, `Lavf`).

## 2. Edge Cases & False-Positive Scenarios
- **Platform Re-encoding:** Telegram/WhatsApp/darknet markets that re-encode uploaded JPEGs at a uniform libjpeg quality (e.g., Q=75) overwrite the original camera DQT table with the platform's standard DQT table. Thus a DQT match alone only proves shared encoding pipeline/quality, not necessarily the same device—it must never exceed the single-category Bayesian cap.
- **Zero-Disk-Write Guarantee:** All DQT and EXIF/XMP parsing operates strictly on `bytes` / `io.BytesIO` in volatile RAM.
