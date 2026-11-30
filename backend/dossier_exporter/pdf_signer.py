"""GhostPrint v2 — Gate 5 Server-Side SHA-256 + Ed25519 Signed PDF Dossier Compiler."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas


@dataclass(frozen=True)
class SignedPdfArtifact:
    generated_utc: str
    document_sha256: str
    ed25519_signature_hex: str
    public_key_pem: str
    pdf_bytes: bytes


def load_or_generate_ed25519_key() -> Ed25519PrivateKey:
    env_key = os.getenv("GHOSTPRINT_ED25519_PRIVATE_KEY", "").strip()
    if env_key:
        pem_bytes = (
            env_key.encode("utf-8") if "BEGIN PRIVATE KEY" in env_key else base64.b64decode(env_key)
        )
        key = serialization.load_pem_private_key(pem_bytes, password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("GHOSTPRINT_ED25519_PRIVATE_KEY must be an Ed25519 private key.")
        return key
    return Ed25519PrivateKey.generate()


def compile_signed_dossier_pdf(
    case_code: str,
    title: str,
    bayesian_posterior: float,
    audit_records: list[dict[str, Any]],
) -> SignedPdfArtifact:
    private_key = load_or_generate_ed25519_key()
    public_pem = (
        private_key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )

    generated_utc = datetime.now(UTC).isoformat()
    manifest = json.dumps(
        {
            "case_code": case_code,
            "title": title,
            "generated_utc": generated_utc,
            "bayesian_posterior": bayesian_posterior,
            "audit_ids": [r.get("id") for r in audit_records],
            "audit_digests": [r.get("sha256_digest") for r in audit_records],
        },
        sort_keys=True,
    )
    document_sha256 = hashlib.sha256(manifest.encode("utf-8")).hexdigest()
    signature_hex = private_key.sign(manifest.encode("utf-8")).hex()

    buf = io.BytesIO()
    pdf = canvas.Canvas(buf, pagesize=A4)
    pdf.setFont("Helvetica-Bold", 14)
    pdf.drawString(42, 790, f"GhostPrint v2 — Signed Forensic Dossier ({case_code})")
    pdf.setFont("Helvetica", 10)
    pdf.drawString(42, 770, f"Title: {title}")
    pdf.drawString(
        42, 754, f"Generated UTC: {generated_utc} | Posterior: {bayesian_posterior:.1f}%"
    )
    pdf.setFont("Courier", 8)
    pdf.drawString(42, 734, f"MANIFEST SHA-256: {document_sha256}")
    pdf.drawString(42, 720, f"ED25519 SIG: {signature_hex[:64]}...")

    y = 690
    for rec in audit_records[:25]:
        pdf.drawString(
            42, y, f"{rec.get('id')} | {rec.get('disposition')} | {rec.get('sha256_digest')}"
        )
        y -= 14
        if y < 60:
            pdf.showPage()
            pdf.setFont("Courier", 8)
            y = 780

    pdf.save()
    return SignedPdfArtifact(
        generated_utc=generated_utc,
        document_sha256=document_sha256,
        ed25519_signature_hex=signature_hex,
        public_key_pem=public_pem,
        pdf_bytes=buf.getvalue(),
    )
