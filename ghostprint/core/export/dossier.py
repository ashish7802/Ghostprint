"""Ed25519-signed forensic PDF dossier & STIX 2.1 bundle exporter."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas

from ghostprint.core.fusion.bayesian import FusionVerdict
from ghostprint.plugins.base import SignalResult


@dataclass(frozen=True)
class SignedDossier:
    case_id: str
    pdf_bytes: bytes
    pdf_sha256: str
    signature_b64: str
    public_key_pem: str
    generated_utc: str


def export_signed_pdf_dossier(
    case_id: str,
    target: str,
    verdict: FusionVerdict,
    signals: list[SignalResult],
    *,
    private_key: Ed25519PrivateKey | None = None,
) -> SignedDossier:
    """Render a deterministic forensic PDF dossier and sign its SHA-256 with Ed25519."""
    key = private_key or Ed25519PrivateKey.generate()
    now_utc = datetime.now(UTC).isoformat()

    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=letter)
    c.setFont("Helvetica-Bold", 14)
    c.drawString(50, 750, f"GhostPrint v3 Forensic Dossier — {case_id}")
    c.setFont("Helvetica", 10)
    c.drawString(50, 730, f"Target: {target}")
    c.drawString(50, 715, f"Generated (UTC): {now_utc}")
    c.drawString(
        50,
        700,
        f"Bayesian Posterior: {verdict.posterior_pct:.2f}% ({verdict.verdict_label})",
    )
    c.drawString(
        50,
        685,
        f"Active Signal Categories: {verdict.active_categories} | "
        f"Single-Category Capped: {verdict.single_category_capped}",
    )

    y = 655
    c.setFont("Helvetica-Bold", 11)
    c.drawString(50, y, "Signal Breakdown:")
    y -= 18
    c.setFont("Helvetica", 9)
    for sig in signals:
        c.drawString(
            55,
            y,
            f"- [{sig.category.value}] score={sig.score:.3f} mult={sig.weight_multiplier:.2f} | "
            f"{sig.explanation[:80]}",
        )
        y -= 15
        if y < 60:
            c.showPage()
            y = 750

    c.save()
    pdf_bytes = buf.getvalue()
    pdf_sha256 = hashlib.sha256(pdf_bytes).hexdigest()
    sig_bytes = key.sign(pdf_sha256.encode("ascii"))
    pub_pem = (
        key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("ascii")
    )

    return SignedDossier(
        case_id=case_id,
        pdf_bytes=pdf_bytes,
        pdf_sha256=pdf_sha256,
        signature_b64=base64.b64encode(sig_bytes).decode("ascii"),
        public_key_pem=pub_pem,
        generated_utc=now_utc,
    )


def verify_dossier_signature(dossier: SignedDossier) -> bool:
    """Verify Ed25519 signature over the dossier PDF SHA-256."""
    pub = serialization.load_pem_public_key(dossier.public_key_pem.encode("ascii"))
    if not isinstance(pub, Ed25519PublicKey):
        return False
    computed_sha = hashlib.sha256(dossier.pdf_bytes).hexdigest()
    if computed_sha != dossier.pdf_sha256:
        return False
    pub.verify(base64.b64decode(dossier.signature_b64), dossier.pdf_sha256.encode("ascii"))
    return True


def build_stix21_bundle(
    case_id: str,
    target: str,
    verdict: FusionVerdict,
    indicators: list[str],
) -> dict[str, Any]:
    """Build a STIX 2.1 JSON bundle compatible with OpenCTI / MISP."""
    now_utc = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    actor_id = f"threat-actor--{uuid.uuid5(uuid.NAMESPACE_DNS, f'{case_id}:{target}')}"
    objects: list[dict[str, Any]] = [
        {
            "type": "threat-actor",
            "spec_version": "2.1",
            "id": actor_id,
            "created": now_utc,
            "modified": now_utc,
            "name": target,
            "description": (
                f"GhostPrint v3 attribution verdict={verdict.verdict_label} "
                f"posterior={verdict.posterior_pct:.2f}%"
            ),
            "confidence": int(round(verdict.posterior_pct)),
        }
    ]
    for ind in indicators:
        ind_id = f"indicator--{uuid.uuid5(uuid.NAMESPACE_DNS, f'{case_id}:{ind}')}"
        rel_id = f"relationship--{uuid.uuid5(uuid.NAMESPACE_DNS, f'{actor_id}:{ind_id}')}"
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": ind_id,
                "created": now_utc,
                "modified": now_utc,
                "name": ind,
                "pattern": f"[artifact:payload_bin = '{ind}']",
                "pattern_type": "stix",
                "valid_from": now_utc,
            }
        )
        objects.append(
            {
                "type": "relationship",
                "spec_version": "2.1",
                "id": rel_id,
                "created": now_utc,
                "modified": now_utc,
                "relationship_type": "indicates",
                "source_ref": ind_id,
                "target_ref": actor_id,
            }
        )

    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid5(uuid.NAMESPACE_DNS, case_id + now_utc)}",
        "objects": objects,
    }


def export_stix21_json(
    case_id: str,
    target: str,
    verdict: FusionVerdict,
    indicators: list[str],
) -> str:
    """Serialize STIX 2.1 bundle to deterministic formatted JSON."""
    return json.dumps(build_stix21_bundle(case_id, target, verdict, indicators), indent=2)
