"""GhostPrint v2 — Gate 5 OpenCTI & MISP STIX 2.1 Live Push Connectors."""

from __future__ import annotations

import os
from typing import Any

import httpx


async def push_stix_to_opencti(stix_bundle: dict[str, Any]) -> dict[str, Any]:
    url = os.getenv("OPENCTI_URL", "").strip()
    token = os.getenv("OPENCTI_TOKEN", "").strip()
    if not url or not token:
        raise RuntimeError("OPENCTI_URL and OPENCTI_TOKEN must be configured on the server.")

    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.post(
            f"{url.rstrip('/')}/graphql",
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            json={
                "query": (
                    "mutation ImportBundle($bundle: String!) "
                    "{ stixDomainObjectImportPush(file: $bundle) { id } }"
                ),
                "variables": {"bundle": stix_bundle},
            },
        )
        resp.raise_for_status()
        return dict(resp.json())


async def push_stix_to_misp(stix_bundle: dict[str, Any]) -> dict[str, Any]:
    url = os.getenv("MISP_URL", "").strip()
    api_key = os.getenv("MISP_API_KEY", "").strip()
    if not url or not api_key:
        raise RuntimeError("MISP_URL and MISP_API_KEY must be configured on the server.")

    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.post(
            f"{url.rstrip('/')}/events/upload_stix/2",
            headers={"Authorization": api_key, "Accept": "application/json"},
            json=stix_bundle,
        )
        resp.raise_for_status()
        return dict(resp.json())
