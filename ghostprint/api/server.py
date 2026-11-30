"""Lightweight FastAPI dashboard backend bound strictly to 127.0.0.1."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI

from ghostprint.storage.sqlite_store import LocalForensicStore

app = FastAPI(title="GhostPrint v3 Local Forensic API", version="3.0.0")


def _get_store() -> LocalForensicStore:
    db_path = os.environ.get("GHOSTPRINT_DB_PATH", "data/ghostprint_v3.db")
    return LocalForensicStore(Path(db_path))


@app.get("/api/v1/health")
def health() -> dict[str, str]:
    return {"status": "ok", "engine": "ghostprint-v3", "mode": "local-sqlite"}


@app.get("/api/v1/cases")
def list_cases() -> dict[str, list[dict[str, Any]]]:
    store = _get_store()
    try:
        rows = store.conn.execute("SELECT * FROM cases ORDER BY created_utc DESC").fetchall()
        return {"cases": [dict(r) for r in rows]}
    finally:
        store.close()


@app.get("/api/v1/custody/verify")
def verify_custody() -> dict[str, Any]:
    store = _get_store()
    try:
        valid, count = store.verify_custody_chain()
        return {"valid": valid, "records_verified": count}
    finally:
        store.close()
