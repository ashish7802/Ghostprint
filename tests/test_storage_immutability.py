"""Forensic integrity tests for append-only Chain of Custody SQLite ledger."""

from __future__ import annotations

import sqlite3

import pytest

from ghostprint.storage.sqlite_store import LocalForensicStore


def test_custody_ledger_hash_chain_and_immutability_triggers() -> None:
    store = LocalForensicStore(":memory:")
    try:
        store.create_case("CASE-1", "Test Case", "VendorA")
        h1 = store.append_custody_event("CASE-1", "INGEST", "a" * 64, {"step": 1})
        h2 = store.append_custody_event("CASE-1", "ANALYZE", "b" * 64, {"step": 2})
        assert h1 != h2

        valid, count = store.verify_custody_chain()
        assert valid is True
        assert count == 2

        with pytest.raises(sqlite3.DatabaseError, match="IMMUTABILITY_VIOLATION"):
            store.conn.execute("UPDATE custody_ledger SET event_type = 'TAMPERED' WHERE id = 1")

        with pytest.raises(sqlite3.DatabaseError, match="IMMUTABILITY_VIOLATION"):
            store.conn.execute("DELETE FROM custody_ledger WHERE id = 1")
    finally:
        store.close()
