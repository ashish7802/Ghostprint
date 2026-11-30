"""Local Mode storage: SQLite with append-only Chain of Custody triggers + NetworkX graph."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import networkx as nx


class ImmutabilityViolationError(RuntimeError):
    """Raised when an UPDATE or DELETE is attempted on the append-only custody ledger."""


class LocalForensicStore:
    """SQLite + NetworkX local forensic database (zero Docker required)."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        if self._db_path != ":memory:":
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self._db_path)
        self.conn.row_factory = sqlite3.Row
        self.graph: nx.MultiDiGraph = nx.MultiDiGraph()
        self._init_schema()

    def _init_schema(self) -> None:
        cur = self.conn.cursor()
        cur.executescript(
            """
            CREATE TABLE IF NOT EXISTS cases (
                case_id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                primary_alias TEXT NOT NULL,
                created_utc TEXT NOT NULL,
                metadata_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS graph_nodes (
                node_id TEXT PRIMARY KEY,
                case_id TEXT NOT NULL,
                label TEXT NOT NULL,
                node_type TEXT NOT NULL,
                metadata_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS graph_edges (
                edge_id TEXT PRIMARY KEY,
                case_id TEXT NOT NULL,
                source_id TEXT NOT NULL,
                target_id TEXT NOT NULL,
                relation TEXT NOT NULL,
                signal_category TEXT NOT NULL,
                score REAL NOT NULL,
                metadata_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS custody_ledger (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id TEXT NOT NULL,
                timestamp_utc TEXT NOT NULL,
                event_type TEXT NOT NULL,
                artifact_sha256 TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                prev_record_hash TEXT NOT NULL,
                record_hash TEXT NOT NULL
            );

            CREATE TRIGGER IF NOT EXISTS trg_custody_no_update
            BEFORE UPDATE ON custody_ledger
            BEGIN
                SELECT RAISE(ABORT, 'IMMUTABILITY_VIOLATION: custody_ledger is append-only');
            END;

            CREATE TRIGGER IF NOT EXISTS trg_custody_no_delete
            BEFORE DELETE ON custody_ledger
            BEGIN
                SELECT RAISE(ABORT, 'IMMUTABILITY_VIOLATION: custody_ledger is append-only');
            END;
            """
        )
        self.conn.commit()

    def create_case(
        self,
        case_id: str,
        title: str,
        primary_alias: str,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        now = datetime.now(UTC).isoformat()
        self.conn.execute(
            "INSERT OR IGNORE INTO cases "
            "(case_id, title, primary_alias, created_utc, metadata_json) "
            "VALUES (?, ?, ?, ?, ?)",
            (case_id, title, primary_alias, now, json.dumps(metadata or {}, sort_keys=True)),
        )
        self.conn.commit()

    def update_case_metadata(self, case_id: str, metadata: dict[str, Any]) -> None:
        self.conn.execute(
            "UPDATE cases SET metadata_json = ? WHERE case_id = ?",
            (json.dumps(metadata, sort_keys=True), case_id),
        )
        self.conn.commit()

    def get_case(self, case_id: str) -> dict[str, Any] | None:
        row = self.conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
        if row is None:
            return None
        item = dict(row)
        item["metadata"] = json.loads(str(item.pop("metadata_json", "{}")))
        return item

    def list_cases(self) -> list[dict[str, Any]]:
        rows = self.conn.execute("SELECT * FROM cases ORDER BY created_utc DESC").fetchall()
        result: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["metadata"] = json.loads(str(item.pop("metadata_json", "{}")))
            result.append(item)
        return result

    def add_node(
        self,
        case_id: str,
        node_id: str,
        label: str,
        node_type: str,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        meta = metadata or {}
        self.conn.execute(
            "INSERT OR REPLACE INTO graph_nodes "
            "(node_id, case_id, label, node_type, metadata_json) VALUES (?, ?, ?, ?, ?)",
            (node_id, case_id, label, node_type, json.dumps(meta, sort_keys=True)),
        )
        self.conn.commit()
        self.graph.add_node(node_id, case_id=case_id, label=label, node_type=node_type, **meta)

    def add_edge(  # noqa: PLR0917
        self,
        case_id: str,
        edge_id: str,
        source_id: str,
        target_id: str,
        relation: str,
        signal_category: str,
        score: float,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        meta = metadata or {}
        self.conn.execute(
            "INSERT OR REPLACE INTO graph_edges "
            "(edge_id, case_id, source_id, target_id, relation, signal_category, score, "
            "metadata_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                edge_id,
                case_id,
                source_id,
                target_id,
                relation,
                signal_category,
                score,
                json.dumps(meta, sort_keys=True),
            ),
        )
        self.conn.commit()
        self.graph.add_edge(
            source_id,
            target_id,
            key=edge_id,
            case_id=case_id,
            relation=relation,
            signal_category=signal_category,
            score=score,
            **meta,
        )

    def append_custody_event(
        self,
        case_id: str,
        event_type: str,
        artifact_sha256: str,
        payload: dict[str, Any],
    ) -> str:
        """Append a hash-chained record to the immutable custody_ledger."""
        cur = self.conn.execute("SELECT record_hash FROM custody_ledger ORDER BY id DESC LIMIT 1")
        row = cur.fetchone()
        prev_hash = str(row["record_hash"]) if row is not None else "0" * 64
        now = datetime.now(UTC).isoformat()
        canonical_payload = json.dumps(payload, sort_keys=True)
        preimage = f"{case_id}|{now}|{event_type}|{artifact_sha256}|{canonical_payload}|{prev_hash}"
        record_hash = hashlib.sha256(preimage.encode("utf-8")).hexdigest()
        self.conn.execute(
            "INSERT INTO custody_ledger "
            "(case_id, timestamp_utc, event_type, artifact_sha256, payload_json, "
            "prev_record_hash, record_hash) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (case_id, now, event_type, artifact_sha256, canonical_payload, prev_hash, record_hash),
        )
        self.conn.commit()
        return record_hash

    def verify_custody_chain(self) -> tuple[bool, int]:
        """Verify the entire SHA-256 hash chain in custody_ledger."""
        rows = self.conn.execute("SELECT * FROM custody_ledger ORDER BY id ASC").fetchall()
        expected_prev = "0" * 64
        for row in rows:
            if row["prev_record_hash"] != expected_prev:
                return False, int(row["id"])
            preimage = (
                f"{row['case_id']}|{row['timestamp_utc']}|{row['event_type']}|"
                f"{row['artifact_sha256']}|{row['payload_json']}|{expected_prev}"
            )
            computed = hashlib.sha256(preimage.encode("utf-8")).hexdigest()
            if computed != row["record_hash"]:
                return False, int(row["id"])
            expected_prev = computed
        return True, len(rows)

    def close(self) -> None:
        self.conn.close()
