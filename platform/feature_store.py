"""SQLite-backed historical feature store for Phase 2."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any


def connect(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = MEMORY")
    conn.execute("PRAGMA synchronous = OFF")
    conn.execute("PRAGMA temp_store = MEMORY")
    conn.execute("PRAGMA cache_size = -200000")
    return conn


def initialize_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS events (
            event_id TEXT PRIMARY KEY,
            source_file TEXT NOT NULL,
            record_number INTEGER NOT NULL,
            label_family TEXT NOT NULL,
            is_malicious INTEGER NOT NULL,
            raw_label TEXT NOT NULL,
            destination_port INTEGER,
            flow_duration INTEGER,
            total_forward_packets INTEGER,
            total_backward_packets INTEGER,
            total_length_of_forward_packets REAL,
            total_length_of_backward_packets REAL,
            flow_bytes_per_second REAL,
            flow_packets_per_second REAL,
            severity TEXT,
            event_json TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS file_summaries (
            source_file TEXT PRIMARY KEY,
            total_records INTEGER NOT NULL,
            malicious_records INTEGER NOT NULL,
            benign_records INTEGER NOT NULL,
            unique_label_families INTEGER NOT NULL,
            top_label_family TEXT,
            average_flow_duration REAL,
            average_flow_bytes_per_second REAL,
            average_flow_packets_per_second REAL
        );

        CREATE INDEX IF NOT EXISTS idx_events_label_family ON events(label_family);
        CREATE INDEX IF NOT EXISTS idx_events_is_malicious ON events(is_malicious);
        CREATE INDEX IF NOT EXISTS idx_events_source_file ON events(source_file);
        CREATE INDEX IF NOT EXISTS idx_events_destination_port ON events(destination_port);
        """
    )
    conn.commit()


def insert_event(conn: sqlite3.Connection, event: dict[str, Any]) -> None:
    metrics = event["metrics"]
    conn.execute(
        """
        INSERT OR REPLACE INTO events (
            event_id, source_file, record_number, label_family, is_malicious, raw_label,
            destination_port, flow_duration, total_forward_packets, total_backward_packets,
            total_length_of_forward_packets, total_length_of_backward_packets,
            flow_bytes_per_second, flow_packets_per_second, severity, event_json
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            event["event"]["id"],
            event["ingestion"]["source_file"],
            event["ingestion"]["record_number"],
            event["labels"]["family"],
            1 if event["labels"]["is_malicious"] else 0,
            event["labels"]["raw"],
            metrics.get("destination_port"),
            metrics.get("flow_duration"),
            metrics.get("total_forward_packets"),
            metrics.get("total_backward_packets"),
            metrics.get("total_length_of_forward_packets"),
            metrics.get("total_length_of_backward_packets"),
            metrics.get("flow_bytes_per_second"),
            metrics.get("flow_packets_per_second"),
            event["event"].get("severity"),
            json.dumps(event, ensure_ascii=True, default=str),
        ),
    )


def rebuild_file_summaries(conn: sqlite3.Connection) -> None:
    conn.execute("DELETE FROM file_summaries")
    conn.execute(
        """
        INSERT INTO file_summaries (
            source_file,
            total_records,
            malicious_records,
            benign_records,
            unique_label_families,
            top_label_family,
            average_flow_duration,
            average_flow_bytes_per_second,
            average_flow_packets_per_second
        )
        SELECT
            e.source_file,
            COUNT(*) AS total_records,
            SUM(CASE WHEN e.is_malicious = 1 THEN 1 ELSE 0 END) AS malicious_records,
            SUM(CASE WHEN e.is_malicious = 0 THEN 1 ELSE 0 END) AS benign_records,
            COUNT(DISTINCT e.label_family) AS unique_label_families,
            (
                SELECT e2.label_family
                FROM events e2
                WHERE e2.source_file = e.source_file
                GROUP BY e2.label_family
                ORDER BY COUNT(*) DESC, e2.label_family ASC
                LIMIT 1
            ) AS top_label_family,
            AVG(e.flow_duration) AS average_flow_duration,
            AVG(e.flow_bytes_per_second) AS average_flow_bytes_per_second,
            AVG(e.flow_packets_per_second) AS average_flow_packets_per_second
        FROM events e
        GROUP BY e.source_file
        """
    )
    conn.commit()


def fetch_events(
    conn: sqlite3.Connection,
    *,
    malicious_only: bool = False,
    label_family: str | None = None,
    source_file: str | None = None,
    destination_port: int | None = None,
    limit: int = 20,
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []

    if malicious_only:
        clauses.append("is_malicious = 1")
    if label_family:
        clauses.append("label_family = ?")
        params.append(label_family)
    if source_file:
        clauses.append("source_file = ?")
        params.append(source_file)
    if destination_port is not None:
        clauses.append("destination_port = ?")
        params.append(destination_port)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = (
        "SELECT event_json FROM events "
        f"{where_sql} "
        "ORDER BY is_malicious DESC, flow_bytes_per_second DESC, record_number ASC "
        "LIMIT ?"
    )
    params.append(limit)

    rows = conn.execute(sql, params).fetchall()
    return [json.loads(row["event_json"]) for row in rows]


def fetch_overview(conn: sqlite3.Connection) -> dict[str, Any]:
    totals = conn.execute(
        """
        SELECT
            COUNT(*) AS total_records,
            SUM(CASE WHEN is_malicious = 1 THEN 1 ELSE 0 END) AS malicious_records,
            COUNT(DISTINCT source_file) AS total_files,
            COUNT(DISTINCT label_family) AS total_label_families
        FROM events
        """
    ).fetchone()

    top_families = [
        dict(row)
        for row in conn.execute(
            """
            SELECT label_family, COUNT(*) AS records
            FROM events
            GROUP BY label_family
            ORDER BY records DESC, label_family ASC
            LIMIT 10
            """
        ).fetchall()
    ]

    top_ports = [
        dict(row)
        for row in conn.execute(
            """
            SELECT destination_port, COUNT(*) AS records
            FROM events
            WHERE destination_port IS NOT NULL
            GROUP BY destination_port
            ORDER BY records DESC, destination_port ASC
            LIMIT 10
            """
        ).fetchall()
    ]

    file_summaries = [dict(row) for row in conn.execute("SELECT * FROM file_summaries ORDER BY source_file").fetchall()]

    return {
        "totals": dict(totals),
        "top_label_families": top_families,
        "top_destination_ports": top_ports,
        "file_summaries": file_summaries,
    }
