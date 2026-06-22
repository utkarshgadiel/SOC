"""Safe playbook execution and audit logging for Phase 3."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


ALLOWED_ACTIONS = {
    "block_destination_port",
    "raise_priority_alert",
    "open_investigation_ticket",
    "recommend_rate_limit",
}


def connect_audit_db(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA synchronous = NORMAL")
    return conn


def initialize_audit_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS playbook_runs (
            run_id TEXT PRIMARY KEY,
            created_at TIMESTAMPTZ NOT NULL,
            mode TEXT NOT NULL,
            playbook_name TEXT NOT NULL,
            status TEXT NOT NULL,
            context_file TEXT NOT NULL,
            summary_json TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id TEXT NOT NULL,
            step_number INTEGER NOT NULL,
            action_name TEXT NOT NULL,
            action_status TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL,
            actor TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            previous_hash TEXT,
            entry_hash TEXT NOT NULL,
            FOREIGN KEY (run_id) REFERENCES playbook_runs(run_id)
        );

        CREATE INDEX IF NOT EXISTS idx_audit_log_run_id ON audit_log(run_id);
        """
    )
    conn.commit()


def choose_playbook_actions(context: dict[str, Any]) -> list[dict[str, Any]]:
    top_ports = context.get("top_malicious_destination_ports") or []
    label_family = context.get("filters", {}).get("label_family") or "unknown"
    summary = context.get("summary", {})
    malicious_records = summary.get("malicious_records") or 0

    actions: list[dict[str, Any]] = []

    if top_ports:
        actions.append(
            {
                "action_name": "block_destination_port",
                "parameters": {
                    "destination_port": top_ports[0]["destination_port"],
                    "reason": f"High malicious concentration for {label_family}",
                },
            }
        )

    actions.append(
        {
            "action_name": "raise_priority_alert",
            "parameters": {
                "severity": "high" if malicious_records and malicious_records > 5000 else "medium",
                "reason": f"Malicious activity detected for {label_family}",
            },
        }
    )

    actions.append(
        {
            "action_name": "open_investigation_ticket",
            "parameters": {
                "title": f"Investigate {label_family} activity",
                "sample_size": len(context.get("sample_events", [])),
            },
        }
    )

    if top_ports:
        actions.append(
            {
                "action_name": "recommend_rate_limit",
                "parameters": {
                    "destination_port": top_ports[0]["destination_port"],
                    "strategy": "temporary network throttling",
                },
            }
        )

    return actions


def validate_actions(actions: list[dict[str, Any]]) -> None:
    for action in actions:
        name = action["action_name"]
        if name not in ALLOWED_ACTIONS:
            raise ValueError(f"Unsupported action: {name}")


def execute_action(action: dict[str, Any], mode: str) -> dict[str, Any]:
    parameters = action["parameters"]
    if mode == "dry-run":
        status = "simulated"
    elif mode == "approved":
        status = "approved_for_execution"
    elif mode == "execute":
        status = "executed"
    else:
        raise ValueError(f"Unsupported mode: {mode}")

    return {
        "action_name": action["action_name"],
        "action_status": status,
        "result": {
            "message": f"{action['action_name']} {status.replace('_', ' ')}",
            "parameters": parameters,
        },
    }


def _hash_entry(previous_hash: str | None, payload: dict[str, Any]) -> str:
    serialized = json.dumps(
        {
            "previous_hash": previous_hash,
            "payload": payload,
        },
        sort_keys=True,
        ensure_ascii=True,
        default=str,
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def record_playbook_run(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    created_at: str,
    mode: str,
    playbook_name: str,
    status: str,
    context_file: str,
    summary: dict[str, Any],
) -> None:
    conn.execute(
        """
        INSERT OR REPLACE INTO playbook_runs (
            run_id, created_at, mode, playbook_name, status, context_file, summary_json
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            run_id,
            created_at,
            mode,
            playbook_name,
            status,
            context_file,
            json.dumps(summary, ensure_ascii=True, default=str),
        ),
    )
    conn.commit()


def append_audit_entries(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    actor: str,
    action_results: list[dict[str, Any]],
) -> None:
    row = conn.execute("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    previous_hash = row["entry_hash"] if row else None

    for step_number, result in enumerate(action_results, start=1):
        created_at = datetime.now(UTC).isoformat()
        payload = {
            "run_id": run_id,
            "step_number": step_number,
            "action_name": result["action_name"],
            "action_status": result["action_status"],
            "result": result["result"],
            "created_at": created_at,
            "actor": actor,
        }
        entry_hash = _hash_entry(previous_hash, payload)
        conn.execute(
            """
            INSERT INTO audit_log (
                run_id, step_number, action_name, action_status, created_at,
                actor, payload_json, previous_hash, entry_hash
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                run_id,
                step_number,
                result["action_name"],
                result["action_status"],
                created_at,
                actor,
                json.dumps(payload, ensure_ascii=True, default=str),
                previous_hash,
                entry_hash,
            ),
        )
        previous_hash = entry_hash

    conn.commit()


def load_audit_entries(conn: sqlite3.Connection, limit: int = 20) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT run_id, step_number, action_name, action_status, created_at, actor, previous_hash, entry_hash, payload_json
        FROM audit_log
        ORDER BY id DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()
    results = []
    for row in rows:
        item = dict(row)
        item["payload"] = json.loads(item.pop("payload_json"))
        results.append(item)
    return results


def build_playbook_summary(
    *,
    run_id: str,
    mode: str,
    playbook_name: str,
    context_file: str,
    actions: list[dict[str, Any]],
    action_results: list[dict[str, Any]],
) -> dict[str, Any]:
    return {
        "run_id": run_id,
        "mode": mode,
        "playbook_name": playbook_name,
        "context_file": context_file,
        "total_actions": len(actions),
        "actions": actions,
        "action_results": action_results,
    }
