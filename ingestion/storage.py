"""Storage adapters for Phase 1 local development outputs."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any, TextIO


def _json_line(payload: dict[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=True, default=str) + "\n"


def append_opensearch_bulk(handle: TextIO, event: dict[str, Any], index_prefix: str) -> None:
    family = event["labels"]["family"]
    action = {
        "index": {
            "_index": f"{index_prefix}-{family}",
            "_id": event["event"]["id"],
        }
    }
    handle.write(_json_line(action))
    handle.write(_json_line(event))


def append_topic_envelope(handle: TextIO, event: dict[str, Any], topic: str) -> None:
    envelope = {
        "topic": topic,
        "key": event["event"]["id"],
        "value": event,
    }
    handle.write(_json_line(envelope))


def build_run_manifest(
    zip_path: Path,
    output_dir: Path,
    file_summaries: list[dict[str, object]],
    started_at: datetime,
    finished_at: datetime,
    limit: int | None,
) -> dict[str, Any]:
    total_records = sum(int(item["records"]) for item in file_summaries)
    total_malicious = sum(int(item["malicious_records"]) for item in file_summaries)
    return {
        "run_id": started_at.strftime("%Y%m%dT%H%M%SZ"),
        "dataset_archive": zip_path.name,
        "output_dir": str(output_dir),
        "started_at": started_at.isoformat(),
        "finished_at": finished_at.isoformat(),
        "limit_per_file": limit,
        "total_files": len(file_summaries),
        "total_records": total_records,
        "total_malicious_records": total_malicious,
        "files": file_summaries,
    }


def write_run_manifest(output_dir: Path, manifest: dict[str, Any]) -> Path:
    path = output_dir / f"ingestion-run-{manifest['run_id']}.json"
    path.write_text(json.dumps(manifest, indent=2, ensure_ascii=True, default=str), encoding="utf-8")
    return path
