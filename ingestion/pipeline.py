"""Reusable ingestion pipeline orchestration."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Callable, Iterator

from ingestion.adapters import (
    SourceRecord,
    iter_enterprise_jsonl_zip_records,
    iter_directory_csv_records,
    iter_live_placeholder_records,
    iter_zip_csv_records,
)
from ingestion.config import DEFAULT_INDEX_PREFIX, DEFAULT_OUTPUT_DIR, DEFAULT_TOPIC
from ingestion.normalize import normalize_enterprise_record, normalize_record
from ingestion.storage import (
    append_opensearch_bulk,
    append_topic_envelope,
    build_run_manifest,
    write_run_manifest,
)
from ingestion.validation import validate_event_structure


SourceIteratorFactory = Callable[[Path], Iterator[SourceRecord]]

SOURCE_ADAPTERS: dict[str, SourceIteratorFactory] = {
    "zip_csv": iter_zip_csv_records,
    "filesystem_csv": iter_directory_csv_records,
    "enterprise_jsonl_zip": iter_enterprise_jsonl_zip_records,
    "live_placeholder": iter_live_placeholder_records,
}

NORMALIZERS = {
    "zip_csv": normalize_record,
    "filesystem_csv": normalize_record,
    "enterprise_jsonl_zip": normalize_enterprise_record,
}


def event_json_line(event: dict[str, object]) -> str:
    return json.dumps(event, ensure_ascii=True, default=str) + "\n"


def _new_summary(source_file: str) -> dict[str, object]:
    stem = Path(source_file).stem
    return {
        "source_file": source_file,
        "normalized_output": f"{stem}.ndjson",
        "bulk_output": f"{stem}.bulk.ndjson",
        "topic_output": f"{stem}.topic.ndjson",
        "records": 0,
        "malicious_records": 0,
        "validation_errors": 0,
    }


def run_ingestion(
    *,
    source_type: str,
    input_path: Path,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    topic: str = DEFAULT_TOPIC,
    index_prefix: str = DEFAULT_INDEX_PREFIX,
    limit: int | None = None,
) -> Path:
    if source_type not in SOURCE_ADAPTERS:
        raise ValueError(f"Unsupported source type: {source_type}")

    output_dir.mkdir(parents=True, exist_ok=True)
    adapter = SOURCE_ADAPTERS[source_type]
    normalizer = NORMALIZERS.get(source_type, normalize_record)
    started_at = datetime.now(UTC)

    summaries_by_file: dict[str, dict[str, object]] = {}
    normalized_handles = {}
    bulk_handles = {}
    topic_handles = {}

    processed_total = 0
    try:
        for record in adapter(input_path):
            summary = summaries_by_file.setdefault(record.source_file, _new_summary(record.source_file))
            file_processed = int(summary["records"])
            if limit is not None and file_processed >= limit:
                continue

            if record.source_file not in normalized_handles:
                stem = Path(record.source_file).stem
                normalized_handles[record.source_file] = (output_dir / f"{stem}.ndjson").open("w", encoding="utf-8")
                bulk_handles[record.source_file] = (output_dir / f"{stem}.bulk.ndjson").open("w", encoding="utf-8")
                topic_handles[record.source_file] = (output_dir / f"{stem}.topic.ndjson").open("w", encoding="utf-8")
                print(f"processing {record.source_file} ...")

            event = normalizer(
                row=record.row,
                source_archive=record.source_archive,
                source_file=record.source_file,
                record_number=record.record_number,
            )
            validation_errors = validate_event_structure(event)
            if validation_errors:
                summary["validation_errors"] = int(summary["validation_errors"]) + len(validation_errors)

            normalized_handles[record.source_file].write(event_json_line(event))
            append_opensearch_bulk(bulk_handles[record.source_file], event, index_prefix=index_prefix)
            append_topic_envelope(topic_handles[record.source_file], event, topic=topic)

            summary["records"] = file_processed + 1
            if event["labels"]["is_malicious"]:
                summary["malicious_records"] = int(summary["malicious_records"]) + 1

            processed_total += 1
            if processed_total % 50000 == 0:
                print(f"  total processed: {processed_total}")
    finally:
        for handle_group in (normalized_handles, bulk_handles, topic_handles):
            for handle in handle_group.values():
                handle.close()

    finished_at = datetime.now(UTC)
    summaries = list(summaries_by_file.values())
    manifest = build_run_manifest(
        zip_path=input_path,
        output_dir=output_dir,
        file_summaries=summaries,
        started_at=started_at,
        finished_at=finished_at,
        limit=limit,
    )
    manifest["source_type"] = source_type
    manifest_path = write_run_manifest(output_dir, manifest)

    for summary in summaries:
        print(
            f"{summary['normalized_output']}: {summary['records']} records "
            f"({summary['malicious_records']} malicious, {summary['validation_errors']} validation issues)"
        )
    print(f"manifest: {manifest_path.name}")
    return manifest_path
