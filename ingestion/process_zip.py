"""Convert zipped CICIDS CSV files into normalized NDJSON files."""

from __future__ import annotations

import argparse
import csv
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
import zipfile

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ingestion.config import (
    DEFAULT_INDEX_PREFIX,
    DEFAULT_OUTPUT_DIR,
    DEFAULT_TOPIC,
    SUPPORTED_SUFFIX,
)
from ingestion.normalize import normalize_record
from ingestion.storage import (
    append_opensearch_bulk,
    append_topic_envelope,
    build_run_manifest,
    write_run_manifest,
)


def event_json_line(event: dict[str, object]) -> str:
    return json.dumps(event, ensure_ascii=True, default=str) + "\n"


def iter_csv_entries(zip_path: Path):
    with zipfile.ZipFile(zip_path) as archive:
        for entry in archive.infolist():
            if entry.is_dir():
                continue
            if not entry.filename.lower().endswith(SUPPORTED_SUFFIX):
                continue
            yield archive, entry


def process_entry(
    zip_path: Path,
    output_dir: Path,
    entry: zipfile.ZipInfo,
    archive: zipfile.ZipFile,
    limit: int | None,
) -> dict[str, object]:
    output_path = output_dir / f"{Path(entry.filename).stem}.ndjson"
    bulk_path = output_dir / f"{Path(entry.filename).stem}.bulk.ndjson"
    topic_path = output_dir / f"{Path(entry.filename).stem}.topic.ndjson"
    count = 0
    malicious_count = 0

    with (
        archive.open(entry, "r") as handle,
        output_path.open("w", encoding="utf-8") as output_file,
        bulk_path.open("w", encoding="utf-8") as bulk_file,
        topic_path.open("w", encoding="utf-8") as topic_file,
    ):
        reader = csv.DictReader((line.decode("utf-8-sig") for line in handle))
        print(f"processing {entry.filename} ...")
        for index, row in enumerate(reader, start=1):
            if limit is not None and count >= limit:
                break
            event = normalize_record(
                row=row,
                source_archive=zip_path.name,
                source_file=entry.filename,
                record_number=index,
            )
            output_file.write(event_json_line(event))
            append_opensearch_bulk(bulk_file, event, index_prefix=DEFAULT_INDEX_PREFIX)
            append_topic_envelope(topic_file, event, topic=DEFAULT_TOPIC)
            if event["labels"]["is_malicious"]:
                malicious_count += 1
            count += 1
            if count % 50000 == 0:
                print(f"  {entry.filename}: {count} records")

    return {
        "source_file": entry.filename,
        "normalized_output": output_path.name,
        "bulk_output": bulk_path.name,
        "topic_output": topic_path.name,
        "records": count,
        "malicious_records": malicious_count,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zip-path", type=Path, required=True, help="Path to the dataset zip file.")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help="Directory for generated NDJSON files.",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Optional per-file record limit for quick testing.",
    )
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    args.output_dir.mkdir(parents=True, exist_ok=True)

    started_at = datetime.now(UTC)
    summaries: list[dict[str, object]] = []
    for archive, entry in iter_csv_entries(args.zip_path):
        summary = process_entry(args.zip_path, args.output_dir, entry, archive, args.limit)
        summaries.append(summary)

    finished_at = datetime.now(UTC)
    manifest = build_run_manifest(
        zip_path=args.zip_path,
        output_dir=args.output_dir,
        file_summaries=summaries,
        started_at=started_at,
        finished_at=finished_at,
        limit=args.limit,
    )
    manifest_path = write_run_manifest(args.output_dir, manifest)

    for summary in summaries:
        print(
            f"{summary['normalized_output']}: {summary['records']} records "
            f"({summary['malicious_records']} malicious)"
        )
    print(f"manifest: {manifest_path.name}")


if __name__ == "__main__":
    main()
