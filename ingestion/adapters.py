"""Input adapters for current and future ingestion sources."""

from __future__ import annotations

import csv
import json
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from ingestion.config import SUPPORTED_SUFFIX


@dataclass
class SourceRecord:
    row: dict[str, str]
    record_number: int
    source_file: str
    source_archive: str


def iter_zip_csv_records(zip_path: Path) -> Iterator[SourceRecord]:
    with zipfile.ZipFile(zip_path) as archive:
        for entry in archive.infolist():
            if entry.is_dir() or not entry.filename.lower().endswith(SUPPORTED_SUFFIX):
                continue

            with archive.open(entry, "r") as handle:
                reader = csv.DictReader((line.decode("utf-8-sig") for line in handle))
                for index, row in enumerate(reader, start=1):
                    yield SourceRecord(
                        row=row,
                        record_number=index,
                        source_file=entry.filename,
                        source_archive=zip_path.name,
                    )


def iter_directory_csv_records(input_dir: Path) -> Iterator[SourceRecord]:
    for path in sorted(input_dir.glob(f"*{SUPPORTED_SUFFIX}")):
        with path.open("r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            for index, row in enumerate(reader, start=1):
                yield SourceRecord(
                    row=row,
                    record_number=index,
                    source_file=path.name,
                    source_archive=input_dir.name,
                )


def iter_live_placeholder_records(_: Path) -> Iterator[SourceRecord]:
    raise NotImplementedError(
        "Live ingestion is not wired yet. When real data arrives, replace the placeholder adapter "
        "with the real connector for syslog, Kafka, API, or the provided live source."
    )


def iter_enterprise_jsonl_zip_records(zip_path: Path) -> Iterator[SourceRecord]:
    preferred_files = [
        "raw_dataset/gadiel_soc_enterprise/logs/security_events.jsonl",
        "gadiel_soc_enterprise/logs/security_events.jsonl",
    ]

    with zipfile.ZipFile(zip_path) as archive:
        entry = None
        for name in preferred_files:
            entry = archive.getinfo(name) if name in archive.namelist() else None
            if entry is not None:
                break

        if entry is None:
            for candidate in archive.infolist():
                if candidate.filename.endswith("security_events.jsonl"):
                    entry = candidate
                    break

        if entry is None:
            raise FileNotFoundError("Could not find security_events.jsonl in the provided zip archive.")

        with archive.open(entry, "r") as handle:
            for index, raw_line in enumerate(handle, start=1):
                line = raw_line.decode("utf-8").strip()
                if not line:
                    continue
                yield SourceRecord(
                    row=json.loads(line),
                    record_number=index,
                    source_file=entry.filename,
                    source_archive=zip_path.name,
                )
