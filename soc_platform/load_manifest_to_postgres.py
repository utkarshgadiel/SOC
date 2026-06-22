"""Load an ingestion run manifest into PostgreSQL metadata tables."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import psycopg


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True, help="Path to an ingestion manifest JSON file.")
    parser.add_argument("--dsn", required=True, help="PostgreSQL DSN.")
    return parser


def main() -> None:
    args = build_parser().parse_args()
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))

    with psycopg.connect(args.dsn) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO ingestion_runs (
                    run_id, dataset_archive, output_dir, started_at, finished_at,
                    limit_per_file, total_files, total_records, total_malicious_records
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (run_id) DO UPDATE SET
                    dataset_archive = EXCLUDED.dataset_archive,
                    output_dir = EXCLUDED.output_dir,
                    started_at = EXCLUDED.started_at,
                    finished_at = EXCLUDED.finished_at,
                    limit_per_file = EXCLUDED.limit_per_file,
                    total_files = EXCLUDED.total_files,
                    total_records = EXCLUDED.total_records,
                    total_malicious_records = EXCLUDED.total_malicious_records
                """,
                (
                    manifest["run_id"],
                    manifest["dataset_archive"],
                    manifest["output_dir"],
                    manifest["started_at"],
                    manifest["finished_at"],
                    manifest["limit_per_file"],
                    manifest["total_files"],
                    manifest["total_records"],
                    manifest["total_malicious_records"],
                ),
            )

            cur.execute("DELETE FROM ingestion_run_files WHERE run_id = %s", (manifest["run_id"],))

            for item in manifest["files"]:
                cur.execute(
                    """
                    INSERT INTO ingestion_run_files (
                        run_id, source_file, normalized_output, bulk_output,
                        topic_output, records, malicious_records
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        manifest["run_id"],
                        item["source_file"],
                        item["normalized_output"],
                        item["bulk_output"],
                        item["topic_output"],
                        item["records"],
                        item["malicious_records"],
                    ),
                )
        conn.commit()

    print(f"Loaded manifest {manifest['run_id']} into PostgreSQL")


if __name__ == "__main__":
    main()
