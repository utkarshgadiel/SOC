"""Generate AI-ready investigation context from the Phase 2 feature store."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from soc_platform.feature_store import connect, fetch_events


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db-path", type=Path, default=Path("output") / "feature_store.db")
    parser.add_argument("--label-family", help="Focus the investigation on one label family.")
    parser.add_argument("--source-file", help="Focus the investigation on one source file.")
    parser.add_argument("--destination-port", type=int, help="Focus the investigation on one destination port.")
    parser.add_argument("--limit", type=int, default=25, help="Maximum number of sample events to include.")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("output") / "investigation_context.json",
        help="Where to write the generated context JSON.",
    )
    return parser


def main() -> None:
    args = build_parser().parse_args()
    conn = connect(args.db_path)

    sample_events = fetch_events(
        conn,
        malicious_only=True,
        label_family=args.label_family,
        source_file=args.source_file,
        destination_port=args.destination_port,
        limit=args.limit,
    )

    counts_row = conn.execute(
        """
        SELECT
            COUNT(*) AS total_records,
            SUM(CASE WHEN is_malicious = 1 THEN 1 ELSE 0 END) AS malicious_records,
            AVG(flow_bytes_per_second) AS avg_flow_bytes_per_second,
            AVG(flow_packets_per_second) AS avg_flow_packets_per_second,
            AVG(flow_duration) AS avg_flow_duration
        FROM events
        WHERE (? IS NULL OR label_family = ?)
          AND (? IS NULL OR source_file = ?)
          AND (? IS NULL OR destination_port = ?)
        """,
        (
            args.label_family,
            args.label_family,
            args.source_file,
            args.source_file,
            args.destination_port,
            args.destination_port,
        ),
    ).fetchone()

    top_ports = [
        dict(row)
        for row in conn.execute(
            """
            SELECT destination_port, COUNT(*) AS records
            FROM events
            WHERE is_malicious = 1
              AND (? IS NULL OR label_family = ?)
              AND (? IS NULL OR source_file = ?)
              AND (? IS NULL OR destination_port = ?)
            GROUP BY destination_port
            ORDER BY records DESC, destination_port ASC
            LIMIT 5
            """,
            (
                args.label_family,
                args.label_family,
                args.source_file,
                args.source_file,
                args.destination_port,
                args.destination_port,
            ),
        ).fetchall()
    ]

    top_sources = [
        dict(row)
        for row in conn.execute(
            """
            SELECT source_file, COUNT(*) AS records
            FROM events
            WHERE is_malicious = 1
              AND (? IS NULL OR label_family = ?)
              AND (? IS NULL OR source_file = ?)
              AND (? IS NULL OR destination_port = ?)
            GROUP BY source_file
            ORDER BY records DESC, source_file ASC
            LIMIT 5
            """,
            (
                args.label_family,
                args.label_family,
                args.source_file,
                args.source_file,
                args.destination_port,
                args.destination_port,
            ),
        ).fetchall()
    ]

    context = {
        "filters": {
            "label_family": args.label_family,
            "source_file": args.source_file,
            "destination_port": args.destination_port,
        },
        "summary": dict(counts_row),
        "top_malicious_destination_ports": top_ports,
        "top_malicious_source_files": top_sources,
        "sample_events": sample_events,
    }

    args.output.write_text(json.dumps(context, indent=2, ensure_ascii=True, default=str), encoding="utf-8")
    conn.close()
    print(f"investigation context written to {args.output}")


if __name__ == "__main__":
    main()
