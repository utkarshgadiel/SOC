"""Query the Phase 2 feature store."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from soc_platform.feature_store import connect, fetch_events, fetch_overview


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db-path", type=Path, default=Path("output") / "feature_store.db")
    parser.add_argument("--overview", action="store_true", help="Print an overview instead of individual events.")
    parser.add_argument("--malicious-only", action="store_true", help="Return only malicious events.")
    parser.add_argument("--label-family", help="Filter by normalized label family.")
    parser.add_argument("--source-file", help="Filter by source file.")
    parser.add_argument("--destination-port", type=int, help="Filter by destination port.")
    parser.add_argument("--limit", type=int, default=10, help="Maximum number of events to return.")
    return parser


def main() -> None:
    args = build_parser().parse_args()
    conn = connect(args.db_path)

    if args.overview:
        print(json.dumps(fetch_overview(conn), indent=2, ensure_ascii=True, default=str))
    else:
        events = fetch_events(
            conn,
            malicious_only=args.malicious_only,
            label_family=args.label_family,
            source_file=args.source_file,
            destination_port=args.destination_port,
            limit=args.limit,
        )
        print(json.dumps(events, indent=2, ensure_ascii=True, default=str))

    conn.close()


if __name__ == "__main__":
    main()
