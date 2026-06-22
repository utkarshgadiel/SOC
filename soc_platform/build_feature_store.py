"""Build a SQLite feature store from Phase 1 NDJSON outputs."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from soc_platform.feature_store import connect, initialize_schema, insert_event, rebuild_file_summaries


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-dir", type=Path, default=Path("output"), help="Directory containing NDJSON files.")
    parser.add_argument(
        "--db-path",
        type=Path,
        default=Path("output") / "feature_store.db",
        help="SQLite database path for the feature store.",
    )
    return parser


def iter_event_files(input_dir: Path):
    for path in sorted(input_dir.glob("*.ndjson")):
        if path.name.endswith(".bulk.ndjson") or path.name.endswith(".topic.ndjson"):
            continue
        yield path


def main() -> None:
    args = build_parser().parse_args()
    args.db_path.parent.mkdir(parents=True, exist_ok=True)

    conn = connect(args.db_path)
    initialize_schema(conn)
    conn.execute("DELETE FROM events")
    conn.commit()

    total = 0
    for path in iter_event_files(args.input_dir):
        print(f"loading {path.name} ...")
        with path.open("r", encoding="utf-8") as handle:
            for line_number, line in enumerate(handle, start=1):
                event = json.loads(line)
                insert_event(conn, event)
                total += 1
                if total % 100000 == 0:
                    conn.commit()
                    print(f"  loaded {total} events")
        conn.commit()

    rebuild_file_summaries(conn)
    conn.close()
    print(f"feature store ready: {args.db_path} ({total} events)")


if __name__ == "__main__":
    main()
