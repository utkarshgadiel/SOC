"""Inspect recent Phase 3 audit log entries."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from soc_platform.autonomous_ops import connect_audit_db, initialize_audit_schema, load_audit_entries


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--audit-db",
        type=Path,
        default=Path("output") / "autonomous_ops.db",
        help="SQLite audit database path.",
    )
    parser.add_argument("--limit", type=int, default=10, help="Number of audit entries to show.")
    return parser


def main() -> None:
    args = build_parser().parse_args()
    conn = connect_audit_db(args.audit_db)
    initialize_audit_schema(conn)
    print(json.dumps(load_audit_entries(conn, limit=args.limit), indent=2, ensure_ascii=True, default=str))
    conn.close()


if __name__ == "__main__":
    main()
