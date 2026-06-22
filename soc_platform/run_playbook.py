"""Run a safe Phase 3 response playbook against investigation context."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from soc_platform.autonomous_ops import (
    append_audit_entries,
    build_playbook_summary,
    choose_playbook_actions,
    connect_audit_db,
    execute_action,
    initialize_audit_schema,
    record_playbook_run,
    validate_actions,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--context-file", type=Path, required=True, help="Investigation context JSON file.")
    parser.add_argument(
        "--audit-db",
        type=Path,
        default=Path("output") / "autonomous_ops.db",
        help="SQLite audit database path.",
    )
    parser.add_argument(
        "--mode",
        choices=["dry-run", "approved", "execute"],
        default="dry-run",
        help="Playbook execution mode.",
    )
    parser.add_argument("--actor", default="anushka_phase3", help="Actor name recorded in the audit log.")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("output") / "playbook_result.json",
        help="Where to write the playbook result JSON.",
    )
    return parser


def main() -> None:
    args = build_parser().parse_args()
    context = json.loads(args.context_file.read_text(encoding="utf-8"))
    run_id = datetime.now(UTC).strftime("playbook-%Y%m%dT%H%M%SZ")
    created_at = datetime.now(UTC).isoformat()
    playbook_name = f"{context.get('filters', {}).get('label_family') or 'generic'}_response_playbook"

    actions = choose_playbook_actions(context)
    validate_actions(actions)
    action_results = [execute_action(action, args.mode) for action in actions]

    summary = build_playbook_summary(
        run_id=run_id,
        mode=args.mode,
        playbook_name=playbook_name,
        context_file=str(args.context_file),
        actions=actions,
        action_results=action_results,
    )

    conn = connect_audit_db(args.audit_db)
    initialize_audit_schema(conn)
    record_playbook_run(
        conn,
        run_id=run_id,
        created_at=created_at,
        mode=args.mode,
        playbook_name=playbook_name,
        status="completed",
        context_file=str(args.context_file),
        summary=summary,
    )
    append_audit_entries(conn, run_id=run_id, actor=args.actor, action_results=action_results)
    conn.close()

    args.output.write_text(json.dumps(summary, indent=2, ensure_ascii=True, default=str), encoding="utf-8")
    print(f"playbook result written to {args.output}")
    print(f"audit database updated at {args.audit_db}")


if __name__ == "__main__":
    main()
