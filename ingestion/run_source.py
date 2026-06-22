"""Generic ingestion entrypoint for current and future source types."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ingestion.config import DEFAULT_OUTPUT_DIR, DEFAULT_SOURCE_TYPE, SUPPORTED_SOURCE_TYPES
from ingestion.pipeline import run_ingestion


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-type", choices=SUPPORTED_SOURCE_TYPES, default=DEFAULT_SOURCE_TYPE)
    parser.add_argument("--input-path", type=Path, required=True, help="Source archive, directory, or future live source config.")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--limit", type=int, default=None, help="Optional per-file record limit.")
    return parser


def main() -> None:
    args = build_parser().parse_args()
    run_ingestion(
        source_type=args.source_type,
        input_path=args.input_path,
        output_dir=args.output_dir,
        limit=args.limit,
    )


if __name__ == "__main__":
    main()
