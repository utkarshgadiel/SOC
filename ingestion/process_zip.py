"""Convert zipped CICIDS CSV files into normalized NDJSON files."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ingestion.config import DEFAULT_OUTPUT_DIR
from ingestion.pipeline import run_ingestion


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
    run_ingestion(
        source_type="zip_csv",
        input_path=args.zip_path,
        output_dir=args.output_dir,
        limit=args.limit,
    )


if __name__ == "__main__":
    main()
