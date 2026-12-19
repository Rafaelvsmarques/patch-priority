"""Offline CLI, human-reviewable JSON report and optional CSV export."""

import argparse
import json
import sys

from .core import InputError, assess, export_csv, read_json


def main() -> int:
    parser = argparse.ArgumentParser(description="Match a fictional component inventory against MOCK advisories.")
    parser.add_argument("inventory")
    parser.add_argument("advisories")
    parser.add_argument("--csv", help="Export findings to a new CSV path (will not overwrite)")
    args = parser.parse_args()
    try:
        report = assess(read_json(args.inventory), read_json(args.advisories))
        if args.csv:
            export_csv(report, args.csv)
        print(json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False))
        return 0
    except (InputError, ValueError, OSError) as e:
        print(f"Patch Priority: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
