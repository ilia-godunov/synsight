#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Add human-readable wall timestamps to a SynSight diagnostics JSONL trace.

The input contract (design.md Decision 12, the slice-5 CLI dump format shares
it): one header record carrying the clock anchor

    {"type": "header", "wall_ns": <CLOCK_REALTIME ns>, "mono_ns": <CLOCK_BOOTTIME ns>}

followed by records carrying the BOOTTIME `ts_ns`. Each such record is emitted
unchanged except for a derived `wall_ts` field:

    wall = wall_ns + (ts_ns - mono_ns)      # ADR-0003: derived, never stored

`wall_ts` is ISO-8601 (UTC, millisecond precision). All other fields are
preserved. When the trace has no header record, the anchor can be supplied
with `--anchor mono_ns wall_ns` instead.

Stdlib-only, no external dependencies.
"""

import argparse
import json
import sys
from datetime import datetime, timezone


def fail(message: str) -> int:
    print(f"trace-humanize.py: {message}", file=sys.stderr)
    return 1


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Add human-readable wall_ts fields to a SynSight JSONL diagnostics trace.")
    parser.add_argument("input", nargs="?",
                        help="JSONL trace file (default: stdin)")
    parser.add_argument("--anchor", nargs=2, type=int, metavar=("MONO_NS", "WALL_NS"),
                        help="clock anchor to use when the trace has no header record")
    args = parser.parse_args()

    mono_ns: int | None = None
    wall_ns: int | None = None
    if args.anchor is not None:
        mono_ns, wall_ns = args.anchor

    stream = open(args.input, encoding="utf-8") if args.input else sys.stdin
    with stream:
        for line in stream:
            line = line.strip()
            if not line:
                continue
            record = json.loads(line)
            if record.get("type") == "header" and mono_ns is None:
                # The header carries the anchor, not ts_ns: pass it through
                # unchanged and let it anchor every record that follows.
                mono_ns = record["mono_ns"]
                wall_ns = record["wall_ns"]
                print(json.dumps(record))
                continue
            if mono_ns is None or wall_ns is None:
                return fail("no clock anchor: pass a header record or --anchor mono_ns wall_ns")
            if "ts_ns" in record:
                derived_ns = wall_ns + (record["ts_ns"] - mono_ns)
                record["wall_ts"] = datetime.fromtimestamp(
                    derived_ns / 1e9, tz=timezone.utc).isoformat(timespec="milliseconds")
            print(json.dumps(record))
    return 0


if __name__ == "__main__":
    sys.exit(main())
