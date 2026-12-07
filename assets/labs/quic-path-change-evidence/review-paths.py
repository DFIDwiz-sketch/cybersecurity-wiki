#!/usr/bin/env python3
"""Compare synthetic normalized QUIC observations. No packet or socket access."""

import argparse
import csv
from pathlib import Path

FIELDS = {
    "case", "before_tuple", "after_tuple", "before_dcid", "after_dcid",
    "before_trace", "after_trace", "path_validation",
}


def trace_parts(value):
    if not value:
        return "", ""
    scope, sep, connection = value.partition("/")
    if not sep or not scope or not connection or "/" in connection:
        raise ValueError(f"expected logger scope/connection, got {value!r}")
    return scope, connection


def verdict(row):
    before_scope, before_id = trace_parts(row["before_trace"])
    after_scope, after_id = trace_parts(row["after_trace"])
    changed = row["before_tuple"] != row["after_tuple"]
    state = row["path_validation"]
    if state not in {"validated", "failed", "unknown"}:
        raise ValueError(f"unsupported path status: {state!r}")
    if before_scope and before_scope == after_scope:
        if before_id != after_id:
            return "distinct-endpoint-connections"
        if changed and state == "validated":
            return "same-connection-path-validated"
        if changed and state == "failed":
            return "same-connection-path-failed"
        return "same-connection-path-unresolved"

    if before_scope and after_scope:
        return "different-logger-scopes"
    if changed and row["before_dcid"] and row["before_dcid"] == row["after_dcid"]:
        return "passive-candidate-only"
    return "continuity-unresolved"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cases", type=Path)
    args = parser.parse_args()
    try:
        with args.cases.open(encoding="utf-8", newline="") as stream:
            rows = csv.DictReader(stream)
            if set(rows.fieldnames or []) != FIELDS or len(rows.fieldnames) != len(FIELDS):
                raise ValueError("unexpected CSV header")
            for row in rows:
                if None in row or None in row.values() or not all(
                    row[key] for key in ("case", "before_tuple", "after_tuple")
                ):
                    raise ValueError(f"invalid row at CSV line {rows.line_num}")
                print(f'{row["case"]}: {verdict(row)}')
    except (OSError, ValueError) as exc:
        parser.exit(2, f"review failed: {exc}\n")


if __name__ == "__main__":
    main()
