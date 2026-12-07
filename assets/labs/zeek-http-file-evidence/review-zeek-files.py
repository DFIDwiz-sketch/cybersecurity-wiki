#!/usr/bin/env python3
"""Compare synthetic, scoped Zeek-shaped records without opening any file content."""
import argparse
import json
from pathlib import Path


def review(case, http_records, file_records):
    stream, uid, trans_depth, direction, fuid = (
        case[key] for key in ("stream", "uid", "trans_depth", "direction", "fuid")
    )
    transactions = [
        row for row in http_records
        if (row["stream"], row["uid"], row["trans_depth"]) == (stream, uid, trans_depth)
    ]
    if len(transactions) != 1:
        return "transaction-not-unique"
    transaction = transactions[0]
    if fuid not in transaction.get(direction + "_fuids", []):
        return "file-not-referenced-in-direction"

    matches = [row for row in file_records if (row["stream"], row["fuid"]) == (stream, fuid)]
    if len(matches) != 1:
        return "file-row-missing" if not matches else "file-row-ambiguous"
    record = matches[0]
    if (record.get("uid"), record.get("is_orig")) != (uid, direction == "orig"):
        return "file-context-conflict"

    if record.get("extracted_cutoff") is True:
        return "extraction-cutoff-reported"
    if (record.get("missing_bytes", 0) > 0 or record.get("overflow_bytes", 0) > 0
            or record.get("timedout") is True):
        return "analysis-gap-reported"
    if direction == "resp" and transaction.get("status_code") == 206:
        return "range-response-review"
    if (record.get("seen_bytes") is None or record.get("total_bytes") is None
            or record["seen_bytes"] != record["total_bytes"]
            or record.get("missing_bytes") != 0 or record.get("overflow_bytes") != 0
            or record.get("timedout") is not False):
        return "completeness-unverified"
    if record.get("extracted"):
        return "extraction-reported-verify-storage"
    return "file-metadata-only"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path)
    args = parser.parse_args()
    try:
        data = json.loads(args.fixture.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        parser.error(str(error))

    for case in data["cases"]:
        result = review(case, data["http"], data["files"])
        if result != case["expected"]:
            raise SystemExit(f"{case['name']}: expected {case['expected']}, got {result}")
        print(f"{case['name']}: {result}")


if __name__ == "__main__":
    main()
