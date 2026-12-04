"""Interpret fictional Sysmon archive evidence. No Windows access is used."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re


def classify(case):
    event_id = case.get("local_event_id")
    if event_id is None:
        return "coverage-unverified"
    if case.get("forwarded") is False:
        return "forwarding-gap"
    if event_id == 26:
        return "logged-only"
    if event_id != 23:
        return "unsupported-event"
    if case.get("archived") is not True:
        return "archive-unconfirmed"

    sample = case.get("sample_text")
    if sample is None:
        return "archive-not-collected"
    expected = case.get("sha256")
    if not isinstance(expected, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", expected):
        return "digest-unavailable"
    actual = sha256(sample.encode("utf-8")).hexdigest()
    return "archive-hash-match" if actual == expected.lower() else "archive-hash-mismatch"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path)
    args = parser.parse_args()
    for case in json.loads(args.fixture.read_text(encoding="utf-8")):
        print(f"{case['id']} {classify(case)}")


if __name__ == "__main__":
    main()
