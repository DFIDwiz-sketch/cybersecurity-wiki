#!/usr/bin/env python3
"""Review a synthetic Windows removable-storage timeline."""
import argparse
import json
import ntpath
from pathlib import Path
import re


def review(event, mounts):
    if event["id"] == 6416:
        return "recognition-only"
    if event["id"] == 4656:
        return "request-" + event["outcome"]
    if event["id"] != 4663 or event["outcome"] != "success":
        return "outside-lab"
    if event["kind"] != "file":
        return "not-regular-file"
    mask = int(event["mask"], 16)
    if not mask & 0x6:
        return "read-right-used" if mask & 0x1 else "no-data-write-bit"
    drive, path = ntpath.splitdrive(event["path"])
    if not re.fullmatch(r"[A-Za-z]:", drive) or not path.startswith("\\"):
        return "unresolved-volume"
    candidates = {
        mount["media"] for mount in mounts
        if mount["host"] == event["host"]
        and mount["drive"].upper() == drive.upper()
        and mount["start"] <= event["minute"] < mount["end"]
    }
    if len(candidates) == 1:
        return "write-right-used:" + candidates.pop()
    return "ambiguous-volume" if candidates else "unresolved-volume"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path)
    args = parser.parse_args()
    data = json.loads(args.fixture.read_text(encoding="utf-8"))
    for event in data["events"]:
        print(f"{event['label']}: {review(event, data['mounts'])}")


if __name__ == "__main__":
    main()
