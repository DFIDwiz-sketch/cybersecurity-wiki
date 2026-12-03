"""Find candidate pipe creations for normalized, synthetic Sysmon records."""
import csv
from collections import defaultdict
from datetime import datetime
from pathlib import Path


def read_events(path):
    grouped = defaultdict(list)
    with path.open(encoding="utf-8", newline="") as source:
        for event in csv.DictReader(source):
            event["time"] = datetime.fromisoformat(event["utc"])
            grouped[event["case"]].append(event)
    return grouped


def candidates(connection, events):
    found = []
    for creation in events:
        if (
            creation["event_id"] != "17"
            or creation["host"] != connection["host"]
            or creation["boot"] != connection["boot"]
            or creation["pipe"].casefold() != connection["pipe"].casefold()
            or creation["time"] >= connection["time"]
        ):
            continue
        terminated = any(
            event["event_id"] == "5"
            and event["host"] == creation["host"]
            and event["boot"] == creation["boot"]
            and event["process_guid"] == creation["process_guid"]
            and creation["time"] < event["time"] < connection["time"]
            for event in events
        )
        if not terminated:
            found.append(creation["record"])
    return found


def main():
    path = Path(__file__).with_name("pipe-events.csv")
    print("case,connection,assessment,creation_records")
    for case, events in read_events(path).items():
        for connection in events:
            if connection["event_id"] != "18":
                continue
            found = candidates(connection, events)
            assessment = "creation-not-observed"
            if len(found) == 1:
                assessment = "candidate"
            elif len(found) > 1:
                assessment = "ambiguous"
            print(f"{case},{connection['record']},{assessment},{' '.join(found)}")


if __name__ == "__main__":
    main()
