"""Classify synthetic EVE fileinfo evidence. No capture or network required."""

from dataclasses import dataclass
from hashlib import sha256
import argparse
import json

BYTES = b"training report\n"
DIGEST = sha256(BYTES).hexdigest()
FLOW = 7201


def scope(event, transaction):
    return event["sensor"], event["run"], event["flow_id"], transaction


def inspect(event, http_rows, artifact):
    info = event["fileinfo"]
    transaction = info.get("tx_id")
    matches = [] if transaction is None else [
        row for row in http_rows
        if row.get("tx_id") is not None
        and scope(row, row["tx_id"]) == scope(event, transaction)
    ]
    associated = {0: "http-unresolved", 1: "http-matched"}.get(len(matches), "http-ambiguous")
    if info.get("state") == "TRUNCATED" or info.get("gaps") is True:
        return associated, "incomplete-observation"
    if info.get("state") != "CLOSED" or info.get("gaps") is not False:
        return associated, "completeness-unverified"
    if info.get("stored") is not True:
        label = "storage-pending" if info.get("storing") is True else "metadata-only"
        return associated, label
    if artifact is None:
        return associated, "stored-copy-unavailable"
    if not info.get("sha256"):
        return associated, "record-hash-unavailable"
    if len(artifact) != info["size"] or sha256(artifact).hexdigest() != info["sha256"]:
        return associated, "copy-disagrees"
    return associated, "observed-bytes-match"


def http(sensor="sensor-a", run="run-1", tx_id=0):
    return {
        "sensor": sensor, "run": run, "flow_id": FLOW, "tx_id": tx_id,
        "event_type": "http", "app_proto": "http",
        "http": {"http_method": "GET", "url": "/reports/summary.txt", "status": 200},
    }


def file_event(**overrides):
    info = {
        "filename": "summary.txt", "state": "CLOSED", "gaps": False, "tx_id": 0,
        "size": len(BYTES), "sha256": DIGEST, "stored": True, "file_id": 11,
    }
    info.update(overrides)
    if not info.get("stored"):
        info.pop("file_id")
    return {
        "sensor": "sensor-a", "run": "run-1", "flow_id": FLOW, "event_type": "fileinfo",
        "app_proto": "http", "fileinfo": info,
    }


@dataclass(frozen=True)
class Case:
    name: str
    event: dict
    http_rows: list
    artifact: bytes | None
    expected: tuple[str, str]


H = [http()]
CASES = [
    Case("normal delivery observation", file_event(), H, BYTES,
         ("http-matched", "observed-bytes-match")),
    Case("closed and hashed, no storage", file_event(stored=False), H, None,
         ("http-matched", "metadata-only")),
    Case("storage still in progress", file_event(stored=False, storing=True), H, None,
         ("http-matched", "storage-pending")),
    Case("truncation with a matching hash", file_event(state="TRUNCATED"), H, BYTES,
         ("http-matched", "incomplete-observation")),
    Case("capture gap", file_event(gaps=True, sha256=None), H, BYTES,
         ("http-matched", "incomplete-observation")),
    Case("observed storage, no retained copy", file_event(), H, None,
         ("http-matched", "stored-copy-unavailable")),
    Case("same-size bytes disagree", file_event(), H, b"training record\n",
         ("http-matched", "copy-disagrees")),
    Case("no record hash", file_event(sha256=None), H, BYTES,
         ("http-matched", "record-hash-unavailable")),
    Case("same IDs at another sensor", file_event(), [http(sensor="sensor-b")], BYTES,
         ("http-unresolved", "observed-bytes-match")),
    Case("same IDs after a restart", file_event(), [http(run="run-2")], BYTES,
         ("http-unresolved", "observed-bytes-match")),
    Case("no transaction identifier", file_event(tx_id=None), H, BYTES,
         ("http-unresolved", "observed-bytes-match")),
    Case("duplicate HTTP candidates", file_event(), H + H, BYTES,
         ("http-ambiguous", "observed-bytes-match")),
    Case("unknown file completion", file_event(state="UNKNOWN"), H, BYTES,
         ("http-matched", "completeness-unverified")),
]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--emit-eve", action="store_true",
                        help="print illustrative JSON lines for the normal case")
    if parser.parse_args().emit_eve:
        for row in [*CASES[0].http_rows, CASES[0].event]:
            print(json.dumps(row))
        return 0
    passed = 0
    for case in CASES:
        result = inspect(case.event, case.http_rows, case.artifact)
        print(f"{case.name}: {', '.join(result)}")
        if result == case.expected:
            passed += 1
        else:
            print(f"  expected: {case.expected}")
    print(f"{passed}/{len(CASES)} matched")
    return passed != len(CASES)


if __name__ == "__main__":
    raise SystemExit(main())
