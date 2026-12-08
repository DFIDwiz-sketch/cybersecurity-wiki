#!/usr/bin/env python3
"""Inspect synthetic Zeek log relationships without invoking a sensor."""

from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class Row:
    # scope is collector provenance, not a native Zeek field.
    scope: str
    log: str
    label: str
    uid: Optional[str] = None


@dataclass(frozen=True)
class NoticeCandidate:
    second: int
    note: str
    identifier: Optional[str]
    suppress_for: int


def follow_connection(seed, records):
    """Return all candidate rows from the same scope with the same recorded UID."""
    if not seed.scope or not seed.uid or seed.uid in ("-", "(empty)"):
        return ()
    return tuple(record for record in records
                 if record is not seed and record.scope == seed.scope and record.uid == seed.uid)


def notice_model(records):
    """Illustrate one ordered stream of type-and-identifier suppression."""
    quiet_until = {}
    emitted = []
    for row in sorted(records, key=lambda value: value.second):
        key = row.note, row.identifier
        if row.identifier is not None and row.second < quiet_until.get(key, row.second):
            continue
        emitted.append(row.second)
        if row.identifier is not None and row.suppress_for > 0:
            quiet_until[key] = row.second + row.suppress_for
    return tuple(emitted)


def check(label, observed, expected):
    if observed != expected:
        raise AssertionError(f"{label}: expected {expected!r}, got {observed!r}")
    print(f"{label}: {observed}")


def main():
    tcp_weird = Row("edge-a/run-1", "weird", "data_after_reset", "Cdemo1")
    connection = Row("edge-a/run-1", "conn", "summary", "Cdemo1")
    tls = Row("edge-a/run-1", "notice", "SSL::Invalid_Server_Cert", "Cdemo1")
    other_run = Row("edge-a/replay-2", "notice", "SSL::Invalid_Server_Cert", "Cdemo1")
    different_uid = Row("edge-a/run-1", "notice", "SSL::Invalid_Server_Cert", "Cdemo2")
    rows = [tcp_weird, connection, tls, other_run, different_uid]

    linked = follow_connection(tcp_weird, rows)
    check("same scope and UID", tuple(row.log for row in linked), ("conn", "notice"))
    check("preserve separate detections", linked[1].label, "SSL::Invalid_Server_Cert")
    check("missing UID", follow_connection(Row("edge-a/run-1", "weird", "truncated_IP"), rows), ())
    check("missing scope", follow_connection(Row("", "weird", "truncated_IP", "Cdemo1"), rows), ())
    check("no notice collected", tuple(row.log for row in follow_connection(
          tcp_weird, [tcp_weird, connection])), ("conn",))

    note = "Lab::PolicyNotice"  # Fictional detector, not a built-in Zeek notice.
    check("same note and identifier", notice_model([
        NoticeCandidate(10, note, "service-a", 60),
        NoticeCandidate(30, note, "service-a", 60),
        NoticeCandidate(75, note, "service-a", 60),
    ]), (10, 75))
    check("identifiers absent", notice_model([
        NoticeCandidate(10, note, None, 60),
        NoticeCandidate(30, note, None, 60),
    ]), (10, 30))
    check("same identifier different note", notice_model([
        NoticeCandidate(10, note, "service-a", 60),
        NoticeCandidate(30, "Lab::OtherNotice", "service-a", 60),
    ]), (10, 30))
    check("same note different identifier", notice_model([
        NoticeCandidate(10, note, "service-a", 60),
        NoticeCandidate(30, note, "service-b", 60),
    ]), (10, 30))
    print("9 synthetic controls passed")


if __name__ == "__main__":
    main()
