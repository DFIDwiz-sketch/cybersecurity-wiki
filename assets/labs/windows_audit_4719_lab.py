#!/usr/bin/env python3
"""Walk through fictional Windows audit coverage cases without querying a host."""

from dataclasses import dataclass


PROCESS_CREATION = "0cce922b-69ae-11d9-bed3-505054503030"


@dataclass(frozen=True)
class Case:
    name: str
    change: tuple[str, str, str] | None
    expected_host: str
    source_record: tuple[str, int] | None
    collector_records: tuple[tuple[str, int], ...]
    approved_change: bool = False


def assess(case: Case) -> tuple[str, str]:
    """Interpret vetted, normalized inputs from one source log lifecycle."""
    if case.change is None:
        policy = "no policy delta supplied"
    elif case.change == (case.expected_host, PROCESS_CREATION, "Success removed"):
        policy = "process creation success removed"
    elif case.change == (case.expected_host, PROCESS_CREATION, "Success added"):
        policy = "process creation success added"
    else:
        policy = "no matching process creation success delta"

    record = case.source_record
    if record is None or record[0] != case.expected_host:
        visibility = "source probe unconfirmed"
    elif record in case.collector_records:
        visibility = "matched source and collector probe"
    else:
        visibility = "source probe seen; collector match missing"
    return policy, visibility


def main() -> None:
    host = "workstation-07.example.test"
    peer = "workstation-08.example.test"
    probe = (host, 514)
    removed = (host, PROCESS_CREATION, "Success removed")
    added = (host, PROCESS_CREATION, "Success added")
    fixtures = [
        (Case("approved removal", removed, host, None, (), True),
         ("process creation success removed", "source probe unconfirmed")),
        (Case("removal without approval record", removed, host, None, ()),
         ("process creation success removed", "source probe unconfirmed")),
        (Case("recovery observed", added, host, probe, (probe,), True),
         ("process creation success added", "matched source and collector probe")),
        (Case("same record number on another host", added, host, probe, ((peer, 514),)),
         ("process creation success added", "source probe seen; collector match missing")),
        (Case("different subcategory", (host, "other", "Success removed"),
              host, probe, (probe,)),
         ("no matching process creation success delta", "matched source and collector probe")),
        (Case("no policy event supplied", None, host, probe, ()),
         ("no policy delta supplied", "source probe seen; collector match missing")),
        (Case("only another host has a source probe", (peer, PROCESS_CREATION, "Success removed"),
              host, (peer, 514), ((peer, 514),)),
         ("no matching process creation success delta", "source probe unconfirmed")),
    ]
    for case, expected in fixtures:
        result = assess(case)
        if result != expected:
            raise AssertionError(f"{case.name}: {result!r} != {expected!r}")
        approval = "approval matched" if case.approved_change else "approval unconfirmed"
        print(f"{case.name}: {result[0]} | {result[1]} | {approval}")
    print(f"{len(fixtures)} fictional cases passed")


if __name__ == "__main__":
    main()
