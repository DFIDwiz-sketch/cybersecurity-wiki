#!/usr/bin/env python3
"""Reconcile fictional rsyslog statistics and log delivery records. Python 3.10+."""
from collections import Counter
from dataclasses import dataclass


@dataclass(frozen=True)
class Snapshot:
    scope: tuple[str, str, str]  # Source host, process instance, queue object.
    size: int
    full: int
    discarded_full: int
    discarded_near_full: int
    cumulative: bool = True


@dataclass(frozen=True)
class Evidence:
    before: Snapshot
    after: Snapshot
    produced: tuple[str, ...]
    received: tuple[str, ...]
    indexed: tuple[str, ...]
    known_drops: tuple[str, ...] = ()


def metrics(before, after):
    if before.scope != after.scope or not (before.cumulative and after.cumulative):
        return "counters-incomparable"
    full = after.full - before.full
    dropped = (
        after.discarded_full - before.discarded_full,
        after.discarded_near_full - before.discarded_near_full,
    )
    if min(full, *dropped) < 0:
        return "counters-incomparable"
    return f"depth={before.size}->{after.size} full={full} discards={sum(dropped)}"


def reconcile(evidence):
    produced = set(evidence.produced)
    received = Counter(evidence.received)
    indexed = Counter(evidence.indexed)
    dropped = produced.intersection(evidence.known_drops)
    return {
        "queue": metrics(evidence.before, evidence.after),
        "unconfirmed_at_receiver": sorted(produced - received.keys() - dropped),
        "recorded_drop": sorted(dropped - received.keys() - indexed.keys()),
        "drop_and_delivery_observed": sorted(dropped & (received.keys() | indexed.keys())),
        "index_not_observed_after_receive": sorted((produced & received.keys()) - indexed.keys()),
        "indexed_without_receive_observation": sorted((produced & indexed.keys()) - received.keys()),
        "receiver_duplicates": sorted(i for i in produced if received[i] > 1),
        "index_duplicates": sorted(i for i in produced if indexed[i] > 1),
    }


SCOPE = ("relay-a", "boot-1/pid-17/start-A", "to-collector")
BEFORE = Snapshot(SCOPE, 2, 4, 1, 0)
EMPTY = Snapshot(SCOPE, 0, 4, 1, 0)
IDS = ("a01", "a02", "a03")
CASES = (
    ("drained", Evidence(BEFORE, EMPTY, IDS, IDS, IDS), {"queue": "depth=2->0 full=0 discards=0"}),
    ("full-without-drop", Evidence(BEFORE, Snapshot(SCOPE, 8, 7, 1, 0), IDS, (), ()),
     {"queue": "depth=2->8 full=3 discards=0", "unconfirmed_at_receiver": list(IDS)}),
    ("aggregate-drop", Evidence(BEFORE, Snapshot(SCOPE, 0, 5, 2, 0), IDS, IDS[:2], IDS[:2]),
     {"queue": "depth=2->0 full=1 discards=1", "unconfirmed_at_receiver": ["a03"]}),
    ("identified-drop", Evidence(BEFORE, Snapshot(SCOPE, 0, 5, 1, 1), IDS, IDS[:2], IDS[:2], ("a03",)),
     {"queue": "depth=2->0 full=1 discards=1", "recorded_drop": ["a03"]}),
    ("after-restart", Evidence(BEFORE, Snapshot(("relay-a", "boot-1/pid-92/start-B", "to-collector"),
                                                0, 0, 0, 0), IDS, IDS[:1], IDS[:1]),
     {"queue": "counters-incomparable", "unconfirmed_at_receiver": ["a02", "a03"]}),
    ("reset-emission", Evidence(BEFORE, Snapshot(SCOPE, 1, 5, 2, 0, cumulative=False), IDS, IDS, IDS),
     {"queue": "counters-incomparable"}),
    ("drained-before-index", Evidence(BEFORE, EMPTY, IDS, IDS, IDS[:2]),
     {"queue": "depth=2->0 full=0 discards=0", "index_not_observed_after_receive": ["a03"]}),
    ("replayed", Evidence(BEFORE, EMPTY, IDS, IDS + ("a01",), IDS + ("a01",)),
     {"queue": "depth=2->0 full=0 discards=0", "receiver_duplicates": ["a01"], "index_duplicates": ["a01"]}),
    ("receiver-log-gap", Evidence(BEFORE, EMPTY, IDS, IDS[:2], IDS),
     {"queue": "depth=2->0 full=0 discards=0", "unconfirmed_at_receiver": ["a03"],
      "indexed_without_receive_observation": ["a03"]}),
    ("drop-and-delivery", Evidence(BEFORE, EMPTY, IDS, IDS, IDS, ("a03",)),
     {"queue": "depth=2->0 full=0 discards=0", "drop_and_delivery_observed": ["a03"]}),
)


def main():
    failures = 0
    for name, evidence, expected in CASES:
        summary = {k: v for k, v in reconcile(evidence).items() if v}
        passed = summary == expected
        failures += int(not passed)
        print(f"{'PASS' if passed else 'FAIL'} {name}: {summary}")
    print(f"{len(CASES) - failures}/{len(CASES)} cases passed")
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
