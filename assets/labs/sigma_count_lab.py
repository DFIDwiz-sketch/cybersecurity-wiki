"""Compare event volume to distinct principal counts on synthetic auth records."""
from collections import Counter, defaultdict, deque
from dataclasses import dataclass


WINDOW_SECONDS = 300
THRESHOLD = 3


@dataclass(frozen=True)
class Event:
    event_id: str
    time: int
    principal: str | None
    tenant: str = "example-a"
    source: str = "192.0.2.24"
    outcome: str = "denied"


def evaluate(rows):
    groups = defaultdict(list)
    seen = set()
    ignored = Counter()
    for row in rows:
        if row.outcome != "denied":
            ignored["not-selected"] += 1
            continue
        if not (row.principal and row.tenant and row.source):
            ignored["missing-mapped-field"] += 1
            continue
        event_key = (row.tenant, row.event_id)
        if event_key in seen:
            ignored["duplicate"] += 1
            continue
        seen.add(event_key)
        groups[(row.tenant, row.source)].append(row)

    events_peak = values_peak = 0
    for records in groups.values():
        active = deque()
        principals = Counter()
        for current in sorted(records, key=lambda row: row.time):
            while active and active[0].time <= current.time - WINDOW_SECONDS:
                old = active.popleft().principal
                principals[old] -= 1
                if not principals[old]:
                    del principals[old]
            active.append(current)
            principals[current.principal] += 1
            events_peak = max(events_peak, len(active))
            values_peak = max(values_peak, len(principals))

    return (events_peak, values_peak, dict(ignored))


def main():
    a = Event("a", 295, "user-1")
    b = Event("b", 300, "user-2")
    c = Event("c", 302, "user-3")
    cases = [
        ("C01 repeated account",
         [Event("a", 1, "user-1"), Event("b", 2, "user-1"), Event("c", 3, "user-1")],
         (3, 1, {})),
        ("C02 three accounts", [a, b, c], (3, 3, {})),
        ("C03 duplicate ingestion", [a, b, b], (2, 2, {"duplicate": 1})),
        ("C04 separate tenant", [a, b, Event("c", 302, "user-3", tenant="example-b")],
         (2, 2, {})),
        ("C05 rolling boundary", [Event("a", 0, "user-1"), Event("b", 1, "user-2"),
                                  Event("c", 300, "user-3")], (2, 2, {})),
        ("C06 arrival reordered", [c, a, b], (3, 3, {})),
        ("C07 missing principal", [a, b, Event("c", 302, None)],
         (2, 2, {"missing-mapped-field": 1})),
        ("C08 success ignored", [a, b, Event("c", 302, "user-3", outcome="success")],
         (2, 2, {"not-selected": 1})),
    ]
    for name, rows, expected in cases:
        result = evaluate(rows)
        if result != expected:
            raise RuntimeError(f"{name}: expected {expected}, got {result}")
        events, values, ignored = result
        print(f"{name}: events={events}, values={values}, "
              f"matches={events >= THRESHOLD}/{values >= THRESHOLD}, excluded={ignored}")
    print(f"{len(cases)} controls passed.")


if __name__ == "__main__":
    main()
