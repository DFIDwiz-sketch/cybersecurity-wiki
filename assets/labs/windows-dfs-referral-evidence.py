"""Trace synthetic Windows DFS paths from candidates to server evidence."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Target:
    server: str
    share: str


@dataclass(frozen=True)
class Attempt:
    target: Target
    client: str
    account: str
    second: int
    connected: bool


@dataclass(frozen=True)
class Audit:
    target: Target
    client: str
    account: str
    second: int
    path: str
    share_check: bool
    read_used: bool


EAST = Target("fs-east", "Finance$")
WEST = Target("fs-west", "Finance$")
OTHER = Target("fs-unknown", "Staging$")
CANDIDATES = (EAST, WEST)
CLIENT = "workstation-17"
ACCOUNT = "example/alex"
FILE = r"Q4\summary.txt"
START, END = 100, 106


def correlate(candidates, attempts, audits):
    def in_window(row):
        return row.client == CLIENT and row.account == ACCOUNT and START <= row.second <= END

    connected = {row.target for row in attempts if in_window(row) and row.connected}
    if not connected:
        return ("candidate-list-only" if candidates else "route-unresolved",
                "file-evidence-unconfirmed")
    if len(connected) != 1:
        return "multiple-connected-targets", "file-evidence-unconfirmed"

    target = next(iter(connected))
    route = "connected-to-listed-target" if target in candidates else "connected-outside-snapshot"
    matching = [row for row in audits if in_window(row) and row.target == target and row.path == FILE]
    if any(row.read_used for row in matching):
        return route, "server-read-evidence"
    if any(row.share_check for row in matching):
        return route, "share-check-only"
    return route, "file-evidence-unconfirmed"


def attempt(target, connected=True, client=CLIENT, second=101):
    return Attempt(target, client, ACCOUNT, second, connected)


def audit(target, *, read_used=True, path=FILE, second=103, account=ACCOUNT):
    return Audit(target, CLIENT, account, second, path, True, read_used)


CASES = [
    ("namespace only", (), (), (), ("route-unresolved", "file-evidence-unconfirmed")),
    ("referral without connection", CANDIDATES, (), (), ("candidate-list-only", "file-evidence-unconfirmed")),
    ("first target unavailable", CANDIDATES, (attempt(EAST, False), attempt(WEST)), (audit(WEST),),
     ("connected-to-listed-target", "server-read-evidence")),
    ("share check without read", CANDIDATES, (attempt(EAST),), (audit(EAST, read_used=False),),
     ("connected-to-listed-target", "share-check-only")),
    ("audit from another server", CANDIDATES, (attempt(EAST),), (audit(WEST),),
     ("connected-to-listed-target", "file-evidence-unconfirmed")),
    ("same filename in another directory", CANDIDATES, (attempt(EAST),), (audit(EAST, path=r"Archive\summary.txt"),),
     ("connected-to-listed-target", "file-evidence-unconfirmed")),
    ("same destination on another workstation", CANDIDATES, (attempt(EAST, client="workstation-18"),), (audit(EAST),),
     ("candidate-list-only", "file-evidence-unconfirmed")),
    ("same path and server outside the time window", CANDIDATES, (attempt(EAST),), (audit(EAST, second=110),),
     ("connected-to-listed-target", "file-evidence-unconfirmed")),
    ("same path under another account", CANDIDATES, (attempt(EAST),), (audit(EAST, account="example/sam"),),
     ("connected-to-listed-target", "file-evidence-unconfirmed")),
    ("two successful connections", CANDIDATES, (attempt(EAST), attempt(WEST)), (audit(WEST),),
     ("multiple-connected-targets", "file-evidence-unconfirmed")),
    ("not in the supplied snapshot", CANDIDATES, (attempt(OTHER),), (audit(OTHER, read_used=False),),
     ("connected-outside-snapshot", "share-check-only")),
    ("normal file access", CANDIDATES, (attempt(EAST),), (audit(EAST),),
     ("connected-to-listed-target", "server-read-evidence")),
]


def main():
    passed = 0
    for name, candidates, attempts, audits, expected in CASES:
        result = correlate(candidates, attempts, audits)
        print(f"{name}: {', '.join(result)}")
        if result == expected:
            passed += 1
        else:
            print(f"  expected: {expected}")
    print(f"{passed}/{len(CASES)} matched")
    return int(passed != len(CASES))


if __name__ == "__main__":
    raise SystemExit(main())
