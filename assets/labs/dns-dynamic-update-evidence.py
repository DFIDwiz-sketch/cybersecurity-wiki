"""Offline interpretation of synthetic DNS UPDATE evidence. No network access."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Evidence:
    rcode: str | None
    authentication: str
    policy: str
    prerequisite: str
    primary: str
    secondary: str
    resolver: str


def interpret(event: Evidence) -> str:
    """Classify selected evidence patterns, leaving incomplete cases unresolved."""
    if event.rcode is None:
        return "reply-missing"
    if event.authentication == "rejected":
        return "authentication-rejected"
    if event.rcode == "REFUSED" and event.policy == "denied":
        return "policy-denied"
    if event.rcode in {"NXRRSET", "YXRRSET", "NXDOMAIN", "YXDOMAIN"}:
        if event.prerequisite == "failed":
            return "prerequisite-failed"
    if event.rcode != "NOERROR":
        return "rejection-needs-context"
    if event.primary == "missing":
        return "primary-unverified"
    if event.primary == "old":
        return "success-without-confirmed-change"
    if event.secondary == "old":
        return "secondary-behind"
    if event.secondary == "missing":
        return "secondary-unverified"
    if event.resolver == "old":
        return "resolver-difference"
    if event.resolver == "missing":
        return "resolver-unverified"
    return "expected-data-observed"


CASES = [
    ("normal", Evidence("NOERROR", "ok", "allowed", "passed", "new", "new", "new"),
     "expected-data-observed"),
    ("primary only", Evidence("NOERROR", "ok", "allowed", "passed", "new", "missing", "missing"),
     "secondary-unverified"),
    ("secondary behind", Evidence("NOERROR", "ok", "allowed", "passed", "new", "old", "old"),
     "secondary-behind"),
    ("resolver still old", Evidence("NOERROR", "ok", "allowed", "passed", "new", "new", "old"),
     "resolver-difference"),
    ("no resolver sample", Evidence("NOERROR", "ok", "allowed", "passed", "new", "new", "missing"),
     "resolver-unverified"),
    ("no primary sample", Evidence("NOERROR", "ok", "allowed", "passed", "missing", "new", "new"),
     "primary-unverified"),
    ("unchanged primary", Evidence("NOERROR", "ok", "allowed", "passed", "old", "old", "old"),
     "success-without-confirmed-change"),
    ("stale prerequisite", Evidence("NXRRSET", "ok", "allowed", "failed", "old", "old", "old"),
     "prerequisite-failed"),
    ("type denied", Evidence("REFUSED", "ok", "denied", "unknown", "old", "old", "old"),
     "policy-denied"),
    ("bad MAC", Evidence("NOTAUTH", "rejected", "unknown", "unknown", "old", "old", "old"),
     "authentication-rejected"),
    ("unexplained NOTAUTH", Evidence("NOTAUTH", "unknown", "unknown", "unknown", "old", "old", "old"),
     "rejection-needs-context"),
    ("reply missing", Evidence(None, "unknown", "unknown", "unknown", "new", "new", "new"),
     "reply-missing"),
]


if __name__ == "__main__":
    failures = 0
    for name, event, expected in CASES:
        result = interpret(event)
        print(f"{name}: {result}")
        if result != expected:
            failures += 1
            print(f"  Expected: {expected}")
    print(f"{len(CASES) - failures}/{len(CASES)} matched")
    raise SystemExit(bool(failures))
