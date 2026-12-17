"""Determine what synthetic journal observations support. No live journal access."""

from dataclasses import dataclass, replace


@dataclass(frozen=True)
class Entry:
    machine: str = "lab-machine"
    boot: str = "boot-2"
    namespace: str | None = "reports"
    cursor: str = "entry-417"
    unit: str = "report-worker.service"


REFERENCE = Entry()


def same_origin(row):
    return (row.machine, row.boot, row.cursor, row.unit) == (
        REFERENCE.machine, REFERENCE.boot, REFERENCE.cursor, REFERENCE.unit
    )


def assess(local, central, selected, read_allowed=True):
    if not read_allowed:
        return "local-read-unverified"
    if REFERENCE.namespace not in selected:
        return "expected-namespace-not-selected"
    local_matches = [row for row in local if same_origin(row) and row.namespace == REFERENCE.namespace]
    if not local_matches:
        return "local-entry-unconfirmed"
    candidates = [row for row in central if same_origin(row)]
    exact = [row for row in candidates if row.namespace == REFERENCE.namespace]
    if exact:
        return "same-origin-delivered"
    if any(row.namespace is None for row in candidates):
        return "central-namespace-unverified"
    if candidates:
        return "central-namespace-mismatch"
    return "locally-observed-central-unconfirmed"


DEFAULT = replace(REFERENCE, namespace="default")
OTHER_BOOT = replace(REFERENCE, boot="boot-1")
OTHER_HOST = replace(REFERENCE, machine="different-machine")
OTHER_UNIT = replace(REFERENCE, unit="unrelated.service")
REPORTS = {"reports"}
CASES = [
    ("default view alone", [DEFAULT], [], {"default"}, True, "expected-namespace-not-selected"),
    ("named view denied", [], [], REPORTS, False, "local-read-unverified"),
    ("older boot record only", [OTHER_BOOT], [], REPORTS, True, "local-entry-unconfirmed"),
    ("empty named view", [], [], REPORTS, True, "local-entry-unconfirmed"),
    ("named record present locally", [REFERENCE], [], REPORTS, True, "locally-observed-central-unconfirmed"),
    ("central boot differs", [REFERENCE], [OTHER_BOOT], REPORTS, True, "locally-observed-central-unconfirmed"),
    ("central host differs", [REFERENCE], [OTHER_HOST], REPORTS, True, "locally-observed-central-unconfirmed"),
    ("central unit differs", [REFERENCE], [OTHER_UNIT], REPORTS, True, "locally-observed-central-unconfirmed"),
    ("namespace dropped during normalization", [REFERENCE], [replace(REFERENCE, namespace=None)],
     REPORTS, True, "central-namespace-unverified"),
    ("named record labeled as default", [REFERENCE], [DEFAULT], REPORTS, True, "central-namespace-mismatch"),
    ("named and default views interleaved", [DEFAULT, REFERENCE], [REFERENCE],
     {"default", "reports"}, True, "same-origin-delivered"),
    ("namespace preserved end to end", [REFERENCE], [REFERENCE], REPORTS, True, "same-origin-delivered"),
]


def main():
    passed = 0
    for name, local, central, selected, allowed, expected in CASES:
        result = assess(local, central, selected, allowed)
        print(f"{name}: {result}")
        if result == expected:
            passed += 1
        else:
            print(f"  expected {expected}")
    print(f"{passed}/{len(CASES)} matched")
    return int(passed != len(CASES))


if __name__ == "__main__":
    raise SystemExit(main())
