"""Review synthetic evidence about AD fine-grained password policy selection."""

import argparse


# Each snapshot holds pre-resolved eligible candidates for one account on one DC.
CASES = (
    ("default", (), "empty", None, "domain-default"),
    ("lowest-group", (("group-A", 200, False), ("group-B", 100, False)),
     "ok", "group-B", "group-B"),
    ("direct-before-group", (("group-A", 10, False), ("user-A", 300, True)),
     "ok", "user-A", "user-A"),
    ("lowest-direct", (("user-A", 300, True), ("user-B", 200, True),
                       ("group-A", 10, False)), "ok", "user-B", "user-B"),
    ("tie-observed", (("user-A", 200, True), ("user-B", 200, True)),
     "ok", "user-B", "tie-observed:user-B"),
    ("tie-unobserved", (("group-A", 10, False), ("group-B", 10, False)),
     "missing", None, "insufficient-evidence"),
    ("read-error", (), "error", None, "insufficient-evidence"),
    ("empty-with-candidates", (("group-A", 10, False),),
     "empty", None, "snapshot-mismatch"),
    ("unexpected-result", (("user-A", 200, True), ("group-A", 10, False)),
     "ok", "group-A", "snapshot-mismatch"),
    ("unexpected-policy-without-candidates", (), "ok", "unknown",
     "snapshot-mismatch"),
)


def classify(candidates, read_status, observed):
    if read_status in ("missing", "error"):
        return "insufficient-evidence"
    if not candidates:
        return "domain-default" if read_status == "empty" else "snapshot-mismatch"
    competing = [policy for policy in candidates if policy[2]] or candidates
    best_precedence = min(policy[1] for policy in competing)
    finalists = {name for name, precedence, _ in competing if precedence == best_precedence}
    if read_status != "ok" or observed not in finalists:
        return "snapshot-mismatch"
    return f"tie-observed:{observed}" if len(finalists) > 1 else observed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--negative-control", action="store_true",
                        help="Intentionally expect the wrong result in the first case")
    args = parser.parse_args()
    failed = False
    for case_id, candidates, status, observed, expected in CASES:
        if args.negative_control and case_id == "default":
            expected = "unexpected-policy"
        result = classify(candidates, status, observed)
        print(f"{case_id}: {result}")
        if result != expected:
            print(f"  mismatch: expected {expected}")
            failed = True
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
