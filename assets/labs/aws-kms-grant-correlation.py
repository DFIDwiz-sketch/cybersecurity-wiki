"""Compare synthetic normalized grant and Decrypt evidence without calling AWS."""
import argparse
import json
from pathlib import Path


def matches_context(grant, context):
    if grant["mode"] == "none":
        return True
    if context is None:
        return None
    expected = grant["context"]
    if grant["mode"] == "equals":
        return context == expected
    if grant["mode"] == "subset":
        return all(context.get(key) == value for key, value in expected.items())
    raise ValueError(f"unsupported lab constraint: {grant['mode']}")


def correlate(case):
    use = case.get("use")
    if use is None:
        return "no-use-observed" if case["read_coverage"] else "read-coverage-gap"
    if use["error_code"]:
        return "recorded-failure"

    candidates = []
    unknown_context = False
    closed_match = False
    for grant in case["grants"]:
        if (grant["key_arn"] != use["key_arn"] or grant["principal"] != use["role"]
                or use["operation"] not in grant["operations"]
                or grant["created"] > use["at"]):
            continue
        context_match = matches_context(grant, use["context"])
        removed_at = grant.get("removed")
        if removed_at is not None and removed_at <= use["at"]:
            closed_match |= context_match is True
            continue
        if context_match is True:
            candidates.append(grant["id"])
        elif context_match is None:
            unknown_context = True

    if len(candidates) == 1:
        return f"one-compatible:{candidates[0]}"
    if candidates:
        return "multiple-compatible:" + ",".join(sorted(candidates))
    if unknown_context:
        return "context-unknown"
    if closed_match:
        return "success-after-removal-record"
    return "no-compatible-grant"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path, help="synthetic JSON supplied with the chapter")
    arguments = parser.parse_args()
    try:
        data = json.loads(arguments.fixture.read_text(encoding="utf-8"))
        if data["format"] != "synthetic-kms-grant-cases-v1":
            raise ValueError("this program expects the chapter's normalized synthetic format")
        results = [(case["id"], correlate(case), case["expected"]) for case in data["cases"]]
    except (OSError, KeyError, TypeError, ValueError) as error:
        parser.exit(2, f"could not read lab fixture: {error}\n")
    for case_id, result, expected in results:
        print(f"{case_id:24} {result}")
        if result != expected:
            print(f"  expected: {expected}")
    passed = sum(result == expected for _, result, expected in results)
    print(f"{passed}/{len(results)} synthetic cases matched")
    return int(passed != len(results))


if __name__ == "__main__":
    raise SystemExit(main())
