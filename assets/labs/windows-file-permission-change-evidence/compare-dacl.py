#!/usr/bin/env python3
"""Compare a deliberately small SDDL subset in synthetic 4670 records."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re

ACL = re.compile(r"D:((?:P|AR|AI)*)(.*)")
ACE = re.compile(r"\(([AD]);((?:OI|CI|IO|NP|ID)*);(FR|FW|FA);;;(BA|SY|AU|WD|S-1(?:-[0-9]+)+)\)")


def parse_dacl(value):
    match = ACL.fullmatch(value)
    if not match:
        raise ValueError("only a DACL-only descriptor is supported")
    flags, body = match.groups()
    matches = list(ACE.finditer(body))
    if "".join(item.group() for item in matches) != body:
        raise ValueError("outside the basic training ACE subset")
    return flags, [item.groups() for item in matches]


def classify(before, after):
    if before is None or after is None:
        return "missing-descriptor", [], []
    try:
        old_flags, old_aces = parse_dacl(before)
        new_flags, new_aces = parse_dacl(after)
    except ValueError:
        return "unsupported-descriptor", [], []

    added = list((Counter(new_aces) - Counter(old_aces)).elements())
    removed = list((Counter(old_aces) - Counter(new_aces)).elements())
    changes = []
    if old_flags != new_flags:
        changes.append("dacl-flags-changed")
    if added or removed:
        changes.append("ace-delta")
    elif old_aces != new_aces:
        changes.append("order-changed")
    return "+".join(changes) or "no-delta-in-subset", added, removed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cases", type=Path)
    args = parser.parse_args()
    cases = json.loads(args.cases.read_text(encoding="utf-8"))
    for case in cases:
        verdict, added, removed = classify(case["OldSd"], case["NewSd"])
        print(f'{case["case"]}: {verdict}')
        for sign, rows in (("+", added), ("-", removed)):
            for kind, flags, rights, principal in rows:
                print(f"  {sign} {kind} {rights} {principal} flags={flags or '(none)'}")
        if verdict != case["expected"]:
            parser.exit(1, f'Unexpected verdict for {case["case"]}\n')


if __name__ == "__main__":
    main()
