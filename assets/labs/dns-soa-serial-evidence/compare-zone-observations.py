"""Compare independent fictional training.example. observations offline."""

import argparse
import json
from pathlib import Path

MODULUS = 1 << 32
HALF = MODULUS // 2


def serial_delta(primary, secondary):
    if any(type(value) is not int or not 0 <= value < MODULUS
           for value in (primary, secondary)):
        raise ValueError("serials must be unsigned 32-bit integers")
    return (primary - secondary) % MODULUS


def classify(case):
    primary, secondary = case["primary"], case["secondary"]
    context = ("zone", "dns_class", "view")
    if any(primary[field] != secondary[field] for field in context):
        return "different-context", None
    if any(not observation["aa"] or observation["rcode"] != "NOERROR"
           or observation["serial"] is None for observation in (primary, secondary)):
        return "authority-unverified", None

    delta = serial_delta(primary["serial"], secondary["serial"])
    if delta == HALF:
        return "undefined-order", delta
    if 0 < delta < HALF:
        return "secondary-behind", delta
    if delta > HALF:
        return "primary-behind", delta

    target = primary["a_rrset"]
    if target != secondary["a_rrset"]:
        return "same-serial-record-drift", delta

    recursive = case.get("recursive")
    if recursive and recursive["view"] != primary["view"]:
        return "different-context", delta
    if recursive and (recursive["rcode"] != "NOERROR" or recursive["a_rrset"] != target):
        return "recursive-difference", delta
    return "authority-agreement", delta


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("observations", type=Path)
    args = parser.parse_args()
    for case in json.loads(args.observations.read_text(encoding="utf-8")):
        result, delta = classify(case)
        displayed_delta = "n/a" if delta is None else delta
        print(f"{case['id']} {result} | delta={displayed_delta}")


if __name__ == "__main__":
    main()
