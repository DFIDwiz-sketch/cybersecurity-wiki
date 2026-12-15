#!/usr/bin/env python3
"""Reassemble fictional Windows group membership events from XML. Python 3.10+."""
from dataclasses import dataclass
import re
import xml.etree.ElementTree as ET


NS = {"w": "http://schemas.microsoft.com/win/2004/08/events/event"}
PROVIDER = "Microsoft-Windows-Security-Auditing"
ACCOUNT = "S-1-5-21-100-200-300-1108"
GROUP = "S-1-5-21-100-200-300-2101"
OTHER = "S-1-5-11"


@dataclass(frozen=True)
class Record:
    xml: str
    boot: str  # Independent evidence from the fictional host timeline.


def read_event(record, required_id):
    event = ET.fromstring(record.xml)
    system = event.find("w:System", NS)
    if system is None:
        raise ValueError("missing System")
    provider = system.find("w:Provider", NS)
    if (provider is None or provider.get("Name") != PROVIDER
            or system.findtext("w:Channel", namespaces=NS) != "Security"
            or system.findtext("w:EventID", namespaces=NS) != str(required_id)):
        raise ValueError("unexpected event source")
    data = {item.get("Name"): item.text or "" for item in event.findall("w:EventData/w:Data", NS)}
    computer = system.findtext("w:Computer", namespaces=NS)
    if not computer or not record.boot:
        raise ValueError("unresolved host or boot")
    logon_id = int(data["TargetLogonId"], 16)
    identity = (computer.casefold(), record.boot, logon_id, data["TargetUserSid"])
    return identity, data


def assess(start, fragments, target):
    identity, _ = read_event(start, 4624)
    totals = set()
    slots = {}
    for fragment in fragments:
        try:
            candidate, data = read_event(fragment, 4627)
        except (ET.ParseError, KeyError, ValueError):
            return "input-needs-review"
        if candidate != identity:
            continue
        try:
            total, idx = int(data["EventCountTotal"]), int(data["EventIdx"])
            tokens = data["GroupMembership"].split()
        except (KeyError, ValueError):
            return "input-needs-review"
        if not 1 <= idx <= total or any(
            re.fullmatch(r"%\{S-1-(?:[0-9]+-)*[0-9]+\}", token, re.ASCII) is None
            for token in tokens
        ):
            return "input-needs-review"
        totals.add(total)
        sids = frozenset(token[2:-1] for token in tokens)
        if idx in slots and slots[idx] != sids:
            return "conflicting-fragments"
        slots[idx] = sids

    if not totals:
        return "no-matching-fragments"
    if len(totals) != 1:
        return "conflicting-fragments"
    complete = len(slots) == next(iter(totals))
    present = any(target in sids for sids in slots.values())
    coverage = "complete" if complete else "partial"
    presence = "sid-observed" if present else "sid-not-observed"
    return f"{coverage}/{presence}"


def make_record(event_id, parts="", *, host="FILE01.example.test", boot="boot-A",
                account=ACCOUNT, logon="0x44a"):
    return Record(
        f'<Event xmlns="{NS["w"]}"><System>'
        f'<Provider Name="{PROVIDER}"/><EventID>{event_id}</EventID>'
        f'<Channel>Security</Channel><Computer>{host}</Computer></System>'
        f'<EventData><Data Name="TargetUserSid">{account}</Data>'
        f'<Data Name="TargetLogonId">{logon}</Data>{parts}</EventData></Event>',
        boot,
    )


def chunk(idx, total, *sids, **context):
    payload = " ".join(f"%{{{sid}}}" for sid in sids)
    return make_record(4627,
                       f'<Data Name="EventIdx">{idx}</Data>'
                       f'<Data Name="EventCountTotal">{total}</Data>'
                       f'<Data Name="GroupMembership">{payload}</Data>', **context)


START = make_record(4624)
FIRST = chunk(1, 2, OTHER)
LAST = chunk(2, 2, GROUP, logon="0X044A")
CASES = (
    ("out-of-order", (LAST, FIRST), "complete/sid-observed"),
    ("duplicate-forward", (FIRST, FIRST, LAST), "complete/sid-observed"),
    ("hole-with-other-host", (FIRST, chunk(2, 2, GROUP, host="FILE02.example.test")),
     "partial/sid-not-observed"),
    ("hole-with-other-boot", (FIRST, chunk(2, 2, GROUP, boot="boot-B")),
     "partial/sid-not-observed"),
    ("sid-in-incomplete-list", (LAST,), "partial/sid-observed"),
    ("lookalike-sid", (chunk(1, 1, GROUP + "0"),), "complete/sid-not-observed"),
    ("conflicting-index", (FIRST, LAST, chunk(2, 2, OTHER)), "conflicting-fragments"),
    ("conflicting-total", (FIRST, chunk(2, 3, GROUP)), "conflicting-fragments"),
    ("target-mismatch", (chunk(1, 1, GROUP, account="S-1-5-21-100-200-300-1109"),),
     "no-matching-fragments"),
    ("missing-fields", (make_record(4627),), "input-needs-review"),
    ("empty-feed", (), "no-matching-fragments"),
)


def main():
    failures = 0
    for name, fragments, expected in CASES:
        found = assess(START, fragments, GROUP)
        passed = found == expected
        failures += int(not passed)
        print(f"{'PASS' if passed else 'FAIL'} {name}: {found}")
    print(f"{len(CASES) - failures}/{len(CASES)} cases passed")
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
