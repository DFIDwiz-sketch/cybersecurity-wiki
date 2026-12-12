#!/usr/bin/env python3
"""Compare fictional AD snapshots and 4738 fields offline.

All SIDs and records are synthetic. No directory, token or network is read.
"""
from xml.etree import ElementTree as ET

DOMAIN_A = "S-1-5-21-111-222-333"
DOMAIN_B = "S-1-5-21-444-555-666"
USER = DOMAIN_A + "-1104"
OTHER_USER = DOMAIN_B + "-1104"
GROUPS = {
    DOMAIN_A + "-513": "Domain Users",
    DOMAIN_A + "-2107": "Operations Review",
    DOMAIN_B + "-2107": "Training Review",
}
EVENT_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def primary_sid(account_sid, rid):
    domain, _ = account_sid.rsplit("-", 1)
    return f"{domain}-{int(rid)}"


def snapshot(account_sid, rid, explicit_groups, expected_sid):
    sid = primary_sid(account_sid, rid)
    resolved = GROUPS.get(sid)
    if resolved is None:
        return sid, "unresolved", sid in explicit_groups
    baseline = "expected" if sid == expected_sid else "review"
    return sid, baseline, sid in explicit_groups


def event_4738(rid_field):
    # This is abbreviated XML for a normalized lab record.
    xml = f"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    <System><EventID>4738</EventID><Computer>dc-a.lab.example</Computer></System>
    <EventData><Data Name="TargetSid">{USER}</Data>
    <Data Name="PrimaryGroupId">{rid_field}</Data></EventData></Event>"""
    event = ET.fromstring(xml)
    fields = {x.attrib["Name"]: x.text for x in event.findall("e:EventData/e:Data", EVENT_NS)}
    reported = (fields["PrimaryGroupId"] or "").strip()
    return primary_sid(fields["TargetSid"], reported) if reported.isdecimal() else None


def check(label, got, expected):
    if got != expected:
        raise SystemExit(f"{label}: expected {expected}, observed {got}")
    print(f"{label}: {got}")


def main():
    usual = DOMAIN_A + "-513"
    expected_group = DOMAIN_A + "-2107"
    check("default without explicit link", snapshot(USER, 513, (), usual),
          (usual, "expected", False))
    check("nondefault without explicit link", snapshot(USER, 2107, (), usual),
          (expected_group, "review", False))
    check("approved nondefault baseline", snapshot(USER, 2107, (), expected_group),
          (expected_group, "expected", False))
    check("same RID in another domain", primary_sid(OTHER_USER, 2107),
          DOMAIN_B + "-2107")
    check("group missing from the export", snapshot(USER, 9999, (), usual),
          (DOMAIN_A + "-9999", "unresolved", False))
    check("4738 reports new RID", event_4738("2107"), expected_group)
    check("4738 placeholder", event_4738("-"), None)
    print("7 synthetic checks matched")


if __name__ == "__main__":
    main()
