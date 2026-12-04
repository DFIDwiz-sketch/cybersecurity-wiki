#!/usr/bin/env python3
"""Join fictional Windows logon and account-change XML by SID and event time."""

from dataclasses import dataclass
from datetime import datetime
from xml.etree import ElementTree as ET

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
DOMAIN_CONTROLLERS = {"dc-training.example.test"}
WORKSTATION = "laptop-training.example.test"
ANALYST = "S-1-5-21-111-222-333-1104"
NAMESAKE = "S-1-5-21-111-222-333-1177"


@dataclass(frozen=True)
class Event:
    event_id: int
    host: str
    time: datetime
    fields: dict


def parse(xml):
    root = ET.fromstring(xml)
    stamp = root.find("e:System/e:TimeCreated", NS).attrib["SystemTime"]
    return Event(
        int(root.findtext("e:System/e:EventID", namespaces=NS)),
        root.findtext("e:System/e:Computer", namespaces=NS).casefold(),
        datetime.fromisoformat(stamp.replace("Z", "+00:00")),
        {data.attrib["Name"]: data.text for data in root.findall("e:EventData/e:Data", NS)},
    )


def fixture(event_id, minute, host, sid, logon_type="11"):
    sid_field = "TargetUserSid" if event_id == 4624 else "TargetSid"
    detail = f'<Data Name="{sid_field}">{sid}</Data>' if sid else ""
    if event_id == 4624:
        detail += f'<Data Name="LogonType">{logon_type}</Data>'
    return f"""<Event xmlns="{NS['e']}">
      <System><EventID>{event_id}</EventID><Computer>{host}</Computer>
        <TimeCreated SystemTime="2026-12-05T09:{minute:02}:00Z"/>
      </System>
      <EventData><Data Name="TargetUserName">analyst</Data>{detail}</EventData>
    </Event>"""


def review(logon, changes):
    if logon.event_id != 4624 or logon.fields.get("LogonType") != "11":
        return "outside type 11 scope"
    sid = logon.fields.get("TargetUserSid")
    if not sid or sid == "S-1-0-0":
        return "cached logon; target SID unavailable"
    earlier = [
        e for e in changes
        if e.host in DOMAIN_CONTROLLERS and e.event_id in (4722, 4725)
        and e.fields.get("TargetSid") == sid and e.time < logon.time
    ]
    if not earlier:
        return "cached logon; no earlier matched change in supplied records"
    latest = max(e.time for e in earlier)
    actions = {e.event_id for e in earlier if e.time == latest}
    if len(actions) != 1:
        return "cached logon; conflicting change order needs review"
    if actions == {4725}:
        return "cached logon after observed disable"
    return "cached logon after observed enable"


def main():
    dc = next(iter(DOMAIN_CONTROLLERS))
    logon = fixture(4624, 25, WORKSTATION, ANALYST)
    disable = fixture(4725, 7, dc, ANALYST)
    enable = fixture(4722, 18, dc, ANALYST)
    no_match = "cached logon; no earlier matched change in supplied records"
    cases = (
        ("ordinary cached logon", logon, [], no_match),
        ("same SID previously disabled", logon, [disable], "cached logon after observed disable"),
        ("same name, different SID", logon, [fixture(4725, 7, dc, NAMESAKE)], no_match),
        ("disable occurred later", logon, [fixture(4725, 40, dc, ANALYST)], no_match),
        ("newer enable observed", logon, [enable, disable], "cached logon after observed enable"),
        ("missing target SID", fixture(4624, 25, WORKSTATION, None), [disable],
         "cached logon; target SID unavailable"),
        ("unlock is outside scope", fixture(4624, 25, WORKSTATION, ANALYST, "13"), [disable],
         "outside type 11 scope"),
        ("unverified administrative source", logon, [fixture(4725, 7, WORKSTATION, ANALYST)], no_match),
        ("simultaneous conflicting changes", logon, [disable, fixture(4722, 7, dc, ANALYST)],
         "cached logon; conflicting change order needs review"),
    )
    for label, raw_logon, raw_changes, expected in cases:
        result = review(parse(raw_logon), [parse(change) for change in raw_changes])
        if result != expected:
            raise SystemExit(f"{label}: expected {expected!r}; got {result!r}")
        print(f"{label}: {result}")
    print(f"{len(cases)} checks passed")


if __name__ == "__main__":
    main()
