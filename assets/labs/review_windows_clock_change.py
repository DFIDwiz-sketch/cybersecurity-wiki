#!/usr/bin/env python3
"""Inspect synthetic Windows Security XML without touching a system clock."""
from datetime import datetime, timezone
from decimal import Decimal
import re
from xml.etree import ElementTree as ET


NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
PROVIDER = "Microsoft-Windows-Security-Auditing"


def seconds(value):
    match = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d{1,7})?Z", value)
    if not match:
        raise ValueError(f"Expected an explicit UTC timestamp: {value}")
    whole = datetime.strptime(match[1], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    return Decimal(int(whole.timestamp())) + Decimal(match[2] or "0")


def sample(host, number, event, clock, old=None, new=None, channel="Security"):
    body = (f'<Data Name="PreviousTime">{old}</Data><Data Name="NewTime">{new}</Data>'
            if old is not None else "")
    return f"""<Event xmlns="{NS['e']}"><System>
      <Provider Name="{PROVIDER}"/><EventID>{event}</EventID>
      <TimeCreated SystemTime="{clock}"/><EventRecordID>{number}</EventRecordID>
      <Channel>{channel}</Channel><Computer>{host}</Computer>
      </System><EventData>{body}</EventData></Event>"""


def read(source, stream, xml):
    event = ET.fromstring(xml)
    sys = event.find("e:System", NS)
    data = {x.attrib["Name"]: x.text for x in event.findall("e:EventData/e:Data", NS)}
    clock = sys.find("e:TimeCreated", NS).attrib["SystemTime"]
    number = int(sys.findtext("e:EventRecordID", namespaces=NS))
    host = sys.findtext("e:Computer", namespaces=NS)
    channel = sys.findtext("e:Channel", namespaces=NS)
    event_id = int(sys.findtext("e:EventID", namespaces=NS))
    jump = None
    if (event_id == 4616 and channel == "Security"
            and sys.find("e:Provider", NS).attrib["Name"] == PROVIDER
            and {"PreviousTime", "NewTime"} <= data.keys()):
        jump = seconds(data["NewTime"]) - seconds(data["PreviousTime"])
    return (source, host, channel, stream), number, seconds(clock), jump


def inversions(rows):
    by_scope = {}
    for scope, number, stamp, _ in rows:
        by_scope.setdefault(scope, []).append((number, stamp))
    reversals = []
    for group in by_scope.values():
        group.sort()
        reversals.extend((left[0], right[0]) for left, right in zip(group, group[1:])
                         if left[0] < right[0] and left[1] > right[1])
    return reversals


def check(label, success):
    if not success:
        raise SystemExit(f"Failed: {label}")
    print(label)


def main():
    before = "2026-10-02T12:00:02.0000000Z"
    after = "2026-10-02T11:58:02.0000000Z"
    event_a = read("original", "segment-1", sample("HOST-A", 120, 4624,
                                                  "2026-10-02T12:00:00Z"))
    jump = read("original", "segment-1", sample("HOST-A", 121, 4616, after, before, after))
    next_a = read("original", "segment-1", sample("HOST-A", 122, 4688,
                                                 "2026-10-02T11:58:07Z"))
    forward = read("original", "segment-1", sample("HOST-B", 123, 4616, before, after, before))
    fine = read("original", "segment-1", sample("HOST-C", 123, 4616, before,
                                                before, "2026-10-02T12:00:02.0000001Z"))
    collector = read("collector-copy", "segment-1", sample("HOST-A", 122, 4688, after))
    later_log = read("original", "segment-2", sample("HOST-A", 123, 4688, after))
    other_host = read("original", "segment-1", sample("HOST-B", 124, 4688, after))
    partial = read("original", "segment-1", sample("HOST-D", 123, 4616, after))
    check("backward step is -120 seconds", jump[3] == -120)
    check("forward step is +120 seconds", forward[3] == 120)
    check("seventh fractional digit preserved", fine[3] == Decimal("0.0000001"))
    check("record order can reverse wall-clock order",
          inversions([next_a, event_a, jump]) == [(120, 121)])
    check("collector, other host and new segment remain separate",
          not inversions([event_a, collector, later_log, other_host]))
    check("missing change fields stay unknown", partial[3] is None)
    # NewTime is an observed clock value, not a calibrated reference clock.
    print("6 controls passed.")


if __name__ == "__main__":
    main()
