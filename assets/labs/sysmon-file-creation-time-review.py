#!/usr/bin/env python3
"""Read invented Sysmon XML. No Windows access or timestamp writes."""

from datetime import datetime
from xml.etree import ElementTree


PROVIDER = "Microsoft-Windows-Sysmon"
CHANNEL = "Microsoft-Windows-Sysmon/Operational"
NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
GUID = "{11111111-2222-3333-4444-555555555555}"
BEFORE = "2026-12-16 10:03:02.310"
EARLIER = "2025-07-18 20:00:00.000"
LATER = "2026-12-20 02:00:00.000"


def invented_event(event_id, computer, at, provider=PROVIDER, **fields):
    """Construct only public, fictional fixture values."""
    event = ElementTree.Element("Event", xmlns=NS["e"])
    system = ElementTree.SubElement(event, "System")
    ElementTree.SubElement(system, "Provider", Name=provider)
    ElementTree.SubElement(system, "EventID").text = str(event_id)
    ElementTree.SubElement(system, "TimeCreated", SystemTime=at)
    ElementTree.SubElement(system, "Channel").text = CHANNEL
    ElementTree.SubElement(system, "Computer").text = computer
    data = ElementTree.SubElement(event, "EventData")
    for key, value in fields.items():
        ElementTree.SubElement(data, "Data", Name=key).text = value
    return ElementTree.tostring(event)


def read_record(raw):
    event = ElementTree.fromstring(raw)
    system = event.find("e:System", NS)
    provider = system.find("e:Provider", NS).get("Name")
    channel = system.findtext("e:Channel", namespaces=NS)
    if provider != PROVIDER or channel != CHANNEL:
        return None

    clock = system.find("e:TimeCreated", NS).get("SystemTime")
    return {
        "id": int(system.findtext("e:EventID", namespaces=NS)),
        "host": system.findtext("e:Computer", namespaces=NS),
        "time": datetime.fromisoformat(clock),
        "fields": {f.get("Name"): f.text for f in event.findall("e:EventData/e:Data", NS)},
    }


def describe_change(record, processes):
    if record is None or record["id"] != 2:
        return "not-event-2", None
    fields = record["fields"]
    before = fields.get("PreviousCreationUtcTime")
    after = fields.get("CreationUtcTime")
    if not before or not after:
        direction = "missing-attribute"
    else:
        old_value = datetime.fromisoformat(before)
        new_value = datetime.fromisoformat(after)
        direction = ("backward" if new_value < old_value else
                     "forward" if new_value > old_value else "same-value")

    matches = [
        p for p in processes
        if p is not None and p["id"] == 1
        and p["host"] == record["host"]
        and fields.get("ProcessGuid")
        and p["fields"].get("ProcessGuid") == fields["ProcessGuid"]
        and p["time"] <= record["time"]
    ]
    writer = matches[0]["fields"].get("Image") if len(matches) == 1 else None
    return direction, writer


def main():
    host = "lab-a.example.invalid"
    observed = "2026-12-16T10:04:00.270Z"
    image = r"C:\Lab\RestoreExample.exe"
    target = r"C:\Lab\report.txt"
    process = read_record(invented_event(1, host, "2026-12-16T10:02:00Z",
                                         Image=image, ProcessGuid=GUID))
    remote = read_record(invented_event(1, "lab-b.example.invalid", "2026-12-16T10:02:01Z",
                                        Image=r"C:\Lab\Unrelated.exe", ProcessGuid=GUID))
    late = read_record(invented_event(1, host, "2026-12-16T10:05:00Z",
                                      Image=image, ProcessGuid=GUID))
    backward = read_record(invented_event(2, host, observed, ProcessGuid=GUID,
                                           TargetFilename=target, CreationUtcTime=EARLIER,
                                           PreviousCreationUtcTime=BEFORE))
    forward = read_record(invented_event(2, host, observed, ProcessGuid=GUID,
                                          TargetFilename=target, CreationUtcTime=LATER,
                                          PreviousCreationUtcTime=BEFORE))
    missing = read_record(invented_event(2, host, observed, ProcessGuid=GUID,
                                          TargetFilename=target, CreationUtcTime=EARLIER))
    creation = read_record(invented_event(11, host, "2026-12-16T10:03:02.310Z",
                                           TargetFilename=target, CreationUtcTime=BEFORE))
    other = read_record(invented_event(2, host, observed, provider="Other-Provider"))
    cases = [
        ("observed-today-attribute-earlier", backward, [], ("backward", None)),
        ("later-attribute", forward, [], ("forward", None)),
        ("same-host-writer", backward, [remote, process], ("backward", image)),
        ("other-host-only", backward, [remote], ("backward", None)),
        ("later-start-only", backward, [late], ("backward", None)),
        ("unknown-previous-value", missing, [], ("missing-attribute", None)),
        ("file-create-is-separate", creation, [], ("not-event-2", None)),
        ("unrelated-provider", other, [], ("not-event-2", None)),
    ]
    failures = 0
    for label, change, candidates, expected in cases:
        actual = describe_change(change, candidates)
        if actual == expected:
            print(f"PASS {label}: {actual}")
        else:
            print(f"FAIL {label}: expected {expected}, got {actual}")
            failures += 1
    return int(failures > 0)


if __name__ == "__main__":
    raise SystemExit(main())
