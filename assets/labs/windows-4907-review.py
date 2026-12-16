#!/usr/bin/env python3
"""Review fictional 4907 records and a simulated known-write check."""

import re
import xml.etree.ElementTree as ET

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
EVENT_NS = NS["e"]
PROVIDER = "Microsoft-Windows-Security-Auditing"
HOST = "FILELAB-01.example"
PATH = r"C:\AuditLab\sample.txt"
WRITE = "S:(AU;SA;0x2;;;WD)"
FAILURE = "S:(AU;FA;0x2;;;WD)"
READ = "S:(AU;SA;0x1;;;WD)"
ACE = re.compile(r"\(AU;(SA|FA|SAFA|FASA);(0x[0-9a-fA-F]+);;;WD\)")


def sample(event_id, host=HOST, path=PATH, **fields):
    root = ET.Element("Event", xmlns=EVENT_NS)
    system = ET.SubElement(root, "System")
    ET.SubElement(system, "Provider", Name=PROVIDER)
    ET.SubElement(system, "EventID").text = str(event_id)
    ET.SubElement(system, "Channel").text = "Security"
    ET.SubElement(system, "Computer").text = host
    data = ET.SubElement(root, "EventData")
    for name, value in {"ObjectType": "File", "ObjectName": path, **fields}.items():
        ET.SubElement(data, "Data", Name=name).text = value
    return ET.tostring(root, encoding="unicode")


def parse(xml):
    root = ET.fromstring(xml)
    system = root.find("e:System", NS)
    provider = system.find("e:Provider", NS)
    if provider.get("Name") != PROVIDER or system.findtext("e:Channel", namespaces=NS) != "Security":
        raise ValueError("Unexpected event source")
    data = {d.attrib["Name"]: d.text or "" for d in root.findall("e:EventData/e:Data", NS)}
    return int(system.findtext("e:EventID", namespaces=NS)), system.findtext("e:Computer", namespaces=NS), data


def success_write(descriptor):
    # Deliberately accepts only the simple audit ACEs used in this exercise.
    if not descriptor.startswith("S:"):
        return None
    body = descriptor[2:]
    entries = list(ACE.finditer(body))
    if not body or "".join(m.group() for m in entries) != body:
        return None
    return any("SA" in m[1] and int(m[2], 16) & 0x2 for m in entries)


def review(change, known_write, local, forwarded):
    event_id, host, data = parse(change)
    if event_id != 4907 or data.get("ObjectType") != "File":
        return "different-event"
    before, after = (success_write(data.get(k, "")) for k in ("OldSd", "NewSd"))
    if before is None or after is None:
        return "descriptor-unresolved"
    if before and not after:
        return "local-success-write-entry-lost"
    if not known_write:
        return "no-known-write-test"

    def recorded(events):
        for item in events:
            event_id, observed_host, fields = parse(item)
            if (event_id == 4663 and observed_host == host
                    and fields.get("ObjectType") == "File"
                    and fields.get("ObjectName") == data["ObjectName"]
                    and int(fields.get("AccessMask", "0"), 16) & 0x2):
                return True
        return False

    if not recorded(local):
        return "expected-local-record-unobserved"
    if not recorded(forwarded):
        return "source-observed-collector-unconfirmed"
    return "sample-observed-at-both"


def main():
    changed = sample(4907, OldSd=READ, NewSd=WRITE)
    use = sample(4663, AccessMask="0x6")
    cases = [
        ("R01", changed, True, [use], [use], "sample-observed-at-both"),
        ("R02", sample(4907, OldSd=WRITE, NewSd=FAILURE), False, [], [],
         "local-success-write-entry-lost"),
        ("R03", sample(4907, OldSd=WRITE, NewSd="S:AI"), False, [], [],
         "descriptor-unresolved"),
        ("R04", changed, True, [use], [], "source-observed-collector-unconfirmed"),
        ("R05", changed, True, [sample(4663, host="FILELAB-02.example", AccessMask="0x2")],
         [use], "expected-local-record-unobserved"),
        ("R06", changed, True, [sample(4663, AccessMask="0x1")], [],
         "expected-local-record-unobserved"),
        ("R07", changed, False, [], [], "no-known-write-test"),
        ("R08", sample(4670), True, [use], [use], "different-event"),
    ]
    for label, change, tested, local, forward, expected in cases:
        actual = review(change, tested, local, forward)
        if actual != expected:
            raise SystemExit(f"{label}: expected {expected}, got {actual}")
        print(f"{label}: {actual}")
    print(f"Passed {len(cases)} fictional cases.")


if __name__ == "__main__":
    main()
