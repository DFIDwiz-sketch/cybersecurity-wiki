"""Synthetic Sysmon DNS evidence. No Windows, files or network required."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from xml.etree import ElementTree as ET

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
PROVIDER = "Microsoft-Windows-Sysmon"
CHANNEL = f"{PROVIDER}/Operational"
NOW = datetime(2026, 12, 17, 0, 0, tzinfo=timezone.utc)
GUID = "{01234567-89ab-cdef-0123-456789abcdef}"
NAME = "updates.training.example."
ADDRESS = "192.0.2.22"


@dataclass(frozen=True)
class Process:
    host: str
    guid: str
    pid: int
    time: datetime
    address: str = ""


@dataclass(frozen=True)
class WireQuery:
    client_host: str  # Already mapped using trusted lab inventory
    name: str
    time: datetime


def synthetic_xml(status="0", results=ADDRESS, guid=GUID, event_id=22,
                  provider=PROVIDER):
    root = ET.Element("Event", xmlns=NS["e"])
    system = ET.SubElement(root, "System")
    ET.SubElement(system, "Provider", Name=provider)
    ET.SubElement(system, "Channel").text = CHANNEL
    ET.SubElement(system, "EventID").text = str(event_id)
    ET.SubElement(system, "Computer").text = "ws-a.training.example"
    data = ET.SubElement(root, "EventData")
    for key, value in {
        "ProcessGuid": guid, "ProcessId": "4212", "UtcTime": NOW.isoformat(),
        "Image": r"C:\Training\client.exe", "QueryName": NAME,
        "QueryStatus": status, "QueryResults": results,
    }.items():
        ET.SubElement(data, "Data", Name=key).text = value
    return ET.tostring(root, encoding="unicode")


def evaluate(xml, process=None, wire=(), connections=()):
    event = ET.fromstring(xml)
    system = event.find("e:System", NS)
    if (system.find("e:Provider", NS).get("Name") != PROVIDER
            or system.findtext("e:Channel", namespaces=NS) != CHANNEL
            or system.findtext("e:EventID", namespaces=NS) != "22"):
        return ("wrong-event",)

    fields = {item.get("Name"): item.text or ""
              for item in event.findall("e:EventData/e:Data", NS)}
    host = system.findtext("e:Computer", namespaces=NS)
    guid = fields["ProcessGuid"]
    time = datetime.fromisoformat(fields["UtcTime"])
    name = fields["QueryName"].lower().removesuffix(".")
    process_link = ("process-linked" if process and guid
                    and (process.host, process.guid) == (host, guid)
                    and process.time <= time else "process-unlinked")

    # This five-second tolerance is an explicit fixture assumption.
    candidates = [r for r in wire if r.client_host == host
                  and r.name.lower().removesuffix(".") == name
                  and abs(r.time - time) <= timedelta(seconds=5)]
    wire_result = {0: "wire-unobserved", 1: "wire-candidate"}.get(
        len(candidates), "wire-ambiguous")

    # The fixture uses one plain address, not the full QueryResults grammar.
    try:
        address = ip_address(fields["QueryResults"])
    except ValueError:
        address = None
    link = any(address and row.address == str(address)
               and (row.host, row.guid) == (host, guid)
               and time <= row.time <= time + timedelta(seconds=5)
               for row in connections) if guid and fields["QueryStatus"] == "0" else False
    return (process_link, wire_result,
            "connection-candidate" if link else "connection-unlinked")


HOST = "ws-a.training.example"
START = Process(HOST, GUID, 4212, NOW - timedelta(seconds=10))
CONNECT = Process(HOST, GUID, 4212, NOW + timedelta(seconds=2), ADDRESS)
WIRE = WireQuery(HOST, NAME.upper().removesuffix("."), NOW - timedelta(seconds=1))

BASE = ("process-linked", "wire-unobserved", "connection-unlinked")
NO_LINK = ("process-unlinked", "wire-unobserved", "connection-unlinked")
CASES = [
    ("all sources", synthetic_xml(), START, [WIRE], [CONNECT],
     ("process-linked", "wire-candidate", "connection-candidate")),
    ("endpoint only", synthetic_xml(), START, [], [], BASE),
    ("two wire candidates", synthetic_xml(), START, [WIRE, WireQuery(HOST, NAME, NOW)],
     [], ("process-linked", "wire-ambiguous", "connection-unlinked")),
    ("same name on another host", synthetic_xml(), START,
     [WireQuery("ws-b.training.example", NAME, NOW)], [], BASE),
    ("same PID, new process", synthetic_xml(),
     Process(HOST, GUID.replace("ef}", "aa}"), 4212, START.time), [], [], NO_LINK),
    ("same GUID on another host", synthetic_xml(),
     Process("ws-b.training.example", GUID, 4212, START.time), [], [], NO_LINK),
    ("no process GUID", synthetic_xml(guid=""), START, [], [CONNECT], NO_LINK),
    ("failed name resolution", synthetic_xml(status="9003", results=""), START,
     [WIRE], [CONNECT], ("process-linked", "wire-candidate", "connection-unlinked")),
    ("connection precedes lookup", synthetic_xml(), START, [],
     [Process(HOST, GUID, 4212, NOW - timedelta(seconds=1), ADDRESS)], BASE),
    ("packet outside time window", synthetic_xml(), START,
     [WireQuery(HOST, NAME, NOW - timedelta(seconds=6))], [], BASE),
    ("different provider", synthetic_xml(provider="Training"), START, [], [],
     ("wrong-event",)),
    ("different event ID", synthetic_xml(event_id=3), START, [], [], ("wrong-event",)),
]


if __name__ == "__main__":
    passed = 0
    for label, xml, process, wire, links, expected in CASES:
        actual = evaluate(xml, process, wire, links)
        passed += actual == expected
        print(f"{label}: {', '.join(actual)}")
        if actual != expected:
            print(f"  expected: {expected}")
    print(f"{passed}/{len(CASES)} matched")
    raise SystemExit(passed != len(CASES))
