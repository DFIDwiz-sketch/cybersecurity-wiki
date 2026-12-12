"""Classify fictional Windows Security XML. Requires Python 3.10+."""

import re
from uuid import UUID
from xml.etree import ElementTree as ET

NS = {"event": "http://schemas.microsoft.com/win/2004/08/events/event"}
PROVIDER = "Microsoft-Windows-Security-Auditing"
MIGRATION = "OU=Migration,DC=lab,DC=example"
MANAGED = "OU=Managed,DC=lab,DC=example"
QUARANTINE = "OU=Quarantine,DC=lab,DC=example"
LAB_GUID = "459a772a-0040-4b81-86c8-43def3707ae8"
ACTOR = "S-1-5-21-1111-2222-3333-1105"
# Only the first boundary is needed in this fixture. Treat escaped characters
# as part of the leaf RDN. This is not a complete DN parser or canonicalizer.
LEAF_AND_PARENT = re.compile(r"^(?:\\[0-9A-Fa-f]{2}|\\.|[^\\,])+,(.+)$")
PARENT_ZONES = {MIGRATION: "migration", MANAGED: "managed", QUARANTINE: "quarantine"}


def classify(xml, approved_moves):
    root = ET.fromstring(xml)
    system = root.find("event:System", NS)
    if system is None:
        return "other-record"
    provider = system.find("event:Provider", NS)
    if (
        provider is None or provider.get("Name") != PROVIDER
        or system.findtext("event:Channel", namespaces=NS) != "Security"
        or system.findtext("event:EventID", namespaces=NS) != "5139"
    ):
        return "other-record"
    named = {
        item.get("Name"): item.text
        for item in root.findall("event:EventData/event:Data", NS)
    }
    try:
        guid = str(UUID(named.get("ObjectGUID") or ""))
    except ValueError:
        return "insufficient-evidence"
    actor = named.get("SubjectUserSid")
    object_class = named.get("ObjectClass")
    old = LEAF_AND_PARENT.fullmatch(named.get("OldObjectDN") or "")
    new = LEAF_AND_PARENT.fullmatch(named.get("NewObjectDN") or "")
    if not actor or not object_class or not old or not new:
        return "insufficient-evidence"
    if object_class != "computer":
        return "outside-computer-scope"
    source, destination = old[1], new[1]
    if source not in PARENT_ZONES or destination not in PARENT_ZONES:
        return "inventory-lookup-needed"
    if source == destination:
        return "no-parent-change-in-fixture"
    if (guid, actor, source, destination) in approved_moves:
        return "matches-approved-route"
    if source == QUARANTINE or destination == MANAGED:
        return "review-unapproved-sensitive-route"
    return "other-move-recorded"


def fixture(source=MIGRATION, destination=MANAGED, leaf="CN=WS-014",
            guid=LAB_GUID, actor=ACTOR, object_class="computer", event_id="5139"):
    root = ET.Element("Event", xmlns=NS["event"])
    system = ET.SubElement(root, "System")
    ET.SubElement(system, "Provider", Name=PROVIDER)
    ET.SubElement(system, "Channel").text = "Security"
    ET.SubElement(system, "EventID").text = event_id
    data = ET.SubElement(root, "EventData")
    fields = {
        "SubjectUserSid": actor,
        "ObjectGUID": guid,
        "ObjectClass": object_class,
        "OldObjectDN": f"{leaf},{source}",
        "NewObjectDN": f"{leaf},{destination}",
    }
    for name, value in fields.items():
        ET.SubElement(data, "Data", Name=name).text = value
    return ET.tostring(root, encoding="unicode")


def main():
    # Approval is assumed pre-filtered to this forest and review window.
    approved = {(LAB_GUID, ACTOR, MIGRATION, MANAGED)}
    cases = [
        ("approved computer move", fixture(), "matches-approved-route"),
        ("escaped comma in leaf", fixture(leaf=r"CN=Lab\, Device"), "matches-approved-route"),
        ("different actor", fixture(actor="S-1-5-21-1111-2222-3333-1110"), "review-unapproved-sensitive-route"),
        ("quarantine exit", fixture(source=QUARANTINE), "review-unapproved-sensitive-route"),
        ("misleading OU name", fixture(destination="OU=Managed-Old,DC=lab,DC=example"), "inventory-lookup-needed"),
        ("no parent change", fixture(destination=MIGRATION), "no-parent-change-in-fixture"),
        ("attribute event", fixture(event_id="5136"), "other-record"),
        ("missing GUID", fixture(guid=""), "insufficient-evidence"),
        ("different object class", fixture(object_class="user"), "outside-computer-scope"),
        ("other route", fixture(source=MANAGED, destination=MIGRATION), "other-move-recorded"),
    ]
    passed = 0
    for label, xml, expected in cases:
        actual = classify(xml, approved)
        if actual == expected:
            passed += 1
            print(f"PASS {label}: {actual}")
        else:
            print(f"FAIL {label}: expected {expected}, got {actual}")
    print(f"{passed}/{len(cases)} fictional cases matched.")
    return int(passed != len(cases))


if __name__ == "__main__":
    raise SystemExit(main())
