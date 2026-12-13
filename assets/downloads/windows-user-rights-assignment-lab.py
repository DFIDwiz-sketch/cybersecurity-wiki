"""Classify supplied synthetic Windows Security XML without changing policy."""

from dataclasses import dataclass
from xml.etree import ElementTree as ET

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
PROVIDER = "Microsoft-Windows-Security-Auditing"
HOST = "fs-lab.example"
GROUP = "S-1-5-21-100-200-300-1200"
SERVICE = "S-1-5-21-100-200-300-1201"
SYSTEM = "S-1-5-18"
WATCHED_RIGHT = "SeBackupPrivilege"


@dataclass(frozen=True)
class Finding:
    label: str
    actor: str | None = None
    target: str | None = None


def classify(xml: str) -> Finding:
    event = ET.fromstring(xml)
    provider = event.find("e:System/e:Provider", namespaces=NS)
    channel = event.findtext("e:System/e:Channel", namespaces=NS)
    if provider is None or provider.get("Name") != PROVIDER or channel != "Security":
        return Finding("unrelated-source")
    host = event.findtext("e:System/e:Computer", namespaces=NS)
    if (host or "").casefold() != HOST:
        return Finding("out-of-scope-host")

    kind = int(event.findtext("e:System/e:EventID", namespaces=NS))
    fields = {
        field.get("Name"): field.text or ""
        for field in event.findall("e:EventData/e:Data", namespaces=NS)
    }
    actor = fields.get("SubjectUserSid")
    if kind in {4717, 4718}:
        return Finding("system-access-policy-event", actor)
    rights = fields.get("PrivilegeList", "").split()
    if kind == 4672 and WATCHED_RIGHT in rights:
        return Finding("new-logon-privilege-evidence", actor)
    if kind == 4703:
        return Finding("token-adjustment-event", actor)
    if kind not in {4704, 4705}:
        return Finding("unrelated-event", actor)

    target = fields.get("TargetSid") or None
    if not target:
        return Finding("target-sid-unavailable", actor)
    if target != GROUP:
        return Finding("unrelated-target", actor, target)
    if WATCHED_RIGHT not in rights:
        return Finding("other-privilege-policy", actor, target)
    action = "privilege-assigned" if kind == 4704 else "privilege-removed"
    return Finding(action, actor, target)


def sample(kind: int, *, target: str | None = GROUP, actor: str = SYSTEM,
           privileges: str = WATCHED_RIGHT, host: str = HOST, provider: str = PROVIDER) -> str:
    event = ET.Element("Event", xmlns=NS["e"])
    system = ET.SubElement(event, "System")
    ET.SubElement(system, "Provider", Name=provider)
    ET.SubElement(system, "EventID").text = str(kind)
    ET.SubElement(system, "Channel").text = "Security"
    ET.SubElement(system, "Computer").text = host
    data = ET.SubElement(event, "EventData")
    ET.SubElement(data, "Data", Name="SubjectUserSid").text = actor
    ET.SubElement(data, "Data", Name="SubjectLogonId").text = "0x72e"
    if target is not None:
        ET.SubElement(data, "Data", Name="TargetSid").text = target
    # Simplified non-policy controls contain only fields used in this exercise.
    if kind in {4704, 4705, 4672}:
        ET.SubElement(data, "Data", Name="PrivilegeList").text = privileges
    if kind == 4703:
        ET.SubElement(data, "Data", Name="EnabledPrivilegeList").text = privileges
    return ET.tostring(event, encoding="unicode")


def main() -> None:
    cases = [
        ("multiple assigned rights", sample(4704, privileges="SeTimeZonePrivilege SeBackupPrivilege"),
         Finding("privilege-assigned", SYSTEM, GROUP)),
        ("assignment removed", sample(4705), Finding("privilege-removed", SYSTEM, GROUP)),
        ("different assigned right", sample(4704, privileges="SeTimeZonePrivilege"),
         Finding("other-privilege-policy", SYSTEM, GROUP)),
        ("missing recipient field", sample(4704, target=None),
         Finding("target-sid-unavailable", SYSTEM)),
        ("actor SID matches filter, recipient does not", sample(4704, actor=GROUP, target=SERVICE),
         Finding("unrelated-target", GROUP, SERVICE)),
        ("same SID on different host", sample(4704, host="other.example"), Finding("out-of-scope-host")),
        ("logon-related system access", sample(4717, target=None), Finding("system-access-policy-event", SYSTEM)),
        ("privilege listed at new logon", sample(4672, actor=SERVICE, target=None),
         Finding("new-logon-privilege-evidence", SERVICE)),
        ("runtime privilege adjustment", sample(4703, actor=SERVICE, target=None),
         Finding("token-adjustment-event", SERVICE)),
        ("lookalike event provider", sample(4704, provider="Example-Other-Provider"),
         Finding("unrelated-source")),
    ]
    for label, xml, expected in cases:
        got = classify(xml)
        if got != expected:
            raise SystemExit(f"{label}: got {got!r}, expected {expected!r}")
        print(f"{label}: {got.label}")
    print(f"{len(cases)}/{len(cases)} cases passed")


if __name__ == "__main__":
    main()
