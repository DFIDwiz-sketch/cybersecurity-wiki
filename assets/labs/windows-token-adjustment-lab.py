"""Join synthetic Windows 4703 XML to fictional process intervals offline."""
from dataclasses import dataclass
from datetime import datetime
from xml.etree import ElementTree as ET

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
PROVIDER = "Microsoft-Windows-Security-Auditing"
SUBJECT = "S-1-5-21-100-200-300-1101"
TARGET = "S-1-5-21-100-200-300-1201"
TIME = 12


@dataclass(frozen=True)
class Process:
    host: str
    boot: str
    pid: int
    first: int
    end: int
    image: str
    name: str


def fictional_event(*, host="LAB-A.example", pid="0x450",
                    image=r"C:\Training\BackupWorker.exe",
                    enabled="SeBackupPrivilege", disabled="-", target=SUBJECT):
    event = ET.Element("Event", {"xmlns": NS[1:-1]})
    system = ET.SubElement(event, "System")
    ET.SubElement(system, "Provider", {"Name": PROVIDER})
    ET.SubElement(system, "EventID").text = "4703"
    ET.SubElement(system, "Version").text = "0"
    ET.SubElement(system, "Channel").text = "Security"
    ET.SubElement(system, "Computer").text = host
    ET.SubElement(system, "TimeCreated", {"SystemTime": "2026-12-12T00:00:12Z"})
    ET.SubElement(system, "Execution", {"ProcessID": "4"})
    nodes = ET.SubElement(event, "EventData")
    fields = {
        "SubjectUserSid": SUBJECT, "SubjectLogonId": "0x725",
        "TargetUserSid": target, "TargetLogonId": "0x725" if target == SUBJECT else "0x926",
        "ProcessName": image, "ProcessId": pid,
        "EnabledPrivilegeList": enabled, "DisabledPrivilegeList": disabled,
    }
    for key, value in fields.items():
        if value is not None:
            ET.SubElement(nodes, "Data", {"Name": key}).text = value
    return ET.tostring(event, encoding="unicode")


def identify(xml, boot, processes):
    event = ET.fromstring(xml)
    system = event.find(NS + "System")
    if (system.find(NS + "Provider").get("Name") != PROVIDER
            or system.findtext(NS + "EventID") != "4703"
            or system.findtext(NS + "Version") != "0"
            or system.findtext(NS + "Channel") != "Security"):
        raise ValueError("unexpected source schema")
    host = system.findtext(NS + "Computer")
    start = datetime.fromisoformat("2026-12-12T00:00:00+00:00")
    recorded = system.find(NS + "TimeCreated").get("SystemTime").replace("Z", "+00:00")
    seconds = (datetime.fromisoformat(recorded) - start).total_seconds()
    fields = {n.get("Name"): n.text for n in event.findall(f"{NS}EventData/{NS}Data")}
    if not all(fields.get(key) for key in
               ("ProcessId", "ProcessName", "EnabledPrivilegeList", "DisabledPrivilegeList",
                "SubjectUserSid", "TargetUserSid", "SubjectLogonId", "TargetLogonId")):
        return "missing-required-fields"
    raw_pid = fields["ProcessId"]
    pid = int(raw_pid, 16 if raw_pid.lower().startswith("0x") else 10)
    eligible = [p for p in processes if p.host == host and p.boot == boot and
                p.pid == pid and p.first <= seconds < p.end]
    if len(eligible) > 1:
        return "ambiguous-lifetime"
    if not eligible:
        return "no-process-evidence"
    process = eligible[0]
    if process.image.casefold() != fields["ProcessName"].casefold():
        return "image-conflict"
    enabled = fields["EnabledPrivilegeList"].split()
    disabled = fields["DisabledPrivilegeList"].split()
    direction = "enable" if enabled != ["-"] else "none"
    if disabled != ["-"]:
        direction = "both" if direction == "enable" else "disable"
    distinct = ((fields["SubjectUserSid"], fields["SubjectLogonId"]) !=
                (fields["TargetUserSid"], fields["TargetLogonId"]))
    return f"{direction}:{process.name}" + (":distinct-target" if distinct else "")


def main():
    image = r"C:\Training\BackupWorker.exe"
    current = Process("LAB-A.example", "boot-a", 1104, 8, 15, image, "backup-current")
    earlier = Process("LAB-A.example", "boot-a", 1104, 1, 5, image, "backup-earlier")
    other_host = Process("LAB-B.example", "boot-a", 1104, 8, 15, image, "other-host")
    other_boot = Process("LAB-A.example", "boot-b", 1104, 8, 15, image, "other-boot")
    header_pid = Process("LAB-A.example", "boot-a", 4, 0, 100, image, "header-decoy")
    overlap = Process("LAB-A.example", "boot-a", 1104, 9, 20, image, "overlap")
    records = (current, earlier, other_host, other_boot, header_pid)
    cases = [
        ("enable-payload-pid", fictional_event(), records, "enable:backup-current"),
        ("disable-payload-pid", fictional_event(enabled="-", disabled="SeBackupPrivilege"), records,
         "disable:backup-current"),
        ("mixed-adjustment", fictional_event(disabled="SeRestorePrivilege"), records, "both:backup-current"),
        ("subject-target-differ", fictional_event(target=TARGET), records, "enable:backup-current:distinct-target"),
        ("missing-list-field", fictional_event(disabled=None), records, "missing-required-fields"),
        ("host-scope", fictional_event(), (other_host,), "no-process-evidence"),
        ("boot-scope", fictional_event(), (other_boot,), "no-process-evidence"),
        ("expired-pid", fictional_event(), (earlier,), "no-process-evidence"),
        ("image-conflict", fictional_event(image=r"C:\Training\Different.exe"), records, "image-conflict"),
        ("overlap-uncertain", fictional_event(), records + (overlap,), "ambiguous-lifetime"),
    ]
    passed = 0
    for label, xml, intervals, expected in cases:
        actual = identify(xml, "boot-a", intervals)
        print(f"{label:24} {actual}")
        if actual == expected:
            passed += 1
        else:
            print(f"  expected: {expected}")
    print(f"{passed}/{len(cases)} synthetic cases matched at t={TIME}s")
    return int(passed != len(cases))


if __name__ == "__main__":
    raise SystemExit(main())
