#!/usr/bin/env python3
"""Read fictional 4689 evidence without Windows or a network."""

from xml.etree import ElementTree as ET


EVENT_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
AUDIT_PROVIDER = "Microsoft-Windows-Security-Auditing"


def read_exit(document):
    root = ET.fromstring(document)
    system = root.find("e:System", EVENT_NS)
    if system is None:
        raise ValueError("missing System")
    provider = system.find("e:Provider", EVENT_NS)
    if not (
        provider is not None
        and provider.get("Name") == AUDIT_PROVIDER
        and system.findtext("e:Channel", namespaces=EVENT_NS) == "Security"
        and system.findtext("e:EventID", namespaces=EVENT_NS) == "4689"
    ):
        raise ValueError("not a source Security 4689 audit event")
    data = {
        field.get("Name"): field.text
        for field in root.findall("e:EventData/e:Data", EVENT_NS)
    }
    raw = data.get("Status")
    code = int(raw, 16) if raw else None
    if code is not None and not 0 <= code <= 0xFFFFFFFF:
        raise ValueError("status outside HexInt32 range")
    return raw, code


def exercise(event, crash_match, app_result):
    if event is None:
        state = "exit_unobserved"
    else:
        raw, _ = read_exit(event)
        state = "exit_status_recorded" if raw else "exit_status_missing"
    crash = "crash_corroborated" if crash_match else "crash_unconfirmed"
    return state, crash, app_result


def fixture(status):
    status_xml = f'<Data Name="Status">{status}</Data>' if status is not None else ""
    return f"""
<Event xmlns="{EVENT_NS['e']}">
  <System>
    <Provider Name="{AUDIT_PROVIDER}" />
    <EventID>4689</EventID>
    <Version>0</Version>
    <Execution ProcessID="4" ThreadID="16" />
    <Channel>Security</Channel>
    <Computer>lab.example</Computer>
  </System>
  <EventData>
    <Data Name="ProcessId">0x1174</Data>
    <Data Name="ProcessName">C:\\Lab\\ExportWorker.exe</Data>
    {status_xml}
  </EventData>
</Event>
"""


def main():
    zero, seven, high = (fixture(raw) for raw in ("0x0", "0x7", "0xc0000005"))
    cases = (
        ("01-complete-report", zero, False, "accepted",
         ("exit_status_recorded", "crash_unconfirmed", "accepted")),
        ("02-zero-but-application-rejected", zero, False, "rejected",
         ("exit_status_recorded", "crash_unconfirmed", "rejected")),
        ("03-nonzero-without-crash-record", seven, False, "unknown",
         ("exit_status_recorded", "crash_unconfirmed", "unknown")),
        ("04-exception-like-value-alone", high, False, "unknown",
         ("exit_status_recorded", "crash_unconfirmed", "unknown")),
        ("05-verified-application-error-match", high, True, "unknown",
         ("exit_status_recorded", "crash_corroborated", "unknown")),
        ("06-missing-status-field", fixture(None), False, "unknown",
         ("exit_status_missing", "crash_unconfirmed", "unknown")),
        ("07-exit-audit-missing", None, False, "accepted",
         ("exit_unobserved", "crash_unconfirmed", "accepted")),
    )
    for label, event, fault, result, expected in cases:
        actual = exercise(event, fault, result)
        if actual != expected:
            raise SystemExit(f"{label}: expected {expected}, got {actual}")
        status = read_exit(event)[0] if event is not None else None
        print(f"{label}: raw={status or 'unknown'} | {' | '.join(actual)}")

    raw, unsigned = read_exit(high)
    signed = unsigned - (1 << 32) if unsigned & (1 << 31) else unsigned
    if (raw, unsigned, signed) != ("0xc0000005", 3221225477, -1073741819):
        raise SystemExit("HexInt32 normalization mismatch")
    print(f"HexInt32 check: {raw} = {unsigned} unsigned = {signed} signed")
    print(f"PASS {len(cases)}/{len(cases)} synthetic termination cases")


if __name__ == "__main__":
    main()
