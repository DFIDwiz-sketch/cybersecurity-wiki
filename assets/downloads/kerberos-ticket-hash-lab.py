"""Read synthetic Kerberos event XML and classify a bounded 4768/4769 join."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from xml.etree import ElementTree as ET

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
PROVIDER = "Microsoft-Windows-Security-Auditing"
REALM = "LAB.EXAMPLE"
LOOKBACK = timedelta(seconds=7200)


@dataclass(frozen=True)
class Event:
    kind: int
    dc: str
    record: str
    created: datetime
    status: int
    realm: str
    fingerprint: str | None


def read_event(xml):
    root = ET.fromstring(xml)
    assert root.find("e:System/e:Provider", NS).get("Name") == PROVIDER
    assert root.findtext("e:System/e:Channel", namespaces=NS) == "Security"
    kind = int(root.findtext("e:System/e:EventID", namespaces=NS))
    values = {
        field.get("Name"): field.text or ""
        for field in root.findall("e:EventData/e:Data", NS)
    }
    key = {4768: "ResponseTicket", 4769: "RequestTicketHash"}[kind]
    fingerprint = values.get(key, "")
    if fingerprint.strip().casefold() in {"", "-", "n/a"}:
        fingerprint = None
    return Event(
        kind=kind,
        dc=root.findtext("e:System/e:Computer", namespaces=NS),
        record=root.findtext("e:System/e:EventRecordID", namespaces=NS),
        created=datetime.fromisoformat(
            root.find("e:System/e:TimeCreated", NS).get("SystemTime").replace("Z", "+00:00")
        ),
        status=int(values["Status"], 0),
        realm=values["TargetDomainName"],
        fingerprint=fingerprint,
    )


def correlate(request, issuance_rows):
    if request.kind != 4769 or request.realm != REALM:
        return "out_of_scope", ()
    if request.status != 0:
        return "request_failed", ()
    if request.fingerprint is None:
        return "request_hash_unavailable", ()

    # Identical Event objects represent repeat delivery in the fixture.
    # A live pipeline must establish source identities and log epochs first.
    candidates = {
        issue for issue in issuance_rows
        if issue.kind == 4768
        and issue.status == 0
        and issue.realm == request.realm
        and issue.fingerprint == request.fingerprint
        and request.created - LOOKBACK <= issue.created <= request.created
    }
    sources = tuple(sorted(f"{event.dc}/{event.record}" for event in candidates))
    if len(candidates) == 1:
        return "linked_issuance", sources
    if candidates:
        return "ambiguous_issuance", sources
    return "issuance_unobserved", ()


def sample(event_id, record, dc, clock, *, fingerprint="TGT-A", status="0x0", realm=REALM):
    hash_field = "ResponseTicket" if event_id == 4768 else "RequestTicketHash"
    ticket_xml = "" if fingerprint is None else f'<Data Name="{hash_field}">{fingerprint}</Data>'
    return f"""<Event xmlns="{NS['e']}">
      <System>
        <Provider Name="{PROVIDER}"/>
        <EventID>{event_id}</EventID><Version>2</Version>
        <TimeCreated SystemTime="2026-12-13T{clock}Z"/>
        <EventRecordID>{record}</EventRecordID>
        <Channel>Security</Channel><Computer>{dc}.lab.example</Computer>
      </System>
      <EventData>
        <Data Name="Status">{status}</Data><Data Name="TargetDomainName">{realm}</Data>
        {ticket_xml}
      </EventData>
    </Event>"""


def main():
    issue = sample(4768, 10, "dc-a", "08:00:00")
    second_issue = sample(4768, 13, "dc-a", "08:01:00")
    request = sample(4769, 25, "dc-b", "08:02:00")
    expected_link = ("linked_issuance", ("dc-a.lab.example/10",))
    unmatched = ("issuance_unobserved", ())
    cases = [
        ("cross-DC match", request, [issue], expected_link),
        ("duplicate delivery", request, [issue, issue], expected_link),
        ("distinct issuing sources", request, [issue, second_issue],
         ("ambiguous_issuance", ("dc-a.lab.example/10", "dc-a.lab.example/13"))),
        ("dash placeholder", sample(4769, 25, "dc-b", "08:02:00", fingerprint="-"), [issue],
         ("request_hash_unavailable", ())),
        ("issuance has no hash field", request,
         [sample(4768, 10, "dc-a", "08:00:00", fingerprint=None)], unmatched),
        ("failed request", sample(4769, 25, "dc-b", "08:02:00", status="0x7"), [issue],
         ("request_failed", ())),
        ("other realm", sample(4769, 25, "dc-b", "08:02:00", realm="OTHER.EXAMPLE"), [issue],
         ("out_of_scope", ())),
        ("issuance predates lookback", request, [sample(4768, 10, "dc-a", "06:00:00")], unmatched),
        ("future or different-case issuance", request,
         [sample(4768, 10, "dc-a", "08:03:00"),
          sample(4768, 13, "dc-a", "08:00:00", fingerprint="tgt-a")], unmatched),
    ]
    for label, row, history, expected in cases:
        verdict = correlate(read_event(row), map(read_event, history))
        if verdict != expected:
            raise SystemExit(f"{label}: {verdict!r} != {expected!r}")
        status, sources = verdict
        print(f"{label}: {status} ({', '.join(sources) or 'no linked issuance'})")
    print(f"{len(cases)}/{len(cases)} cases passed")


if __name__ == "__main__":
    main()
