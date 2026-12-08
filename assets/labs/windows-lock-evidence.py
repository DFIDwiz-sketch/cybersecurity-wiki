#!/usr/bin/env python3
"""Pair synthetic Windows Security lock/unlock events without a Windows host."""

from dataclasses import dataclass
from datetime import datetime
from typing import Optional
import xml.etree.ElementTree as ET

NS = {"evt": "http://schemas.microsoft.com/win/2004/08/events/event"}
SID = "S-1-5-21-1000-1000-1000-1101"
PROVIDER = "Microsoft-Windows-Security-Auditing"


@dataclass(frozen=True)
class Observation:
    event_id: int
    at: datetime
    computer: str
    boot: str
    logon_id: Optional[int]
    session_id: Optional[int]
    sid: str

    def scope(self):
        if not (self.computer and self.boot and self.sid) or self.logon_id is None or self.session_id is None:
            return None
        return self.computer.casefold(), self.boot, self.sid, self.logon_id, self.session_id


def read_event(xml_text, boot):
    root = ET.fromstring(xml_text)
    system = root.find("evt:System", NS)
    if system.findtext("evt:Channel", namespaces=NS) != "Security":
        raise ValueError("expected the source Security channel")
    if system.find("evt:Provider", NS).get("Name") != PROVIDER:
        raise ValueError("unexpected provider")
    fields = {item.get("Name"): item.text or "" for item in root.findall("evt:EventData/evt:Data", NS)}
    return Observation(
        int(system.findtext("evt:EventID", namespaces=NS)),
        datetime.fromisoformat(system.find("evt:TimeCreated", NS).get("SystemTime").replace("Z", "+00:00")),
        system.findtext("evt:Computer", default="", namespaces=NS),
        boot,
        int(fields["TargetLogonId"], 16) if fields.get("TargetLogonId") else None,
        int(fields["SessionId"], 10) if fields.get("SessionId") else None,
        fields.get("TargetUserSid", ""),
    )


def pair(lock, unlock):
    if (lock.event_id, unlock.event_id) != (4800, 4801):
        return "not a lock/unlock pair"
    first, second = lock.scope(), unlock.scope()
    if first is None or first != second:
        return "scope mismatch or incomplete"
    if unlock.at <= lock.at:
        return "check timestamp order or precision"
    return (unlock.at - lock.at).total_seconds()


def sample(event_id, minute, *, boot="boot-a", host="desk-a.example", logon="0xA41", session="3", sid=SID):
    # boot is fixture provenance, deliberately kept outside native event XML.
    return read_event(f"""
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="{PROVIDER}"/>
    <EventID>{event_id}</EventID>
    <TimeCreated SystemTime="2026-12-09T02:{minute:02}:00Z"/>
    <Channel>Security</Channel>
    <Computer>{host}</Computer>
  </System>
  <EventData>
    <Data Name="TargetUserSid">{sid}</Data>
    <Data Name="TargetLogonId">{logon}</Data>
    <Data Name="SessionId">{session}</Data>
  </EventData>
</Event>""", boot)


def main():
    lock = sample(4800, 15)
    unlock = sample(4801, 20, host="DESK-A.EXAMPLE", logon="0x0a41")
    other = "scope mismatch or incomplete"
    cases = [
        ("same session", lock, unlock, 300),
        ("screen saver only", sample(4802, 15), sample(4803, 20), "not a lock/unlock pair"),
        ("different host", lock, sample(4801, 20, host="desk-b.example"), other),
        ("same identifiers after reboot", lock, sample(4801, 20, boot="boot-b"), other),
        ("missing boot provenance", lock, sample(4801, 20, boot=""), other),
        ("different session", lock, sample(4801, 20, session="4"), other),
        ("different logon", lock, sample(4801, 20, logon="0xa42"), other),
        ("SID mismatch", lock, sample(4801, 20, sid=SID + "2"), other),
        ("missing session field", lock, sample(4801, 20, session=""), other),
        ("reversed time", lock, sample(4801, 14), "check timestamp order or precision"),
    ]
    for label, first, second, expected in cases:
        result = pair(first, second)
        if result != expected:
            raise AssertionError(f"{label}: expected {expected!r}, got {result!r}")
        print(f"{label}: {result:g} seconds" if isinstance(result, (int, float)) else f"{label}: {result}")
    print(f"{len(cases)} synthetic controls passed")


if __name__ == "__main__":
    main()
