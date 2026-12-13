#!/usr/bin/env python3
"""Read the accompanying synthetic Windows event fixture."""

from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
PROVIDER = "Microsoft-Windows-Security-Auditing"
OPERATIONS = {4946: "added", 4947: "modified", 4948: "deleted"}


def classify(path):
    rules = defaultdict(list)
    policy_signals = Counter()
    ignored = 0
    for event in ET.parse(path).getroot().findall("e:Event", NS):
        provider = event.find("e:System/e:Provider", NS)
        channel = event.findtext("e:System/e:Channel", namespaces=NS)
        if provider is None or provider.get("Name") != PROVIDER or channel != "Security":
            ignored += 1
            continue
        event_id = int(event.findtext("e:System/e:EventID", namespaces=NS))
        if event_id not in (*OPERATIONS, 4954):
            ignored += 1
            continue
        host = event.findtext("e:System/e:Computer", namespaces=NS)
        if not host:
            raise ValueError("Relevant event lacks a source host")
        if event_id == 4954:
            policy_signals[host.casefold()] += 1
            continue

        fields = {node.get("Name"): node.text for node in event.findall("e:EventData/e:Data", NS)}
        rule_id = fields.get("RuleId")
        if not rule_id:
            raise ValueError(f"{host}: event {event_id} lacks RuleId")
        time = event.find("e:System/e:TimeCreated", NS).get("SystemTime")
        record = int(event.findtext("e:System/e:EventRecordID", namespaces=NS))
        stamp = datetime.fromisoformat(time.replace("Z", "+00:00"))
        rules[(host.casefold(), rule_id.casefold())].append(
            (stamp, record, OPERATIONS[event_id], fields.get("RuleName") or "(missing)")
        )
    return rules, policy_signals, ignored


def main():
    path = Path(__file__).with_name("windows-firewall-rule-change-fixture.xml")
    rules, policy_signals, ignored = classify(path)
    timelines = {}
    for key, observations in sorted(rules.items()):
        ordered = sorted(observations)
        timeline = [row[2] for row in ordered]
        timelines[key] = timeline
        print(f"{key[0]} {key[1]} {ordered[-1][3]}: " + " -> ".join(timeline))
    for host, total in sorted(policy_signals.items()):
        print(f"{host}: policy application/refresh signals={total}; rule delta unknown")
    print(f"Ignored records={ignored}")

    expected = {
        ("lab-a.example", "{10101010-0000-4000-8000-000000000001}"): ["added", "modified", "deleted"],
        ("lab-a.example", "{10101010-0000-4000-8000-000000000002}"): ["added"],
        ("lab-b.example", "{10101010-0000-4000-8000-000000000001}"): ["modified"],
    }
    if timelines != expected or policy_signals != {"lab-a.example": 2} or ignored != 1:
        sys.exit("Unexpected fixture result")
    print("PASS: three rule histories, two policy signals, one excluded record")


if __name__ == "__main__":
    main()
