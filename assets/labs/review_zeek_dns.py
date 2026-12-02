#!/usr/bin/env python3
"""Verify correlation rules against synthetic Zeek-shaped rows."""
import json
import sys


def dns(label, sensor, uid, transaction, query, *, qtype="A", rcode=None,
        answers=(), truncated=False, proto="udp", ts=100.0):
    row = {"label": label, "sensor": sensor, "uid": uid, "trans_id": transaction,
           "query": query, "qtype_name": qtype, "TC": truncated, "proto": proto,
           "ts": ts, "id.orig_h": "192.0.2.10", "id.resp_h": "192.0.2.53"}
    if rcode is not None:
        row["rcode_name"] = rcode
    if answers:
        row["answers"] = list(answers)
    return row


DNS = [
    dns("truncated", "sensor-a", "CU1", 41, "svc.example", truncated=True, rcode="NOERROR"),
    dns("tcp-answer", "sensor-a", "CT1", 92, "svc.example", proto="tcp", ts=100.03,
        rcode="NOERROR", answers=["192.0.2.42"]),
    dns("empty-noerror", "sensor-a", "CU1", 42, "svc.example", qtype="AAAA", rcode="NOERROR"),
    dns("missing-reply-fields", "sensor-a", "CU1", 43, "other.example"),
    dns("id-reused", "sensor-a", "CU1", 41, "missing.example", ts=103.1, rcode="NXDOMAIN"),
    dns("different-sensor", "sensor-b", "CU1", 41, "remote.example", rcode="REFUSED"),
    dns("missing-connection-row", "sensor-a", "CU9", 99, "other.example", rcode="SERVFAIL"),
]
CONNS = [
    {"sensor": "sensor-a", "uid": "CU1", "proto": "udp"},
    {"sensor": "sensor-a", "uid": "CT1", "proto": "tcp"},
    {"sensor": "sensor-b", "uid": "CU1", "proto": "udp"},
]


def outcome(row):
    if row.get("TC"):
        return "truncated"
    code = row.get("rcode_name")
    if code is None:
        return "response-code-unavailable"
    if code != "NOERROR":
        return code.lower()
    if not row.get("answers"):
        return "noerror-no-logged-answer"
    return "noerror-with-logged-answer"


def candidates(rows, first):
    scope = ("sensor", "id.orig_h", "id.resp_h", "query", "qtype_name")
    return [
        row["label"] for row in rows
        if row["proto"] == "tcp" and 0 <= row["ts"] - first["ts"] <= 1
        and all(row[k] == first[k] for k in scope)
    ]


def check(label, condition):
    if not condition:
        raise SystemExit(f"Failed: {label}")
    print(label)


def main():
    by_name = {d["label"]: d for d in DNS}
    known = {(c["sensor"], c["uid"]) for c in CONNS}
    matched = [(d["sensor"], d["uid"], d["label"]) for d in DNS
               if (d["sensor"], d["uid"]) in known]
    check("four rows kept for one UDP UID", sum(row[:2] == ("sensor-a", "CU1") for row in matched) == 4)
    check("sensor-scoped UID", ("sensor-b", "CU1", "different-sensor") in matched)
    check("unmatched row retained for review",
          set(by_name) - {row[2] for row in matched} == {"missing-connection-row"})
    check("transaction ID repeated within a flow",
          sum(r["sensor"] == "sensor-a" and r["trans_id"] == 41 for r in DNS) == 2)
    check("UDP to TCP candidate across UIDs", candidates(DNS, DNS[0]) == ["tcp-answer"])
    check("truncation is explicit", outcome(DNS[0]) == "truncated")
    check("NOERROR with no logged answers", outcome(by_name["empty-noerror"]) == "noerror-no-logged-answer")
    check("missing response code stays unknown",
          outcome(by_name["missing-reply-fields"]) == "response-code-unavailable")
    check("NXDOMAIN and SERVFAIL differ",
          (outcome(by_name["id-reused"]), outcome(by_name["missing-connection-row"]))
          == ("nxdomain", "servfail"))
    print("9 controls passed.")


if __name__ == "__main__":
    if sys.argv[1:] == ["--dns-json"]:
        for row in DNS:
            print(json.dumps(row))
    elif len(sys.argv) == 1:
        main()
    else:
        raise SystemExit("Run without arguments or use --dns-json.")
