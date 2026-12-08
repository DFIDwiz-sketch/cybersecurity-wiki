#!/usr/bin/env python3
"""Offline correlation controls with synthetic normalized Windows Security events."""

SOURCE = "ops-ws.example"
TARGET = "report-srv.example"
SOURCE_IP = "192.0.2.31"


def attempt(name, **changes):
    return dict(case=name, event=4648, host=SOURCE, time=100,
                subject=r"LAB\analyst", supplied=r"LAB\report-reader",
                target_hint=TARGET, process_id="0x368") | changes


def logon(event=4624, **changes):
    return dict(event=event, host=TARGET, time=104, logon_type=3,
                account=r"LAB\report-reader", source_ip=SOURCE_IP) | changes


def review(source, destination_rows):
    # The fixture assumes a known peer address and a direct, known target.
    # The five-second window is for the exercise, not an operational default.
    candidates = [
        row for row in destination_rows
        if row["event"] in (4624, 4625)
        and row["host"] == source["target_hint"]
        and row["time"] in range(source["time"] - 5, source["time"] + 6)
        and row["logon_type"] == 3
        and row["account"] == source["supplied"]
        and row["source_ip"] == SOURCE_IP
    ]
    if len(candidates) > 1:
        return "ambiguous_candidate_set"
    if candidates:
        return ("candidate_destination_success" if candidates[0]["event"] == 4624
                else "candidate_destination_failure")
    if any(row["host"] == source["host"] and row["event"] == 4624
           and row["logon_type"] == 9 for row in destination_rows):
        return "local_type9_only"
    return "no_destination_match"


def main():
    cases = [
        (attempt("01-source-only"), [], "no_destination_match"),
        (attempt("02-destination-accept"), [logon()], "candidate_destination_success"),
        (attempt("03-destination-deny"), [logon(4625)], "candidate_destination_failure"),
        (attempt("04-type9-only"), [logon(host=SOURCE, logon_type=9)],
         "local_type9_only"),
        (attempt("05-account-conflict"), [logon(account=r"LAB\other")],
         "no_destination_match"),
        (attempt("06-peer-missing"), [logon(source_ip=None)], "no_destination_match"),
        (attempt("07-two-outcomes"), [logon(), logon(4625)], "ambiguous_candidate_set"),
        (attempt("08-outside-window"), [logon(time=121)], "no_destination_match"),
        (attempt("09-localhost-hint", target_hint="localhost"), [logon()],
         "no_destination_match"),
    ]
    for source, rows, expected in cases:
        actual = review(source, rows)
        if actual != expected:
            raise SystemExit(f"{source['case']}: expected {expected}, got {actual}")
        print(f"{source['case']:<25} {actual}")
    print(f"PASS {len(cases)}/{len(cases)} synthetic Windows logon cases")


if __name__ == "__main__":
    main()
