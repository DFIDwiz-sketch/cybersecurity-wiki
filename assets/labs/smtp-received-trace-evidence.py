#!/usr/bin/env python3
"""Inspect built-in, inert Received examples and fictional receive logs offline."""
from datetime import datetime, timedelta, timezone
from email import policy
from email.parser import BytesHeaderParser
from email.utils import parsedate_to_datetime
import re
from typing import NamedTuple

# These are tightly controlled header fixtures, not a general Received grammar.
LAYOUT = re.compile(
    r"from [a-z0-9.-]+ \((?:[a-z0-9.-]+ )?\[(?P<peer>[0-9.]+)\]\)"
    r" by (?P<receiver>[a-z0-9.-]+) with ESMTP id (?P<queue>[A-Z0-9]+)",
    re.IGNORECASE,
)
EXAMPLE = b"""Received: from edge.receiver.test (edge.receiver.test [192.0.2.20])
 by mailbox.receiver.test with ESMTP id MB02; Thu, 17 Dec 2026 18:00:09 +0900
Received: from relay.partner.test (relay.partner.test [198.51.100.40])
 by edge.receiver.test with ESMTP id ED01; Thu, 17 Dec 2026 09:00:04 +0000
Received: from origin.partner.test (origin.partner.test [203.0.113.60])
 by edge.receiver.test with ESMTP id CLAIM7; Thu, 17 Dec 2026 08:59:31 +0000
Date: Thu, 17 Dec 2026 08:50:00 +0000
Message-ID: <fixture-1@partner.test>
From: reports@partner.test
To: intake@receiver.test
Subject: Offline training fixture

No message was delivered. This example contains no attachment.
"""


class Hop(NamedTuple):
    receiver: str
    queue: str
    peer: str
    utc: datetime


class ReceiveEvent(NamedTuple):
    receiver: str
    queue: str
    peer: str
    utc: datetime
    recipient: str


def at(second):
    return datetime(2026, 12, 17, 9, 0, second, tzinfo=timezone.utc)


RECIPIENT = "intake@receiver.test"
LOG = (
    ReceiveEvent("mailbox.receiver.test", "MB02", "192.0.2.20", at(9), RECIPIENT),
    ReceiveEvent("edge.receiver.test", "ED01", "198.51.100.40", at(4), RECIPIENT),
)
WINDOW = timedelta(seconds=2)  # A fixture assumption, not a recommended log threshold.


def read_hops(raw):
    headers = BytesHeaderParser(policy=policy.default).parsebytes(raw)
    for field in headers.get_all("Received", []):
        route, separator, clock = " ".join(str(field).split()).rpartition(";")
        match = LAYOUT.fullmatch(route)
        if not separator or not match:
            raise ValueError("Fixture has a Received field outside the example grammar")
        time = parsedate_to_datetime(clock.strip())
        if time.tzinfo is None:
            raise ValueError("Fixture needs an explicit known UTC offset")
        yield Hop(match["receiver"], match["queue"], match["peer"], time.astimezone(timezone.utc))


def correlate(hop, events, recipient):
    matches = [
        event for event in events
        if (event.receiver, event.queue, event.peer, event.recipient)
        == (hop.receiver, hop.queue, hop.peer, recipient)
        and abs(event.utc - hop.utc) <= WINDOW
    ]
    if len(matches) == 1:
        return "corroborated"
    if len(matches) > 1:
        return "ambiguous"
    return "unverified"


def main():
    mailbox, edge, older_claim = read_hops(EXAMPLE)
    mailbox_log, edge_log = LOG
    cases = (
        ("listed order survives folding", (mailbox.queue, edge.queue, older_claim.queue), ("MB02", "ED01", "CLAIM7")),
        ("mailbox time uses UTC offset", mailbox.utc, at(9)),
        ("edge time in UTC", edge.utc, at(4)),
        ("mailbox receive corroborates", correlate(mailbox, LOG, RECIPIENT), "corroborated"),
        ("edge receive corroborates", correlate(edge, LOG, RECIPIENT), "corroborated"),
        ("older claim uses familiar host but lacks evidence", correlate(older_claim, LOG, RECIPIENT), "unverified"),
        ("missing edge log leaves the edge unverified", correlate(edge, (mailbox_log,), RECIPIENT), "unverified"),
        ("same queue ID with different peer", correlate(edge, (edge_log._replace(peer="198.51.100.41"),), RECIPIENT), "unverified"),
        ("same queue ID with wrong recipient", correlate(edge, LOG, "other@receiver.test"), "unverified"),
        ("time outside the assumed window", correlate(edge, (edge_log._replace(utc=at(20)),), RECIPIENT), "unverified"),
        ("duplicate candidates stay ambiguous", correlate(edge, (*LOG, edge_log), RECIPIENT), "ambiguous"),
    )
    for index, (name, actual, expected) in enumerate(cases, 1):
        if actual != expected:
            raise SystemExit(f"{index}. {name}: expected {expected!r}; got {actual!r}")
        print(f"{index:2}. {name}: {actual}")
    print(f"{len(cases)}/{len(cases)} offline checks matched.")


if __name__ == "__main__":
    main()
