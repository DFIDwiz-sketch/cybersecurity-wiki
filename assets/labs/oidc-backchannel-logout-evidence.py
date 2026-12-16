#!/usr/bin/env python3
"""Exercise local session matching with fictional, already-transcribed facts."""
from typing import NamedTuple, Optional


class Session(NamedTuple):
    key: str
    issuer: str
    client: str
    subject: str
    sid: str


class Notice(NamedTuple):
    issuer: str = "https://id.example.test"
    client: str = "reports"
    subject: Optional[str] = "user-42"
    sid: Optional[str] = "op-session-A"
    verdict: str = "validated"


ISSUER = Notice().issuer
SESSIONS = (
    Session("reports-A", ISSUER, "reports", "user-42", "op-session-A"),
    Session("reports-B", ISSUER, "reports", "user-42", "op-session-B"),
    Session("other-user", ISSUER, "reports", "user-88", "op-session-Z"),
    Session("other-client", ISSUER, "payroll", "user-42", "op-session-A"),
    Session("other-issuer", "https://second.example.test", "reports", "user-42", "op-session-A"),
)


def apply_notice(notice, active, require_sid=False):
    """Copy the fixture state and return a disposition and ended session keys."""
    if notice.verdict != "validated":
        return "rejected upstream", (), active
    if require_sid and notice.sid is None:
        return "required sid missing", (), active
    if notice.sid is None and notice.subject is None:
        return "no session selector", (), active

    ended = tuple(
        row.key for row in SESSIONS
        if row.key in active
        and (row.issuer, row.client) == (notice.issuer, notice.client)
        and (notice.sid is None or row.sid == notice.sid)
        and (notice.subject is None or row.subject == notice.subject)
    )
    result = "terminated" if ended else "no active match"
    return result, ended, active.difference(ended)


def main():
    valid = Notice()
    all_active = frozenset(row.key for row in SESSIONS)
    no_a = all_active.difference({"reports-A"})
    cases = (
        ("issuer, client, sid and sub agree", valid, all_active, False, "terminated", ("reports-A",)),
        ("sid alone selects one session", valid._replace(subject=None), all_active, False, "terminated", ("reports-A",)),
        ("sub alone selects both app sessions", valid._replace(sid=None), all_active, False, "terminated", ("reports-A", "reports-B")),
        ("another client has its own scope", valid._replace(client="payroll"), all_active, False, "terminated", ("other-client",)),
        ("the same sid in a different issuer is separate", valid._replace(issuer="https://second.example.test"), all_active, False, "terminated", ("other-issuer",)),
        ("sid and sub disagree", valid._replace(subject="user-88"), all_active, False, "no active match", ()),
        ("a repeated notice changes nothing after removal", valid, no_a, False, "no active match", ()),
        ("sid-required registration excludes sub-only input", valid._replace(sid=None), all_active, True, "required sid missing", ()),
        ("upstream audience failure has no effect", valid._replace(verdict="wrong audience"), all_active, False, "rejected upstream", ()),
        ("upstream expiration failure has no effect", valid._replace(verdict="expired"), all_active, False, "rejected upstream", ()),
        ("upstream signature failure has no effect", valid._replace(verdict="bad signature"), all_active, False, "rejected upstream", ()),
        ("both session selectors missing", valid._replace(sid=None, subject=None), all_active, False, "no session selector", ()),
    )
    for index, (label, notice, active, require_sid, expected, keys) in enumerate(cases, 1):
        status, ended, remaining = apply_notice(notice, active, require_sid)
        if (status, ended, remaining) != (expected, keys, active.difference(keys)):
            raise SystemExit(f"{index}. {label}: unexpected state {(status, ended, remaining)!r}")
        print(f"{index:2}. {label}: {status}; {', '.join(ended) or 'none'}")
    print(f"{len(cases)}/{len(cases)} offline checks matched.")


if __name__ == "__main__":
    main()
