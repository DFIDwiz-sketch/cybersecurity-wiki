"""Read synthetic AWS access-key evidence offline. No AWS client is used."""

from dataclasses import dataclass

ACCOUNT = "training-account"
LONG_KEY = "TRAIN-OLD"
TEMP_KEY = "TRAIN-TEMP"


@dataclass(frozen=True)
class Event:
    minute: int
    source: str
    name: str
    key: str | None
    account: str = ACCOUNT
    category: str = "Management"
    error: str | None = None
    issued_key: str | None = None
    expiry_minute: int | None = None


@dataclass(frozen=True)
class Scope:
    region_checked: bool = True
    interval_retained: bool = True
    relevant_data_logging: bool = True


def assess(report_value, events, scope=Scope()):
    """Summarize one IAM user key in one account and a reviewed time range."""
    missing_summary = report_value in {None, "N/A"}
    direct = denied = session = False
    issuances = []

    for event in sorted(events, key=lambda entry: entry.minute):
        if event.account != ACCOUNT:
            continue
        if event.key == LONG_KEY:
            if event.error:
                denied = True
                continue
            direct = True
            if (event.source == "sts.amazonaws.com" and event.name == "AssumeRole"
                    and event.issued_key and event.expiry_minute is not None):
                issuances.append(event)
        elif not event.error and any(
            event.key == issuance.issued_key
            and issuance.minute <= event.minute < issuance.expiry_minute
            for issuance in issuances
        ):
            session = True

    if session:
        return "linked-session-use"
    if direct:
        return "direct-success-observed"
    if denied:
        return "direct-denial-observed"
    if not (scope.region_checked and scope.interval_retained
            and scope.relevant_data_logging):
        return "coverage-gap"
    return "no-use-observed" if missing_summary else "summary-without-matching-event"


describe = Event(1, "ec2.amazonaws.com", "DescribeInstances", LONG_KEY)
denial = Event(1, "ec2.amazonaws.com", "DescribeInstances", LONG_KEY, error="AccessDenied")
issue = Event(2, "sts.amazonaws.com", "AssumeRole", LONG_KEY,
              issued_key=TEMP_KEY, expiry_minute=62)
get = Event(7, "s3.amazonaws.com", "GetObject", TEMP_KEY, category="Data")

CASES = [
    ("direct management success", "09:01Z", [describe], Scope(),
     "direct-success-observed"),
    ("direct denied request", "09:01Z", [denial], Scope(), "direct-denial-observed"),
    ("temporary key linked", "09:02Z", [get, issue], Scope(), "linked-session-use"),
    ("issuance alone", "09:02Z", [issue], Scope(), "direct-success-observed"),
    ("after reported expiry", "09:02Z", [issue, Event(62, "s3.amazonaws.com", "GetObject",
     TEMP_KEY, category="Data")], Scope(), "direct-success-observed"),
    ("temporary key without issuance", "N/A", [get], Scope(), "no-use-observed"),
    ("key absent in CloudTrail", "09:01Z",
     [Event(1, "ec2.amazonaws.com", "DescribeInstances", None)], Scope(),
     "summary-without-matching-event"),
    ("another account", "N/A",
     [Event(1, "ec2.amazonaws.com", "DescribeInstances", LONG_KEY, account="elsewhere")],
     Scope(), "no-use-observed"),
    ("report has no summary, event present", "N/A", [describe], Scope(),
     "direct-success-observed"),
    ("missing data selector", "N/A", [], Scope(relevant_data_logging=False), "coverage-gap"),
    ("region not checked", "N/A", [], Scope(region_checked=False), "coverage-gap"),
    ("interval not retained", None, [], Scope(interval_retained=False), "coverage-gap"),
]

if __name__ == "__main__":
    passed = 0
    for title, report, events, scope, expected in CASES:
        result = assess(report, events, scope)
        print(f"{title}: {result}")
        if result == expected:
            passed += 1
        else:
            print(f"  expected: {expected}")
    print(f"{passed}/{len(CASES)} matched")
    raise SystemExit(passed != len(CASES))
