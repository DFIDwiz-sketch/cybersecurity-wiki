"""Synthetic OAuth device-code evidence review. Python 3.9+, no network."""
from dataclasses import dataclass
from enum import Enum
from typing import Optional


class Signal(str, Enum):
    DIRECT = "direct-device-code"
    CARRIED = "carried-device-code"
    UNKNOWN = "origin-unknown"
    OTHER = "no-device-code-signal"


class Link(str, Enum):
    EXACT = "token-linked-resource-action"
    WEAK = "resource-action-link-unproven"
    ABSENT = "no-resource-action-in-fixture"


@dataclass(frozen=True)
class SignIn:
    tenant: str
    user: str
    protocol: str
    original: Optional[str]
    token_ref: Optional[str]


@dataclass(frozen=True)
class Action:
    tenant: str
    user: str
    token_ref: Optional[str]


def classify(signin: SignIn, action: Optional[Action]):
    if signin.protocol.casefold() == "devicecode":
        signal = Signal.DIRECT
    elif (signin.original or "").casefold() == "devicecodeflow":
        signal = Signal.CARRIED
    elif (signin.original or "").casefold() in {"none", "authenticationtransfer"}:
        signal = Signal.OTHER
    else:
        signal = Signal.UNKNOWN

    if action is None:
        link = Link.ABSENT
    elif (
        signin.token_ref
        and signin.token_ref == action.token_ref
        and (signin.tenant, signin.user) == (action.tenant, action.user)
    ):
        link = Link.EXACT
    else:
        link = Link.WEAK
    return signal, link


# All identifiers are fictional. A token reference represents a verified,
# non-secret correlation field with the same meaning in both lab sources.
CASES = (
    ("A", SignIn("lab", "u1", "deviceCode", None, "t1"),
     Action("lab", "u1", "t1"), Signal.DIRECT, Link.EXACT),
    ("B", SignIn("lab", "u1", "refreshTokenGrant", "deviceCodeFlow", "t2"),
     Action("lab", "u1", "t2"), Signal.CARRIED, Link.EXACT),
    ("C", SignIn("lab", "u1", "deviceCode", None, "t1"),
     Action("lab", "u1", "t9"), Signal.DIRECT, Link.WEAK),
    ("D", SignIn("lab", "u1", "refreshTokenGrant", None, "t2"),
     None, Signal.UNKNOWN, Link.ABSENT),
    ("E", SignIn("lab", "u1", "deviceCode", None, "t1"),
     Action("other-lab", "u1", "t1"), Signal.DIRECT, Link.WEAK),
    ("F", SignIn("lab", "u1", "oAuth2", "none", None),
     Action("lab", "u1", None), Signal.OTHER, Link.WEAK),
    ("G", SignIn("lab", "u1", "refreshTokenGrant", "deviceCodeFlow", "t2"),
     None, Signal.CARRIED, Link.ABSENT),
    ("H", SignIn("lab", "u1", "DEVICECODE", "none", "t1"),
     Action("lab", "u2", "t1"), Signal.DIRECT, Link.WEAK),
)


def main():
    matched = 0
    for label, signin, action, expected_signal, expected_link in CASES:
        signal, link = classify(signin, action)
        print(f"{label}: {signal.value} | {link.value}")
        if (signal, link) == (expected_signal, expected_link):
            matched += 1
        else:
            print(f"  expected {expected_signal.value} | {expected_link.value}")
    print(f"{matched}/{len(CASES)} synthetic cases matched.")
    return int(matched != len(CASES))


if __name__ == "__main__":
    raise SystemExit(main())
