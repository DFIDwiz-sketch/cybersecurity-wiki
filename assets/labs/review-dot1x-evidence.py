"""Compare fictional wired 802.1X records. Python 3.10+, no network I/O."""

from dataclasses import dataclass, replace


@dataclass(frozen=True)
class SessionKey:
    switch: str = "access-01"
    port: str = "Gi1/0/12"
    endpoint: str = "02:00:00:00:00:12"
    window_id: str = "fictional-session-12"


@dataclass(frozen=True)
class Decision:
    key: SessionKey
    result: str = "Access-Accept"
    requested_vlan: int | None = 120


@dataclass(frozen=True)
class Snapshot:
    key: SessionKey
    state: str = "authorized"
    vlan: int | None = 120
    method: str = "dot1x"


@dataclass(frozen=True)
class Flow:
    key: SessionKey
    vlan: int
    permitted_exchange: bool = True


def review(decision, port=None, observed_flow=None):
    # Keys are stipulated to cover one session and time window in the fixtures.
    # Real records may need several fields to establish an equivalent join.
    if decision.result != "Access-Accept":
        return "no-accept-for-this-attempt"
    if port is None:
        return "server-decision-only"
    if port.key != decision.key:
        return "session-join-unconfirmed"
    if port.method != "dot1x":
        return "different-access-method"
    if port.state != "authorized":
        return "port-authorization-unconfirmed"
    if decision.requested_vlan is None or port.vlan is None:
        return "authorized-vlan-comparison-unavailable"
    if port.vlan != decision.requested_vlan:
        return "authorized-vlan-mismatch"
    if observed_flow is None:
        return "matching-vlan-forwarding-unchecked"
    if observed_flow.key != port.key or observed_flow.vlan != port.vlan:
        return "matching-vlan-flow-join-unconfirmed"
    if not observed_flow.permitted_exchange:
        return "matching-vlan-exchange-unconfirmed"
    return "expected-vlan-and-test-exchange-observed"


def main():
    key = SessionKey()
    accept = Decision(key)
    port = Snapshot(key)
    flow = Flow(key, 120)
    new_key = replace(key, window_id="fictional-session-13")
    cases = [
        ("no terminal accept", replace(accept, result="Access-Challenge"), None, None, "no-accept-for-this-attempt"),
        ("accepted with no switch record", accept, None, None, "server-decision-only"),
        ("same port and MAC after reauthentication", accept, replace(port, key=new_key), None, "session-join-unconfirmed"),
        ("MAC Authentication Bypass", accept, replace(port, method="mab"), None, "different-access-method"),
        ("switch remains unauthorised", accept, replace(port, state="unauthorized"), None, "port-authorization-unconfirmed"),
        ("no VLAN returned by server", replace(accept, requested_vlan=None), port, None, "authorized-vlan-comparison-unavailable"),
        ("VLAN absent from snapshot", accept, replace(port, vlan=None), None, "authorized-vlan-comparison-unavailable"),
        ("switch shows unexpected VLAN", accept, replace(port, vlan=220), None, "authorized-vlan-mismatch"),
        ("matched authorization with no flow", accept, port, None, "matching-vlan-forwarding-unchecked"),
        ("flow from another attachment", accept, port, replace(flow, key=new_key), "matching-vlan-flow-join-unconfirmed"),
        ("one-sided packet observation", accept, port, replace(flow, permitted_exchange=False), "matching-vlan-exchange-unconfirmed"),
        ("authorised VLAN plus scoped exchange", accept, port, flow, "expected-vlan-and-test-exchange-observed"),
    ]
    passed = 0
    for label, decision, snapshot, exchange, expected in cases:
        actual = review(decision, snapshot, exchange)
        if actual == expected:
            passed += 1
            print(f"PASS {label}: {actual}")
        else:
            print(f"FAIL {label}: expected {expected}, observed {actual}")
    print(f"{passed}/{len(cases)} fictional cases matched.")
    return int(passed != len(cases))


if __name__ == "__main__":
    raise SystemExit(main())
