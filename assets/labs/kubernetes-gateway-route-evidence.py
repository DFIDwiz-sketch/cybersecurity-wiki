"""Read synthetic per-parent HTTPRoute evidence without accessing Kubernetes."""

from dataclasses import dataclass, replace


@dataclass(frozen=True)
class Condition:
    status: str
    generation: int | None
    reason: str = ""


@dataclass(frozen=True)
class Parent:
    namespace: str = "edge"
    name: str = "shared"
    listener: str = "https"
    controller: str = "example.net/gateway"
    accepted: Condition | None = Condition("True", 7)
    resolved: Condition | None = Condition("True", 7)


@dataclass(frozen=True)
class Snapshot:
    parents: tuple[Parent, ...] = (Parent(),)
    route_generation: int = 7
    gateway_generation: int = 12
    programmed: Condition | None = Condition("True", 12)
    backend_response: bool = True


def assess(snapshot):
    parents = [
        p for p in snapshot.parents
        if (p.namespace, p.name, p.listener, p.controller)
        == ("edge", "shared", "https", "example.net/gateway")
    ]
    if len(parents) != 1:
        return "parent-status-unresolved"

    parent = parents[0]
    for condition, name in ((parent.accepted, "attachment"), (parent.resolved, "references")):
        if condition is None or condition.generation != snapshot.route_generation:
            return f"{name}-status-unverified"
        if condition.status != "True":
            if condition.status == "False":
                return f"{name}-failed:{condition.reason}"
            return f"{name}-status-unverified"

    programmed = snapshot.programmed
    if programmed is None or programmed.generation != snapshot.gateway_generation:
        return "gateway-status-unverified"
    if programmed.status != "True":
        return "gateway-programming-unconfirmed"
    if not snapshot.backend_response:
        return "request-outcome-unconfirmed"
    return "request-corroborated"


NORMAL = Snapshot()
PARENT = Parent()
CASES = [
    ("expected parent missing", replace(NORMAL, parents=()), "parent-status-unresolved"),
    ("another listener accepted", replace(NORMAL, parents=(replace(PARENT, listener="http"),)), "parent-status-unresolved"),
    ("another controller reported", replace(NORMAL, parents=(replace(PARENT, controller="other.example/controller"),)), "parent-status-unresolved"),
    ("older route generation", replace(NORMAL, route_generation=8), "attachment-status-unverified"),
    ("fresh attachment, old reference result", replace(NORMAL, parents=(replace(PARENT, resolved=Condition("True", 6)),)),
     "references-status-unverified"),
    ("listener rejects attachment", replace(NORMAL, parents=(replace(PARENT, accepted=Condition("False", 7, "NotAllowedByListeners")),)),
     "attachment-failed:NotAllowedByListeners"),
    ("cross-namespace grant absent", replace(NORMAL, parents=(replace(PARENT, resolved=Condition("False", 7, "RefNotPermitted")),)),
     "references-failed:RefNotPermitted"),
    ("missing backend", replace(NORMAL, parents=(replace(PARENT, resolved=Condition("False", 7, "BackendNotFound")),)),
     "references-failed:BackendNotFound"),
    ("stale gateway result", replace(NORMAL, gateway_generation=13), "gateway-status-unverified"),
    ("gateway status pending", replace(NORMAL, programmed=Condition("Unknown", 12)), "gateway-programming-unconfirmed"),
    ("fresh statuses, no backend trace", replace(NORMAL, backend_response=False), "request-outcome-unconfirmed"),
    ("confirmed request", NORMAL, "request-corroborated"),
]


def main():
    passed = 0
    for name, fixture, expected in CASES:
        actual = assess(fixture)
        print(f"{name}: {actual}")
        if actual == expected:
            passed += 1
        else:
            print(f"  expected: {expected}")
    print(f"{passed}/{len(CASES)} matched")
    return int(passed != len(CASES))


if __name__ == "__main__":
    raise SystemExit(main())
