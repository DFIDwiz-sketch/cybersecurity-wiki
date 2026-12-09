"""Compare synthetic positive DNS answers in a small offline ECS cache model."""
from dataclasses import dataclass
from ipaddress import ip_network


@dataclass(frozen=True)
class Observation:
    source: str | None
    echoed_source: str | None
    scope: int | None
    later_client: str
    age: int = 10
    ttl: int = 60
    later_type: str = "A"


def classify(record: Observation) -> str:
    if record.source is None:
        return "ecs-not-observed"
    first = ip_network(record.source, strict=True)
    if record.echoed_source is None or record.scope is None:
        return "response-scope-not-observed"
    echoed = ip_network(record.echoed_source, strict=True)
    if first != echoed:
        return "echo-mismatch"
    if not 0 <= record.scope <= first.max_prefixlen:
        raise ValueError("scope outside the address family's range")
    if record.scope > first.prefixlen:
        return "narrower-scope-needs-resolver-policy"
    if record.later_type != "A":
        return "different-dns-tuple"
    later = ip_network(record.later_client, strict=True)
    if first.version != later.version:
        return "different-address-family"
    if record.age >= record.ttl:
        return "ttl-expired"
    if first.prefixlen == 0:
        return "source-zero-only" if later.prefixlen == 0 else "source-zero-partition"
    reusable = first.supernet(new_prefix=record.scope)
    return "scope-match" if later.subnet_of(reusable) else "outside-scope"


def main() -> int:
    v4 = "10.82.0.0/24"
    broad = "10.82.0.0/24"
    neighbor = "10.82.1.0/24"
    outside = "198.51.100.0/24"
    zero = "0.0.0.0/0"
    v6 = "2001:db8:10:1200::/56"
    cases = [
        ("same-/24", Observation(v4, v4, 24, broad), "scope-match"),
        ("inside-/23", Observation(v4, v4, 23, neighbor), "scope-match"),
        ("outside-/23", Observation(v4, v4, 23, outside), "outside-scope"),
        ("response-/0", Observation(v4, v4, 0, outside), "scope-match"),
        ("query-/0", Observation(zero, zero, 0, broad), "source-zero-partition"),
        ("two-/0-queries", Observation(zero, zero, 0, zero), "source-zero-only"),
        ("no-ecs", Observation(None, None, None, broad), "ecs-not-observed"),
        ("response-omits-ecs", Observation(v4, None, None, broad), "response-scope-not-observed"),
        ("echo-changed", Observation(v4, outside, 24, broad), "echo-mismatch"),
        ("scope-longer-than-source", Observation(v4, v4, 25, broad),
         "narrower-scope-needs-resolver-policy"),
        ("expired", Observation(v4, v4, 24, broad, age=60), "ttl-expired"),
        ("different-type", Observation(v4, v4, 24, broad, later_type="AAAA"), "different-dns-tuple"),
        ("v6-inside-/48", Observation(v6, v6, 48, "2001:db8:10:3400::/56"), "scope-match"),
        ("v6-outside-/48", Observation(v6, v6, 48, "2001:db8:11::/56"), "outside-scope"),
        ("different-family", Observation(v4, v4, 0, v6), "different-address-family"),
    ]
    passed = 0
    for name, observation, expected in cases:
        result = classify(observation)
        print(f"{name:26} {result}")
        if result == expected:
            passed += 1
        else:
            print(f"  expected: {expected}")
    print(f"{passed}/{len(cases)} synthetic cases matched")
    return int(passed != len(cases))


if __name__ == "__main__":
    raise SystemExit(main())
