"""Read synthetic NSEC intervals without connecting to a DNS server."""

from dataclasses import dataclass, replace
from string import ascii_lowercase, digits

APEX = "lab.example."
WILDCARD = "*.lab.example."
VALID_LABEL = frozenset(ascii_lowercase + digits + "-")


@dataclass(frozen=True)
class Proof:
    owner: str
    next_name: str
    types: frozenset[str]
    ttl_until: int = 120
    signature_until: int = 90
    validated: bool = True

    def current(self, now: int) -> bool:
        return self.validated and now < min(self.ttl_until, self.signature_until)


def canonical(name: str) -> tuple[str, ...]:
    """Use rightmost labels first, for the lab's restricted ASCII names."""
    return tuple(reversed(name.lower().rstrip(".").split(".")))


def covers(proof: Proof, name: str) -> bool:
    start, end, target = map(canonical, (proof.owner, proof.next_name, name))
    if start < end:
        return start < target < end
    return target > start or target < end


def classify(name: str, requested_type: str, now: int, proofs: list[Proof]) -> str:
    name = name.lower()
    suffix = "." + APEX
    label = name.removesuffix(suffix)
    if not name.endswith(suffix) or not label or not set(label) <= VALID_LABEL:
        return "outside-lab-scope"

    current = [proof for proof in proofs if proof.current(now)]
    exact = next((proof for proof in current if canonical(proof.owner) == canonical(name)), None)
    if exact is not None:
        if requested_type in exact.types:
            return "type-exists"
        if "CNAME" in exact.types:
            return "alias-needs-resolution"
        return "nodata-supported"

    if not any(covers(proof, name) for proof in current):
        return "need-current-name-proof"
    if any(canonical(proof.owner) == canonical(WILDCARD) for proof in current):
        return "wildcard-needs-evaluation"
    if not any(covers(proof, WILDCARD) for proof in current):
        return "need-current-wildcard-proof"
    return "nxdomain-supported"


def main() -> None:
    # All timestamps are seconds since the synthetic cache insertion.
    apex = Proof(APEX, "alpha.lab.example.", frozenset({"SOA", "NS", "NSEC"}))
    alpha = Proof("alpha.lab.example.", "omega.lab.example.", frozenset({"A", "NSEC"}))
    omega = Proof("omega.lab.example.", APEX, frozenset({"A", "NSEC"}))
    wildcard = Proof(WILDCARD, alpha.owner, frozenset({"A", "NSEC"}))
    with_wildcard = [replace(apex, next_name=WILDCARD), wildcard, alpha]
    cases = [
        ("complete denial", "beta.lab.example.", "A", 20, [apex, alpha], "nxdomain-supported"),
        ("wraparound denial", "zeta.lab.example.", "A", 20, [apex, omega], "nxdomain-supported"),
        ("exact owner without AAAA", "alpha.lab.example.", "AAAA", 20, [alpha], "nodata-supported"),
        ("existing type", "ALPHA.lab.example.", "A", 20, [alpha], "type-exists"),
        ("alias bitmap", "alpha.lab.example.", "A", 20,
         [replace(alpha, types=frozenset({"CNAME", "NSEC"}))], "alias-needs-resolution"),
        ("present wildcard", "beta.lab.example.", "A", 20, with_wildcard, "wildcard-needs-evaluation"),
        ("missing wildcard proof", "beta.lab.example.", "A", 20, [alpha], "need-current-wildcard-proof"),
        ("TTL reaches deadline", "beta.lab.example.", "A", 120,
         [replace(apex, ttl_until=180, signature_until=180), replace(alpha, signature_until=180)],
         "need-current-name-proof"),
        ("signature reaches deadline", "beta.lab.example.", "A", 90,
         [replace(apex, signature_until=180), alpha], "need-current-name-proof"),
        ("unvalidated wildcard denial", "beta.lab.example.", "A", 20,
         [replace(apex, validated=False), alpha], "need-current-wildcard-proof"),
        ("more than one label", "deep.beta.lab.example.", "A", 20,
         [apex, alpha], "outside-lab-scope"),
    ]
    for label, name, rdtype, now, proofs, expected in cases:
        actual = classify(name, rdtype, now, proofs)
        if actual != expected:
            raise SystemExit(f"{label}: got {actual!r}, expected {expected!r}")
        print(f"{label}: {actual}")
    print(f"{len(cases)}/{len(cases)} cases passed")


if __name__ == "__main__":
    main()
