"""Compare fictional ACME order, authorization and deployment observations."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Case:
    name: str
    status: str
    expected: str
    authz: tuple[str, ...] = ()
    problem_stage: str | None = None
    problem: str | None = None
    certificate_ref: bool | None = None
    issued_leaf: str | None = None
    served_leaf: str | None = None
    fresh_probe: bool = False


def classify(case: Case) -> str:
    if case.problem:
        # Provider problems are attached to specific requests or resources.
        failure = {
            ("challenge", "dns"): "challenge-dns-error",
            ("challenge", "unauthorized"): "challenge-unauthorized",
            ("finalize", "badCSR"): "finalization-csr-error",
            ("order", "caa"): "ca-policy-error",
        }
        return failure.get((case.problem_stage, case.problem), "inspect-problem-object")
    if case.status == "pending":
        return "authorization-pending" if "pending" in case.authz else "read-authorizations"
    if case.status == "ready":
        return "await-or-check-finalize"
    if case.status == "processing":
        return "issuance-processing"
    if case.status != "valid":
        return "inspect-order-state"
    if not case.certificate_ref or case.issued_leaf is None:
        return "issued-leaf-evidence-incomplete"
    if not case.fresh_probe or case.served_leaf is None:
        return "listener-unverified"
    if case.issued_leaf != case.served_leaf:
        return "listener-leaf-differs"
    return "observed-listener-leaf-matches"


def main() -> int:
    cases = (
        Case("two-identifiers", "pending", "authorization-pending", ("valid", "pending")),
        Case("dns-error", "invalid", "challenge-dns-error", problem_stage="challenge", problem="dns"),
        Case("http-content-rejected", "invalid", "challenge-unauthorized",
             problem_stage="challenge", problem="unauthorized"),
        Case("ready-no-new-probe", "ready", "await-or-check-finalize", ("valid",)),
        Case("csr-rejected", "ready", "finalization-csr-error", ("valid",), "finalize", "badCSR"),
        Case("caa-rejected", "invalid", "ca-policy-error", ("valid",), "order", "caa"),
        Case("processing", "processing", "issuance-processing", ("valid",)),
        Case("valid-partial-export", "valid", "issued-leaf-evidence-incomplete"),
        Case("issued-no-fresh-probe", "valid", "listener-unverified", certificate_ref=True,
             issued_leaf="leaf-new", served_leaf="leaf-old"),
        Case("edge-still-old", "valid", "listener-leaf-differs", certificate_ref=True,
             issued_leaf="leaf-new", served_leaf="leaf-old", fresh_probe=True),
        Case("edge-matches", "valid", "observed-listener-leaf-matches", certificate_ref=True,
             issued_leaf="leaf-new", served_leaf="leaf-new", fresh_probe=True),
    )
    failed = 0
    for case in cases:
        result = classify(case)
        print(f"{case.name:25} {result}")
        if result != case.expected:
            failed += 1
            print(f"  expected: {case.expected}")
    print(f"{len(cases) - failed}/{len(cases)} synthetic cases matched")
    return int(failed > 0)


if __name__ == "__main__":
    raise SystemExit(main())
