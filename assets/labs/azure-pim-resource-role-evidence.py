"""Offline evidence exercise for Azure PIM resource-role activation.

All identifiers, times and activity records are synthetic.
"""
from dataclasses import dataclass, replace
from typing import Optional


@dataclass(frozen=True)
class Request:
    tenant: str
    principal: str
    role: str
    scope: str
    status: str
    target_schedule: str


@dataclass(frozen=True)
class Instance:
    tenant: str
    principal: str
    role: str
    scope: str
    schedule: str
    starts_minute: int
    ends_minute: int


@dataclass(frozen=True)
class Operation:
    tenant: str
    principal: str
    vault: str
    minute: int
    outcome: str


def assess(request, assignment, operation):
    if request is None:
        return "eligible-only"
    if request.status != "Provisioned":
        return "activation-not-provisioned"
    if assignment is None or (
        request.tenant, request.principal, request.role, request.scope,
        request.target_schedule,
    ) != (
        assignment.tenant, assignment.principal, assignment.role,
        assignment.scope, assignment.schedule,
    ) or not request.target_schedule:
        return "matching-instance-missing"
    if operation is None:
        return "instance-observed-operation-unseen"
    # These examples use a direct vault scope. Inherited scope, alternative
    # grants and the service's authorization logic require separate review.
    if (operation.tenant, operation.principal, operation.vault) != (
        assignment.tenant, assignment.principal, assignment.scope
    ):
        return "operation-context-mismatch"
    if not assignment.starts_minute <= operation.minute < assignment.ends_minute:
        return "operation-outside-window"
    if operation.outcome == "succeeded":
        return "success-consistent-with-activation"
    if operation.outcome == "denied":
        return "operation-denied-in-window"
    return "operation-outcome-unknown"


def main():
    scope = "/subscriptions/sub-lab/resourceGroups/rg-lab/providers/Microsoft.KeyVault/vaults/vault-a"
    request = Request("tenant-a", "user-a", "role-lab-secrets-user", scope, "Provisioned", "schedule-a")
    instance = Instance("tenant-a", "user-a", "role-lab-secrets-user", scope, "schedule-a", 2, 32)
    access = Operation("tenant-a", "user-a", scope, 5, "succeeded")
    cases = (
        ("eligible-only", None, None, None, "eligible-only"),
        ("pending", replace(request, status="PendingApproval"), None, None,
         "activation-not-provisioned"),
        ("no-instance", request, None, None, "matching-instance-missing"),
        ("wrong-schedule", request, replace(instance, schedule="schedule-b"), access,
         "matching-instance-missing"),
        ("no-audit-row", request, instance, None, "instance-observed-operation-unseen"),
        ("expected-success", request, instance, access, "success-consistent-with-activation"),
        ("denied", request, instance, replace(access, outcome="denied"),
         "operation-denied-in-window"),
        ("wrong-vault", request, instance, replace(access, vault=scope[:-1]+"b"),
         "operation-context-mismatch"),
        ("different-tenant", request, instance, replace(access, tenant="tenant-b"),
         "operation-context-mismatch"),
        ("after-expiry", request, instance, replace(access, minute=33),
         "operation-outside-window"),
        ("unparsed-outcome", request, instance, replace(access, outcome="unknown"),
         "operation-outcome-unknown"),
    )
    for name, activation, assignment, operation, expected in cases:
        result = assess(activation, assignment, operation)
        if result != expected:
            raise ValueError(f"{name}: expected {expected}, got {result}")
        print(f"{name}: {result}")
    print(f"{len(cases)}/11 cases matched.")


if __name__ == "__main__":
    main()
