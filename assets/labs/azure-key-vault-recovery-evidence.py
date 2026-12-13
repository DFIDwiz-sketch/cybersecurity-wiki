#!/usr/bin/env python3
"""Classify fictional Azure Key Vault recovery evidence without Azure access.

Each case is scoped to one vault or one secret. Booleans indicate that a
matching observation was corroborated. The decision order is for this lab.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class Evidence:
    item: str
    delete_ok: bool = False
    tombstone: bool = False
    purge_status: int | None = None
    actively_present: bool = False
    dependencies_restored: bool | None = None
    workload_check_ok: bool = False


def classify(evidence):
    if evidence.actively_present:
        if evidence.workload_check_ok:
            return "workload recovery observed"
        if evidence.item == "vault" and evidence.dependencies_restored is False:
            return "vault present; integrations unverified or missing"
        return "item present; workload unverified"
    if evidence.tombstone:
        if evidence.purge_status == 403:
            return "retained; purge denied, reason unverified"
        return "retained and recoverable in principle"
    if evidence.purge_status == 204:
        return "successful purge response; corroborate final state"
    if evidence.delete_ok:
        return "delete observed; retained state unverified"
    return "insufficient evidence"


def main():
    cases = (
        ("delete with retained marker",
         Evidence("secret", delete_ok=True, tombstone=True),
         "retained and recoverable in principle"),
        ("403 followed by retained marker",
         Evidence("secret", tombstone=True, purge_status=403),
         "retained; purge denied, reason unverified"),
        ("successful secret purge response",
         Evidence("secret", purge_status=204),
         "successful purge response; corroborate final state"),
        ("delete without retained-state check",
         Evidence("secret", delete_ok=True),
         "delete observed; retained state unverified"),
        ("recovered vault without integrations",
         Evidence("vault", actively_present=True, dependencies_restored=False),
         "vault present; integrations unverified or missing"),
        ("recovered secret without workload test",
         Evidence("secret", actively_present=True),
         "item present; workload unverified"),
        ("recovered secret used by workload",
         Evidence("secret", actively_present=True, workload_check_ok=True),
         "workload recovery observed"),
    )
    for label, evidence, expected in cases:
        observed = classify(evidence)
        if observed != expected:
            raise SystemExit(f"{label}: expected {expected!r}, observed {observed!r}")
        print(f"{label}: {observed}")
    print(f"{len(cases)} synthetic recovery checks matched")


if __name__ == "__main__":
    main()
