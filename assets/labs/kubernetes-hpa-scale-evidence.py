#!/usr/bin/env python3
"""Review synthetic Kubernetes scaling observations without contacting a cluster."""

from fractions import Fraction
from math import ceil


def review_metrics(current, limits, metrics):
    """Teach the base formula and one multi-metric rule, without simulating HPA."""
    minimum, maximum = limits
    if current <= 0 or not 0 <= minimum <= maximum:
        raise ValueError("fixture needs positive current count and valid limits")

    candidates = []
    missing = False
    for value, target in metrics:
        if target <= 0:
            raise ValueError("metric target must be positive")
        if value is None:
            missing = True
        else:
            candidates.append(ceil(current * Fraction(value, target)))
    if not candidates:
        return "no-readable-metric", None
    desired = max(candidates)
    if missing and desired < current:
        return "incomplete-metrics-hold-downscale", current
    bounded = max(minimum, min(maximum, desired))
    return ("limited" if bounded != desired else "base-recommendation"), bounded


def status_generation(generation, observed):
    if observed is None:
        return "generation-unreported"
    return "current-spec" if generation == observed else "different-spec"


def review_workload(snapshot, write):
    """Review one normalized, already-correlated synthetic audit observation."""
    if not (write["stage"] == "ResponseComplete" and 200 <= write["code"] < 300):
        return "write-not-established"
    if write.get("replicas") is None:
        return "write-succeeded-value-unobserved"
    if write["replicas"] != snapshot["desired"]:
        return "latest-state-differs-from-write"
    if write["subresource"] == "scale" and write["actor"] == "lab-hpa-controller":
        if snapshot["available"] < snapshot["desired"]:
            return "hpa-write-capacity-gap"
        return "hpa-write-capacity-observed"
    if write["subresource"] == "" and write["actor"] == "lab-deploy-pipeline":
        return "direct-deployment-write"
    return "different-scale-writer"


def main():
    write = {
        "stage": "ResponseComplete",
        "code": 200,
        "actor": "lab-hpa-controller",
        "subresource": "scale",
        "replicas": 6,
    }
    workload = {"desired": 6, "available": 3}
    direct_write = {**write, "actor": "lab-deploy-pipeline", "subresource": "", "replicas": 3}
    cases = [
        ("base CPU calculation", review_metrics(3, (1, 8), [(120, 60)]),
         ("base-recommendation", 6)),
        ("recommendation reaches the imposed cap", review_metrics(3, (1, 5), [(120, 60)]),
         ("limited", 5)),
        ("largest of two readable recommendations", review_metrics(3, (1, 12), [(80, 60), (9, 3)]),
         ("base-recommendation", 9)),
        ("missing input and scale-down", review_metrics(6, (1, 8), [(30, 60), (None, 3)]),
         ("incomplete-metrics-hold-downscale", 6)),
        ("missing input and scale-up", review_metrics(3, (1, 8), [(120, 60), (None, 3)]),
         ("base-recommendation", 6)),
        ("status is for an older generation", status_generation(4, 3), "different-spec"),
        ("status does not report a generation", status_generation(4, None), "generation-unreported"),
        ("applied scale with a capacity gap", review_workload(workload, write),
         "hpa-write-capacity-gap"),
        ("pipeline writes directly to workload", review_workload(
            {"desired": 3, "available": 3}, direct_write), "direct-deployment-write"),
        ("only metadata for a successful write", review_workload(
            workload, {**write, "replicas": None}), "write-succeeded-value-unobserved"),
    ]
    passed = 0
    for title, actual, expected in cases:
        if actual == expected:
            print(f"PASS {title}: {actual}")
            passed += 1
        else:
            print(f"FAIL {title}: got {actual}, expected {expected}")
    print(f"{passed} synthetic cases passed.")
    return 0 if passed == len(cases) else 1


if __name__ == "__main__":
    raise SystemExit(main())
