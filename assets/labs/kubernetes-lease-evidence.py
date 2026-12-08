#!/usr/bin/env python3
"""Offline exercise with synthetic Kubernetes audit events. Python 3.8+."""

from urllib.parse import parse_qs, urlsplit

GROUP = "coordination.k8s.io"
NAMESPACE = "lab-ops"
LOCK = "invoice-reconciler"
EXPECTED_WRITER = "system:serviceaccount:lab-ops:invoice-reconciler"


def audit(case, verb="update", status=200, **fields):
    event = {
        "apiVersion": "audit.k8s.io/v1",
        "kind": "Event",
        "auditID": case,
        "stage": "ResponseComplete",
        "verb": verb,
        "requestURI": f"/apis/{GROUP}/v1/namespaces/{NAMESPACE}/leases/{LOCK}",
        "user": {"username": EXPECTED_WRITER},
        "objectRef": {
            "apiGroup": GROUP, "resource": "leases",
            "namespace": NAMESPACE, "name": LOCK,
        },
        "responseStatus": {"code": status},
    }
    event.update(fields)
    return event


def lease(holder, version, transitions, uid="fixture-lease-1"):
    return {
        "apiVersion": f"{GROUP}/v1",
        "kind": "Lease",
        "metadata": {"uid": uid, "resourceVersion": version},
        "spec": {"holderIdentity": holder, "leaseTransitions": transitions},
    }


def classify(event, previous):
    """Triage a single fixture against a prior saved object or response."""
    ref = event["objectRef"]
    target = (ref.get("apiGroup"), ref.get("resource"),
              ref.get("namespace"), ref.get("name"))
    if target != (GROUP, "leases", NAMESPACE, LOCK):
        return "outside_fixture_scope"
    if event["stage"] != "ResponseComplete":
        return "no_final_response"
    code = event["responseStatus"]["code"]
    if code == 409:
        return "conflict_no_accepted_write"
    if code == 403:
        return "denied"
    if not 200 <= code < 300:
        return "review_other_response"
    writer = event.get("impersonatedUser", event["user"])["username"]
    if writer != EXPECTED_WRITER:
        return "review_unexpected_writer"
    query = parse_qs(urlsplit(event["requestURI"]).query)
    if "All" in query.get("dryRun", []):
        return "dry_run"
    if event["verb"] == "delete":
        return "review_delete_and_check_object"
    after = event.get("responseObject")
    if after is None:
        return "accepted_holder_unknown"
    if previous["metadata"]["uid"] != after["metadata"]["uid"]:
        return "different_object_uid"
    if previous["spec"]["holderIdentity"] != after["spec"]["holderIdentity"]:
        return "holder_change_check_workload"
    return "same_holder_check_renewal"


def main():
    before = lease("replica-a_f1", "rv-amber", 2)
    renewed = lease("replica-a_f1", "rv-blue", 2)
    handed_off = lease("replica-b_f2", "rv-green", 3)
    cases = [
        (audit("01-renewal", responseObject=renewed),
         "same_holder_check_renewal"),
        (audit("02-conflict", status=409), "conflict_no_accepted_write"),
        (audit("03-handoff", responseObject=handed_off),
         "holder_change_check_workload"),
        (audit("04-denied", status=403), "denied"),
        (audit("05-metadata"), "accepted_holder_unknown"),
        (audit("06-other-writer", responseObject=renewed,
               impersonatedUser={"username": "fixture-automation"}),
         "review_unexpected_writer"),
        (audit("07-delete", verb="delete"), "review_delete_and_check_object"),
        (audit("08-new-uid", responseObject=lease("replica-a_f1", "rv-red", 0,
                                                uid="fixture-lease-2")),
         "different_object_uid"),
        (audit("09-dry-run", responseObject=handed_off,
               requestURI=f"/apis/{GROUP}/v1/namespaces/{NAMESPACE}/leases/{LOCK}?dryRun=All"), "dry_run"),
        (audit("10-incomplete", stage="RequestReceived"), "no_final_response"),
    ]
    for event, expected in cases:
        result = classify(event, before)
        if result != expected:
            raise SystemExit(f"{event['auditID']}: {result}, expected {expected}")
        print(f"{event['auditID']:<19} {result}")
    print(f"PASS {len(cases)}/{len(cases)} synthetic audit cases")


if __name__ == "__main__":
    main()
