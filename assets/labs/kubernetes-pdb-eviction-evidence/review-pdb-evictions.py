"""Classify evidence in the supplied fictional Kubernetes audit excerpts."""

import argparse
import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit


def classify(audit):
    if audit["stage"] != "ResponseComplete":
        return "outcome-unobserved"

    target = audit["objectRef"]
    verb = audit["verb"]
    resource = target["resource"]
    subresource = target.get("subresource")
    if (verb, resource, subresource) == ("delete", "pods", None):
        return "direct-delete"
    if (verb, resource, subresource) != ("create", "pods", "eviction"):
        return "different-operation"

    status = audit.get("responseStatus", {})
    code = status.get("code")
    if code == 429:
        causes = status.get("details", {}).get("causes", [])
        if any(cause.get("reason") == "DisruptionBudget" for cause in causes):
            return "pdb-rejected"
        return "429-unresolved"
    if code == 200:
        query = parse_qs(urlsplit(audit["requestURI"]).query)
        delete_options = audit.get("requestObject", {}).get("deleteOptions") or {}
        if "All" in query.get("dryRun", []) or "All" in delete_options.get("dryRun", []):
            return "dry-run-accepted"
        # For this fixture only, absence of dry-run fields signifies a live request.
        return "accepted"
    return "outcome-unobserved" if code is None else "api-error"


def snapshot_note(pdb):
    if pdb is None:
        return "no PDB snapshot"
    generation = pdb["metadata"]["generation"]
    status = pdb["status"]
    observed = status.get("observedGeneration")
    if observed != generation:
        return f"snapshot generation mismatch ({observed} vs {generation})"
    allowed = status["disruptionsAllowed"]
    return f"snapshot disruptionsAllowed={allowed}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cases", type=Path)
    args = parser.parse_args()
    for case in json.loads(args.cases.read_text(encoding="utf-8")):
        result = classify(case["audit"])
        print(f"{case['id']} {result} | {snapshot_note(case.get('pdb'))}")


if __name__ == "__main__":
    main()
