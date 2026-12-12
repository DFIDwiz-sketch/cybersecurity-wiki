"""Classify fictional Kubernetes telemetry offline with Python 3.10+."""

from copy import deepcopy
from urllib.parse import parse_qs, urlsplit


def classify(event, snapshot, container_name):
    ref = event.get("objectRef", {})
    if (
        ref.get("resource") != "pods"
        or ref.get("subresource") != "ephemeralcontainers"
        or event.get("verb") not in ("patch", "update")
    ):
        return "other-operation"
    code = event.get("responseStatus", {}).get("code")
    if event.get("stage") != "ResponseComplete" or code is None:
        return "outcome-unknown"
    if not 200 <= code < 300:
        return "request-failed"
    uri = event.get("requestURI")
    if not uri:
        return "request-mode-unknown"
    if "All" in parse_qs(urlsplit(uri).query).get("dryRun", []):
        return "dry-run"
    if snapshot is None:
        return "api-success-only"

    metadata = snapshot.get("metadata", {})
    response_uid = event.get("responseObject", {}).get("metadata", {}).get("uid")
    ref_uid = ref.get("uid")
    uid = response_uid or ref_uid
    if not uid:
        return "pod-uid-unknown"
    if response_uid and ref_uid and response_uid != ref_uid:
        return "pod-identity-mismatch"
    if any(
        actual != expected
        for actual, expected in (
            (metadata.get("uid"), uid),
            (metadata.get("namespace"), ref.get("namespace")),
            (metadata.get("name"), ref.get("name")),
        )
    ):
        return "pod-identity-mismatch"

    configured = snapshot.get("spec", {}).get("ephemeralContainers", [])
    if not any(item.get("name") == container_name for item in configured):
        return "container-not-in-snapshot"
    statuses = snapshot.get("status", {}).get("ephemeralContainerStatuses", [])
    matching = [item for item in statuses if item.get("name") == container_name]
    if not matching:
        return "spec-only"
    if len(matching) != 1:
        return "status-ambiguous"
    state = matching[0].get("state", {})
    phases = [name for name in ("running", "waiting", "terminated") if name in state]
    if len(phases) != 1:
        return "status-ambiguous"
    phase = phases[0]
    if phase == "terminated" and not state[phase].get("startedAt"):
        return "terminated-start-unknown"
    return phase


def main():
    uri = "/api/v1/namespaces/lab/pods/report-0/ephemeralcontainers"
    event = {
        "auditID": "fictional-request-01",
        "stage": "ResponseComplete",
        "verb": "patch",
        "objectRef": {
            "resource": "pods", "subresource": "ephemeralcontainers",
            "namespace": "lab", "name": "report-0",
        },
        "requestURI": uri,
        "responseStatus": {"code": 200},
        "responseObject": {"metadata": {"uid": "fictional-pod-01"}},
    }
    snapshot = {
        "metadata": {"namespace": "lab", "name": "report-0", "uid": "fictional-pod-01"},
        "spec": {"ephemeralContainers": [{"name": "inspect-01"}]},
    }
    started = "2026-12-12T06:14:09Z"

    def snapshot_with_state(state):
        pod = deepcopy(snapshot)
        pod["status"] = {"ephemeralContainerStatuses": [{"name": "inspect-01", "state": state}]}
        return pod

    replacement = deepcopy(snapshot)
    replacement["metadata"]["uid"] = "fictional-pod-02"
    cases = [
        ("wrong subresource", dict(event, objectRef={"resource": "pods", "subresource": "exec"}), None, "other-operation"),
        ("initial stage only", dict(event, stage="RequestReceived"), None, "outcome-unknown"),
        ("HTTP 403", dict(event, responseStatus={"code": 403}), None, "request-failed"),
        ("dry run with matching data", dict(event, requestURI=uri + "?dryRun=All"), snapshot, "dry-run"),
        ("URI omitted by export", dict(event, requestURI=None), snapshot, "request-mode-unknown"),
        ("no Pod capture", event, None, "api-success-only"),
        ("no UID in metadata audit", dict(event, responseObject={}), snapshot, "pod-uid-unknown"),
        ("same name, new UID", event, replacement, "pod-identity-mismatch"),
        ("configuration only", event, snapshot, "spec-only"),
        ("image pull waiting", event, snapshot_with_state({"waiting": {"reason": "ImagePullBackOff"}}), "waiting"),
        ("running", event, snapshot_with_state({"running": {"startedAt": started}}), "running"),
        ("terminated without start", event, snapshot_with_state({"terminated": {"reason": "ContainerCannotRun"}}), "terminated-start-unknown"),
        ("terminated with start", event, snapshot_with_state({"terminated": {"startedAt": started, "exitCode": 0}}), "terminated"),
    ]
    passed = 0
    for name, audit, pod, expected in cases:
        result = classify(audit, pod, "inspect-01")
        if result == expected:
            passed += 1
            print(f"PASS {name}: {result}")
        else:
            print(f"FAIL {name}: expected {expected}, got {result}")
    print(f"{passed}/{len(cases)} fictional cases matched")
    return int(passed != len(cases))


if __name__ == "__main__":
    raise SystemExit(main())
