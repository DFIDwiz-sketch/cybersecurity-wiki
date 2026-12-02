#!/usr/bin/env python3
"""Review fictional Microsoft Graph v1.0 sign-in samples without network access."""

TARGET = "00000000-0000-4000-8000-000000000101"
OTHER = "00000000-0000-4000-8000-000000000102"
POLICY_RESULTS = {
    "reportOnlySuccess": "preview-satisfied",
    "reportOnlyFailure": "preview-unsatisfied",
    "reportOnlyInterrupted": "preview-user-action",
    "reportOnlyNotApplied": "preview-out-of-scope",
    "success": "recorded-policy-success",
    "failure": "recorded-policy-failure",
    "notApplied": "recorded-policy-not-applied",
    "notEnabled": "policy-disabled",
}


def review(event, policy_id):
    code = event["status"]["errorCode"]
    sign_in = "sign-in-success" if code == 0 else f"sign-in-error({code})"
    if "appliedConditionalAccessPolicies" not in event:
        return sign_in, "policy-field-missing"
    candidates = [p for p in event["appliedConditionalAccessPolicies"]
                  if p["id"] == policy_id]
    if not candidates:
        return sign_in, "policy-row-absent"
    if len(candidates) > 1:
        return sign_in, "policy-row-ambiguous"
    result = candidates[0]["result"]
    return sign_in, POLICY_RESULTS.get(result, "policy-result-unrecognized")


def policy(result, policy_id=TARGET):
    return {"id": policy_id, "displayName": "Lab MFA", "result": result}


def sign_in(code=0, *policies):
    return {"status": {"errorCode": code},
            "appliedConditionalAccessPolicies": list(policies)}


def main():
    cases = {
        "satisfied": (sign_in(0, policy("reportOnlySuccess")),
                      ("sign-in-success", "preview-satisfied")),
        "failed-preview": (sign_in(0, policy("reportOnlyFailure")),
                           ("sign-in-success", "preview-unsatisfied")),
        "needs-action": (sign_in(0, policy("reportOnlyInterrupted")),
                         ("sign-in-success", "preview-user-action")),
        "not-applied": (sign_in(0, policy("reportOnlyNotApplied")),
                        ("sign-in-success", "preview-out-of-scope")),
        "denied-elsewhere": (sign_in(53003, policy("reportOnlySuccess"),
                                    policy("failure", OTHER)),
                            ("sign-in-error(53003)", "preview-satisfied")),
        "enforced-failure": (sign_in(53003, policy("failure")),
                             ("sign-in-error(53003)", "recorded-policy-failure")),
        "omitted-array": ({"status": {"errorCode": 0}},
                          ("sign-in-success", "policy-field-missing")),
        "same-name-other-id": (sign_in(0, policy("reportOnlyFailure", OTHER)),
                               ("sign-in-success", "policy-row-absent")),
        "future-enum": (sign_in(0, policy("unknownFutureValue")),
                        ("sign-in-success", "policy-result-unrecognized")),
    }
    for label, (event, expected) in cases.items():
        observed = review(event, TARGET)
        if observed != expected:
            raise SystemExit(f"{label}: expected {expected}, observed {observed}")
        print(f"{label}: {' / '.join(observed)}")
    print(f"{len(cases)} controls passed.")


if __name__ == "__main__":
    main()
