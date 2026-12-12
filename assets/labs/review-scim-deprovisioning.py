"""Classify fictional SCIM and application evidence. Python 3.10+, offline."""

from dataclasses import dataclass, replace


@dataclass(frozen=True)
class Observation:
    operation: str = "disable"
    write_code: int | None = 204
    same_scope: bool = True
    read_code: int | None = 200
    requested_id: str = "u-app-42"
    user: dict | None = None
    session_result: str | None = None


def account_state(observation):
    expected_codes = {"disable": {200, 204}, "delete": {204}}
    if observation.write_code not in expected_codes[observation.operation]:
        return "no-successful-write-observed"
    if not observation.same_scope:
        return "read-scope-mismatch"
    if observation.read_code == 404:
        if observation.operation == "delete":
            return "acknowledged-delete-and-not-found"
        return "not-found-after-disable"
    if observation.read_code != 200:
        return "write-acknowledged-state-unconfirmed"
    user = observation.user or {}
    if user.get("id") != observation.requested_id:
        return "read-identity-unconfirmed"
    if observation.operation == "delete":
        return "still-visible-after-delete"
    if user.get("active") is False:
        return "inactive-observed"
    if user.get("active") is True:
        return "still-active"
    return "active-attribute-unconfirmed"


def review(observation):
    # In these fixtures only, application results have already been tied
    # to the intended tenant, user, existing session and protected action.
    return account_state(observation), observation.session_result or "session-unchecked"


def main():
    disabled = Observation(user={"id": "u-app-42", "active": False})
    cases = [
        ("204 and no read-back", replace(disabled, read_code=None), ("write-acknowledged-state-unconfirmed", "session-unchecked")),
        ("204 with matching inactive read", disabled, ("inactive-observed", "session-unchecked")),
        ("inactive with existing session allowed", replace(disabled, session_result="observed-allowed"), ("inactive-observed", "observed-allowed")),
        ("inactive with existing session denied", replace(disabled, session_result="observed-denied"), ("inactive-observed", "observed-denied")),
        ("wrong target account", replace(disabled, user={"id": "u-app-43", "active": False}), ("read-identity-unconfirmed", "session-unchecked")),
        ("wrong application tenant", replace(disabled, same_scope=False), ("read-scope-mismatch", "session-unchecked")),
        ("active omitted", replace(disabled, user={"id": "u-app-42"}), ("active-attribute-unconfirmed", "session-unchecked")),
        ("string false is not a Boolean", replace(disabled, user={"id": "u-app-42", "active": "false"}), ("active-attribute-unconfirmed", "session-unchecked")),
        ("still active after PATCH", replace(disabled, write_code=200, user={"id": "u-app-42", "active": True}), ("still-active", "session-unchecked")),
        ("not found after PATCH", replace(disabled, read_code=404), ("not-found-after-disable", "session-unchecked")),
        ("DELETE plus scoped 404", replace(disabled, operation="delete", read_code=404), ("acknowledged-delete-and-not-found", "session-unchecked")),
        ("write rejected", replace(disabled, write_code=403), ("no-successful-write-observed", "session-unchecked")),
    ]
    passed = 0
    for detail, observation, expected in cases:
        actual = review(observation)
        if actual == expected:
            passed += 1
            print(f"PASS {detail}: {actual[0]}, {actual[1]}")
        else:
            print(f"FAIL {detail}: expected {expected}, observed {actual}")
    print(f"{passed}/{len(cases)} fictional cases matched.")
    return int(passed != len(cases))


if __name__ == "__main__":
    raise SystemExit(main())
