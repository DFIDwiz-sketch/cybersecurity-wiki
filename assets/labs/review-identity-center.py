#!/usr/bin/env python3
"""Compare fictional Identity Center and CloudTrail evidence without AWS access."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Event:
    plane: str
    account: str
    region: str
    name: str
    workflow: str | None = None
    portal_context: str | None = None
    credential: str | None = None
    store: str | None = None
    user: str | None = None
    subject: str | None = None
    result: str | None = None


def user_key(event):
    if event.store and event.user:
        return event.store, event.user
    return None


def compare(first, second):
    """Classify the strongest supported link in these normalized records."""
    left_user, right_user = user_key(first), user_key(second)
    same_user = left_user is not None and left_user == right_user
    conflicting_user = left_user is not None and right_user is not None and not same_user
    same_scope = (first.account, first.region) == (second.account, second.region)

    if conflicting_user:
        return "different scoped users"
    if (first.plane == second.plane == "sign-in" and same_scope
            and first.workflow and first.workflow == second.workflow):
        return "same sign-in workflow"
    if (first.plane == second.plane == "portal" and same_scope and same_user
            and first.portal_context in {"browser", "oidc"}
            and first.portal_context == second.portal_context
            and first.credential and first.credential == second.credential):
        return "same portal session/token context"
    if same_user:
        return "same scoped user; exact session unproven"
    return "insufficient identity evidence"


def object_outcome(event):
    if event.plane != "resource" or event.name != "GetObject":
        return "object read unproven"
    return {
        "accepted": "successful object API request",
        "denied": "denied object API request",
    }.get(event.result, "object read unproven")


def main():
    directory = ("IDENTITY", "home-region")
    target = ("WORKLOAD", "bucket-region")
    user = {"store": "STORE-A", "user": "USER-7"}
    challenge = Event("sign-in", *directory, "CredentialChallenge", workflow="WF-1")
    auth = Event("sign-in", *directory, "UserAuthentication", workflow="WF-1",
                 credential="EXAMPLE-C1", **user)
    portal_list = Event("portal", *directory, "ListAccounts", portal_context="oidc",
                        credential="EXAMPLE-C1", **user)
    portal_role = Event("portal", *directory, "GetRoleCredentials", portal_context="oidc",
                        credential="EXAMPLE-C1", **user)
    another_token = Event("portal", *directory, "GetRoleCredentials", portal_context="oidc",
                          credential="EXAMPLE-C2", **user)
    web = Event("portal", *directory, "ListApplications", portal_context="browser",
                credential="EXAMPLE-C1", **user)
    read = Event("resource", *target, "GetObject", subject="analyst", result="accepted", **user)
    denied = Event("resource", *target, "GetObject", result="denied", **user)
    different_store = Event("resource", *target, "GetObject", store="STORE-B", user="USER-7",
                            subject="analyst", result="accepted")
    role_only = Event("resource", *target, "GetObject", subject="analyst", result="accepted")

    checks = [
        ("one login workflow", compare(challenge, auth), "same sign-in workflow"),
        ("OIDC portal pair", compare(portal_list, portal_role), "same portal session/token context"),
        ("different portal token", compare(portal_list, another_token),
         "same scoped user; exact session unproven"),
        ("browser vs OIDC", compare(web, portal_role), "same scoped user; exact session unproven"),
        ("login vs portal", compare(auth, portal_role), "same scoped user; exact session unproven"),
        ("portal vs resource", compare(portal_role, read), "same scoped user; exact session unproven"),
        ("same label in different stores", compare(read, different_store), "different scoped users"),
        ("resource without scoped identity", compare(read, role_only), "insufficient identity evidence"),
        ("observed read", object_outcome(read), "successful object API request"),
        ("observed denial", object_outcome(denied), "denied object API request"),
        ("credential issuance alone", object_outcome(portal_role), "object read unproven"),
    ]

    failures = 0
    for label, actual, expected in checks:
        print(f"{label}: {actual}")
        if actual != expected:
            print(f"  Expected: {expected}")
            failures += 1
    print(f"{len(checks) - failures}/{len(checks)} controls passed.")
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
