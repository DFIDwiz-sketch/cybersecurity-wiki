#!/usr/bin/env python3
"""Classify fictional S3 Object Ownership evidence without AWS access."""

ENFORCED = "BucketOwnerEnforced"
PREFERRED = "BucketOwnerPreferred"
WRITER = "ObjectWriter"
FULL_CONTROL = "bucket-owner-full-control"


def upload(mode, acl, recorded_success):
    if mode == ENFORCED and acl not in (None, FULL_CONTROL):
        return "incompatible ACL shape; expect AccessControlListNotSupported"
    if not recorded_success:
        return "no successful write established"
    if mode == ENFORCED or (mode == PREFERRED and acl == FULL_CONTROL):
        return "bucket account owns the object"
    if mode in (PREFERRED, WRITER):
        return "writer account owns the object"
    return "ownership mode unverified"


def inspect_error(operation, error):
    if error == "AccessControlListNotSupported" and operation in ("PutObject", "PutObjectAcl"):
        return "inspect the ACL header or ACL mutation"
    if error == "InvalidBucketAclWithObjectOwnership" and operation == "PutBucketOwnershipControls":
        return "inspect the existing bucket ACL before migration"
    return "check request context, policy and other controls"


def inspect_acl_signal(operation, covered, event_found, value, grants_acl=False):
    if not covered or not event_found:
        return "insufficient collection evidence"
    if value != "Yes":
        return "no positive ACL signal in this event"
    if operation == "PutObject" and grants_acl:
        return "request grants an ACL; distinguish from authorization dependency"
    if operation == "GetObject":
        return "this recorded read depended on an ACL"
    return "check the operation-specific ACL semantics"


def main():
    # recorded_success and collection flags are scenario facts, not predictions.
    cases = (
        ("enforced, no ACL", upload, (ENFORCED, None, True), "bucket account owns the object"),
        ("enforced, owner full control header", upload, (ENFORCED, FULL_CONTROL, True), "bucket account owns the object"),
        ("enforced, other ACL", upload, (ENFORCED, "private", False), "incompatible ACL shape; expect AccessControlListNotSupported"),
        ("enforced, no success evidence", upload, (ENFORCED, None, False), "no successful write established"),
        ("preferred, owner full control header", upload, (PREFERRED, FULL_CONTROL, True), "bucket account owns the object"),
        ("preferred, no ACL", upload, (PREFERRED, None, True), "writer account owns the object"),
        ("writer, owner full control header", upload, (WRITER, FULL_CONTROL, True), "writer account owns the object"),
        ("incompatible existing bucket ACL", inspect_error, ("PutBucketOwnershipControls", "InvalidBucketAclWithObjectOwnership"), "inspect the existing bucket ACL before migration"),
        ("ACL mutation rejected", inspect_error, ("PutObjectAcl", "AccessControlListNotSupported"), "inspect the ACL header or ACL mutation"),
        ("captured read with ACL signal", inspect_acl_signal, ("GetObject", True, True, "Yes"), "this recorded read depended on an ACL"),
        ("captured write grants ACL", inspect_acl_signal, ("PutObject", True, True, "Yes", True), "request grants an ACL; distinguish from authorization dependency"),
        ("selector coverage missing", inspect_acl_signal, ("GetObject", False, False, None), "insufficient collection evidence"),
        ("covered record without signal", inspect_acl_signal, ("GetObject", True, True, None), "no positive ACL signal in this event"),
    )
    for index, (label, classify, facts, expected) in enumerate(cases, 1):
        observed = classify(*facts)
        if observed != expected:
            raise SystemExit(f"{index}. {label}: expected {expected!r}; got {observed!r}")
        print(f"{index:2}. {label} → {observed}")
    print(f"{len(cases)}/{len(cases)} checks matched.")


if __name__ == "__main__":
    main()
