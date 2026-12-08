#!/usr/bin/env python3
"""Offline CORS evidence exercise using synthetic browser and server observations."""

from dataclasses import dataclass, replace
from typing import Optional

ORIGIN = "https://portal.example"
OTHER = "https://other.example"


@dataclass(frozen=True)
class Trace:
    origin: str = ORIGIN
    credentials_mode: str = "omit"
    browser_preflight: str = "not_required"
    request_at_server: bool = True
    status: Optional[int] = 200
    allow_origin: Optional[str] = ORIGIN
    allow_credentials: Optional[str] = None


def classify(trace):
    """Classify bounded fixtures, with no HTTP, Fetch or cache implementation."""
    if trace.browser_preflight == "failed" and not trace.request_at_server:
        return "preflight_rejected_request_not_seen"
    if not trace.request_at_server or trace.status is None:
        return "request_or_response_unconfirmed"

    include = trace.credentials_mode == "include"
    if trace.allow_origin != trace.origin and not (
        trace.allow_origin == "*" and not include
    ):
        return "http_response_cors_unreadable"
    if include and trace.allow_credentials != "true":
        return "http_response_cors_unreadable"
    if 200 <= trace.status < 300:
        return "http_success_cors_readable"
    return "http_error_cors_readable"


def main():
    normal = Trace()
    credentialed = replace(normal, credentials_mode="include", allow_credentials="true")
    cases = (
        ("01-direct-get", normal, "http_success_cors_readable"),
        ("02-preflight-rejected",
         replace(normal, browser_preflight="failed", request_at_server=False, status=None),
         "preflight_rejected_request_not_seen"),
        ("03-preflight-accepted", replace(normal, browser_preflight="passed"),
         "http_success_cors_readable"),
        ("04-response-missing-acao", replace(normal, allow_origin=None),
         "http_response_cors_unreadable"),
        ("05-wildcard-with-credentials", replace(credentialed, allow_origin="*"),
         "http_response_cors_unreadable"),
        ("06-exact-origin-with-credentials", credentialed, "http_success_cors_readable"),
        ("07-http-403-readable", replace(normal, status=403), "http_error_cors_readable"),
        ("08-origin-from-wrong-cache-variant", replace(normal, allow_origin=OTHER),
         "http_response_cors_unreadable"),
        ("09-observation-gap", replace(normal, request_at_server=False, status=None),
         "request_or_response_unconfirmed"),
    )
    for label, trace, expected in cases:
        actual = classify(trace)
        if actual != expected:
            raise SystemExit(f"{label}: expected {expected}, got {actual}")
        print(f"{label:<34} {actual}")
    print(f"PASS {len(cases)}/{len(cases)} synthetic CORS evidence cases")


if __name__ == "__main__":
    main()
