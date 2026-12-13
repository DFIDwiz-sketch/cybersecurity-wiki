#!/usr/bin/env python3
"""Work through synthetic discovery and callback evidence without any network calls."""

import json
from urllib.parse import urlsplit, urlunsplit

ISSUER = "https://login.example.test/teams/blue"
OTHER = "https://login.example.test/teams/green"
KEYS = "https://keys.example.test/blue.json"
OIDC_URL = "https://login.example.test/teams/blue/.well-known/openid-configuration"
OAUTH_URL = "https://login.example.test/.well-known/oauth-authorization-server/teams/blue"


def metadata_url(issuer, profile):
    parts = urlsplit(issuer)
    if parts.scheme != "https" or not parts.hostname or parts.query or parts.fragment:
        raise ValueError("Expected an HTTPS issuer without a query or fragment")
    path = parts.path.removesuffix("/")
    if profile == "oidc":
        discovery_path = path + "/.well-known/openid-configuration"
    elif profile == "oauth":
        discovery_path = "/.well-known/oauth-authorization-server" + path
    else:
        raise ValueError(f"Unknown metadata profile: {profile}")
    return urlunsplit((parts.scheme, parts.netloc, discovery_path, "", ""))


def inspect(status, body, response_issuer, token_issuer):
    if status != 200:
        return "metadata HTTP failure"
    try:
        metadata = json.loads(body)
    except json.JSONDecodeError:
        return "metadata is not JSON"
    if not isinstance(metadata, dict) or metadata.get("issuer") != ISSUER:
        return "metadata issuer mismatch"
    # All rows use the lab policy requiring RFC 9207 in this transaction.
    if metadata.get("authorization_response_iss_parameter_supported") is not True:
        return "issuer-response support absent"
    if response_issuer is None:
        return "response issuer missing"
    if response_issuer != ISSUER:
        return "response issuer mismatch"
    # This string is a stand-in for a claim observed by a real token validator.
    if token_issuer != ISSUER:
        return "ID token issuer mismatch"
    return "issuer comparisons passed"


def main():
    oidc = metadata_url(ISSUER, "oidc")
    oauth = metadata_url(ISSUER, "oauth")
    print(f"OIDC:  {oidc}\nOAuth: {oauth}")
    if (oidc, oauth) != (OIDC_URL, OAUTH_URL):
        raise SystemExit("Metadata URL construction failed")

    good = {
        "issuer": ISSUER,
        "authorization_endpoint": "https://login.example.test/teams/blue/authorize",
        "token_endpoint": "https://login.example.test/teams/blue/token",
        "jwks_uri": KEYS,
        "authorization_response_iss_parameter_supported": True,
    }
    cases = [
        ("normal", 200, good, ISSUER, ISSUER, "issuer comparisons passed"),
        ("wrong path", 404, {}, ISSUER, ISSUER, "metadata HTTP failure"),
        ("HTML body", 200, "<html>service notice</html>", ISSUER, ISSUER, "metadata is not JSON"),
        ("other tenant", 200, dict(good, issuer=OTHER), ISSUER, ISSUER, "metadata issuer mismatch"),
        ("trailing slash", 200, dict(good, issuer=ISSUER + "/"), ISSUER, ISSUER, "metadata issuer mismatch"),
        ("support absent", 200, dict(good, authorization_response_iss_parameter_supported=False),
         ISSUER, ISSUER, "issuer-response support absent"),
        ("missing response iss", 200, good, None, ISSUER, "response issuer missing"),
        ("other response iss", 200, good, OTHER, ISSUER, "response issuer mismatch"),
        ("other ID token iss", 200, good, ISSUER, OTHER, "ID token issuer mismatch"),
    ]
    for label, status, body, response, token, expected in cases:
        encoded = body if isinstance(body, str) else json.dumps(body)
        result = inspect(status, encoded, response, token)
        print(f"{label}: {result}")
        if result != expected:
            raise SystemExit(f"{label}: expected {expected}, got {result}")
    print("PASS: 2 metadata URL constructions and 9 evidence cases")


if __name__ == "__main__":
    main()
