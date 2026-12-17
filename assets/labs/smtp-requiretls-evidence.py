"""Classify synthetic SMTP hop evidence. This program makes no connections."""

from dataclasses import dataclass, replace


@dataclass(frozen=True)
class Hop:
    requested: bool | None = True
    route_verified: bool | None = True
    tls_established: bool | None = True
    peer_verified: bool | None = True
    post_tls_extension: bool | None = True
    envelope_option: bool | None = True
    after_data: str = "accepted"


def assess(hop):
    if hop.requested is False:
        return "no-requiretls-request"
    if hop.requested is None:
        return "sender-policy-unknown"
    checks = (
        (hop.route_verified, "route-trust-failed"),
        (hop.tls_established, "tls-not-established"),
        (hop.peer_verified, "peer-authentication-failed"),
        (hop.post_tls_extension, "requiretls-not-advertised"),
        (hop.envelope_option, "envelope-option-not-propagated"),
    )
    failed = next((label for value, label in checks if value is False), None)
    if failed:
        return "acceptance-with-policy-gap" if hop.after_data == "accepted" else failed
    if any(value is None for value, _ in checks):
        return "enforcement-unconfirmed"
    return {"accepted": "verified-hop-accepted",
            "rejected": "message-rejected-at-hop"}.get(hop.after_data, "acceptance-unconfirmed")


NORMAL = Hop()
CASES = [
    ("original request unavailable", replace(NORMAL, requested=None), "sender-policy-unknown"),
    ("encrypted ordinary SMTP", replace(NORMAL, requested=False), "no-requiretls-request"),
    ("route trust fails", replace(NORMAL, route_verified=False, after_data="not-attempted"), "route-trust-failed"),
    ("TLS handshake fails", replace(NORMAL, tls_established=False, after_data="not-attempted"), "tls-not-established"),
    ("TLS established but peer check fails", replace(NORMAL, peer_verified=False, after_data="not-attempted"), "peer-authentication-failed"),
    ("capability missing after TLS", replace(NORMAL, post_tls_extension=False, after_data="not-attempted"), "requiretls-not-advertised"),
    ("missing post-TLS evidence", replace(NORMAL, post_tls_extension=None), "enforcement-unconfirmed"),
    ("no evidence of envelope after TLS", replace(NORMAL, envelope_option=None), "enforcement-unconfirmed"),
    ("accepted but option omitted", replace(NORMAL, envelope_option=False), "acceptance-with-policy-gap"),
    ("protected connection but final reply missing", replace(NORMAL, after_data="unknown"), "acceptance-unconfirmed"),
    ("final reply rejects the message", replace(NORMAL, after_data="rejected"), "message-rejected-at-hop"),
    ("protected next-hop acceptance", NORMAL, "verified-hop-accepted"),
]


def main():
    passed = 0
    for name, observed, expected in CASES:
        result = assess(observed)
        print(f"{name}: {result}")
        if result == expected:
            passed += 1
        else:
            print(f"  expected: {expected}")
    print(f"{passed}/{len(CASES)} matched")
    return int(passed != len(CASES))


if __name__ == "__main__":
    raise SystemExit(main())
