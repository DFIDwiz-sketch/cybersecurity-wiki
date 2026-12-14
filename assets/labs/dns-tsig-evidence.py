#!/usr/bin/env python3
"""Model TSIG investigation stages using JSON; no DNS wire format or network."""

from dataclasses import asdict, dataclass, replace
import hmac
import json
from secrets import token_bytes


@dataclass(frozen=True)
class Request:
    key_name: str
    algorithm: str
    operation: str
    zone: str
    signed_at: int
    tolerance: int


def tag(request: Request, key: bytes) -> bytes:
    # Real TSIG has a different, RFC-defined DNS wire encoding.
    encoded = json.dumps(asdict(request), sort_keys=True, separators=(",", ":"))
    return hmac.digest(key, encoded.encode("ascii"), "sha256")


def review(request, received_tag, keys, server_time, allowed_zones):
    if request.key_name not in keys or request.algorithm != "hmac-sha256":
        return "BADKEY"
    expected_tag = tag(request, keys[request.key_name])
    if not hmac.compare_digest(received_tag, expected_tag):
        return "BADSIG"
    if abs(server_time - request.signed_at) > request.tolerance:
        return "BADTIME"
    if request.zone not in allowed_zones:
        return "authenticated; policy denied"
    return "authenticated; policy allowed"


def main():
    secret = token_bytes(32)
    other_secret = token_bytes(32)
    request = Request("secondary-1.example.", "hmac-sha256", "IXFR", "training.example.", 1000, 30)
    good_tag = tag(request, secret)
    changed_zone = replace(request, zone="other.example.")
    cases = (
        ("normal", request, good_tag, 1010, "authenticated; policy allowed"),
        ("unknown name", replace(request, key_name="retired.example."), good_tag, 1010, "BADKEY"),
        ("unsupported algorithm", replace(request, algorithm="unknown"), good_tag, 1010, "BADKEY"),
        ("different secret", request, tag(request, other_secret), 1010, "BADSIG"),
        ("changed input", changed_zone, good_tag, 1010, "BADSIG"),
        ("time outside window", request, good_tag, 1031, "BADTIME"),
        ("bad MAC and time", request, tag(request, other_secret), 1031, "BADSIG"),
        ("time at window edge", request, good_tag, 1030, "authenticated; policy allowed"),
        ("valid MAC for unapproved zone", changed_zone, tag(changed_zone, secret), 1010,
         "authenticated; policy denied"),
    )
    for name, observation, received, now, expected in cases:
        actual = review(observation, received, {request.key_name: secret}, now, {"training.example."})
        if actual != expected:
            raise SystemExit(f"FAIL {name}: {actual!r} != {expected!r}")
        print(f"PASS {name}: {actual}")


if __name__ == "__main__":
    main()
