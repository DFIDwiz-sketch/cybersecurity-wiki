#!/usr/bin/env python3
"""Offline RFC 8705 thumbprint controls with disposable certificates."""

from base64 import urlsafe_b64encode
from dataclasses import dataclass, replace
from hashlib import sha256
from hmac import compare_digest
from pathlib import Path
from shutil import which
from subprocess import run
from tempfile import TemporaryDirectory


def openssl(*args):
    return run(["openssl", *args], check=True, capture_output=True, timeout=20).stdout


def issue(key, cert, serial):
    openssl("req", "-new", "-x509", "-key", str(key),
            "-subj", "/CN=offline-sample-client", "-days", "1",
            "-set_serial", str(serial), "-out", str(cert))
    return openssl("x509", "-in", str(cert), "-outform", "DER")


def thumbprint(der):
    return urlsafe_b64encode(sha256(der).digest()).rstrip(b"=").decode("ascii")


@dataclass(frozen=True)
class Fixture:
    # These fields represent already obtained metadata, never a serialized token.
    active: bool
    audience: str
    expected_binding: str
    scopes: tuple


def decision(metadata, observed_cert):
    """Training classifier, without real TLS, JWT or introspection validation."""
    if not metadata.active or metadata.audience != "fixture-api":
        return "token_not_usable"
    if not metadata.expected_binding:
        return "binding_required"
    if observed_cert is None:
        return "peer_cert_missing"
    if not compare_digest(metadata.expected_binding, thumbprint(observed_cert)):
        return "binding_mismatch"
    if "reports.read" not in metadata.scopes:
        return "scope_denied"
    return "allowed_in_fixture"


def check(label, actual, expected):
    if actual != expected:
        raise SystemExit(f"{label}: expected {expected!r}, got {actual!r}")
    print(f"{label:<28} {actual}")


def main():
    if which("openssl") is None:
        raise SystemExit("Install OpenSSL 3.x and put openssl on PATH.")
    with TemporaryDirectory(prefix="oauth-mtls-fixture-") as folder:
        path = Path(folder)
        key_a, key_b = path / "a.key", path / "b.key"
        for key in (key_a, key_b):
            openssl("genpkey", "-algorithm", "EC",
                    "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(key))
        cert_a, renewed, cert_b = path / "a.pem", path / "a2.pem", path / "b.pem"
        a_der = issue(key_a, cert_a, 1001)
        renewed_der = issue(key_a, renewed, 1002)
        b_der = issue(key_b, cert_b, 1003)
        spki_a = openssl("x509", "-in", str(cert_a), "-pubkey", "-noout")
        spki_renewed = openssl("x509", "-in", str(renewed), "-pubkey", "-noout")
        metadata = Fixture(True, "fixture-api", thumbprint(a_der), ("reports.read",))
        check("01 RFC 8705 length", len(metadata.expected_binding), 43)
        check("02 same public key", spki_a == spki_renewed, True)
        check("03 original cert", decision(metadata, a_der), "allowed_in_fixture")
        check("04 reissued same key", decision(metadata, renewed_der), "binding_mismatch")
        check("05 different cert", decision(metadata, b_der), "binding_mismatch")
        check("06 missing peer cert", decision(metadata, None), "peer_cert_missing")
        check("07 missing binding", decision(replace(metadata, expected_binding=""), a_der),
              "binding_required")
        check("08 inactive token", decision(replace(metadata, active=False), a_der),
              "token_not_usable")
        check("09 insufficient scope", decision(replace(metadata, scopes=()), a_der),
              "scope_denied")
    print("PASS 9/9 RFC 8705 thumbprint and decision controls")


if __name__ == "__main__":
    main()
