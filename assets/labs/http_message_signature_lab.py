"""Verify a fixed-profile RFC 9421 example with disposable Ed25519 keys.

Uses fixed synthetic components; does not parse live HTTP or contact a service.
"""
from base64 import b64encode
from dataclasses import dataclass, replace
from hashlib import sha256
from hmac import compare_digest
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory


CREATED = 1_800_000_000
EXPIRES = CREATED + 120
NONCE = "sample-request-01"
KEY_ID = "lab-ed25519"
COMPONENTS = (
    "@method", "@scheme", "@authority", "@path", "@query",
    "content-type", "content-digest",
)
ORDERED = " ".join(f'"{key}"' for key in COMPONENTS)
PARAMS = (
    f'({ORDERED});created={CREATED};expires={EXPIRES};nonce="{NONCE}"'
    f';keyid="{KEY_ID}";alg="ed25519"'
)


def content_digest(body):
    return "sha-256=:" + b64encode(sha256(body).digest()).decode("ascii") + ":"


@dataclass(frozen=True)
class Message:
    method: str = "POST"
    scheme: str = "https"
    authority: str = "reports.example.test"
    path: str = "/v1/reports"
    query: str = "?view=summary"
    content_type: str = "application/json"
    body: bytes = b'{"name":"daily"}'
    digest: str = content_digest(body)
    request_note: str = "edge-a"


def signature_base(message):
    values = (
        message.method, message.scheme, message.authority, message.path,
        message.query, message.content_type, message.digest,
    )
    lines = [f'"{key}": {value}' for key, value in zip(COMPONENTS, values)]
    lines.append(f'"@signature-params": {PARAMS}')
    return "\n".join(lines).encode("ascii")


def run(openssl, *args, check=True):
    return subprocess.run(
        [openssl, *map(str, args)], capture_output=True, text=True,
        check=check, timeout=8,
    )


def verify(openssl, directory, message, now, accepted):
    base_path = directory / "received.base"
    base_path.write_bytes(signature_base(message))
    result = run(openssl, "pkeyutl", "-verify", "-pubin", "-rawin",
                 "-inkey", directory / "public.pem", "-in", base_path,
                 "-sigfile", directory / "signature.bin", check=False)
    if result.returncode != 0:
        return "signature-invalid"
    if not compare_digest(content_digest(message.body), message.digest):
        return "content-digest-mismatch"
    if not CREATED <= now < EXPIRES:
        return "outside-lab-time-window"
    nonce_scope = (KEY_ID, NONCE)
    if nonce_scope in accepted:
        return "duplicate-nonce"
    accepted.add(nonce_scope)
    return "lab-accepted"


def main():
    openssl = shutil.which("openssl")
    if not openssl:
        raise SystemExit("OpenSSL with Ed25519 support is required on PATH.")
    print(run(openssl, "version").stdout.strip())
    original = Message()
    changed = b'{"name":"weekly"}'
    with TemporaryDirectory(prefix="http-msg-signature-") as tmp:
        directory = Path(tmp)
        private = directory / "private.pem"
        public = directory / "public.pem"
        base_path = directory / "signed.base"
        signature = directory / "signature.bin"
        run(openssl, "genpkey", "-algorithm", "ED25519", "-out", private)
        run(openssl, "pkey", "-in", private, "-pubout", "-out", public)
        base_path.write_bytes(signature_base(original))
        run(openssl, "pkeyutl", "-sign", "-rawin", "-inkey", private,
            "-in", base_path, "-out", signature)
        print("Signature-Input: lab=" + PARAMS)
        print("Signature: lab=:" + b64encode(signature.read_bytes()).decode("ascii") + ":")
        print(base_path.read_text(encoding="ascii"))
        cases = [
            ("original", original, CREATED + 1, set(), "lab-accepted"),
            ("path changed", replace(original, path="/v2/reports"), CREATED + 1,
             set(), "signature-invalid"),
            ("authority changed", replace(original, authority="other.example.test"),
             CREATED + 1, set(), "signature-invalid"),
            ("content type changed", replace(original, content_type="text/plain"),
             CREATED + 1, set(), "signature-invalid"),
            ("unsigned note changed", replace(original, request_note="edge-b"), CREATED + 1,
             set(), "lab-accepted"),
            ("body only changed", replace(original, body=changed), CREATED + 1,
             set(), "content-digest-mismatch"),
            ("body and digest changed", replace(original, body=changed, digest=content_digest(changed)),
             CREATED + 1, set(), "signature-invalid"),
            ("expired intact message", original, EXPIRES + 1, set(), "outside-lab-time-window"),
        ]
        for name, message, now, scope, expected in cases:
            observed = verify(openssl, directory, message, now, scope)
            if observed != expected:
                raise RuntimeError(f"{name}: expected {expected}, got {observed}")
            print(f"PASS {name}: {observed}")

        accepted = set()
        first = verify(openssl, directory, original, CREATED + 1, accepted)
        again = verify(openssl, directory, original, CREATED + 1, accepted)
        if (first, again) != ("lab-accepted", "duplicate-nonce"):
            raise RuntimeError(f"unexpected replay control outcomes: {(first, again)}")
        print(f"PASS repeat in same scope: {again}")
        print("9 controls passed.")


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        raise SystemExit(error.stderr.strip() or str(error)) from error
