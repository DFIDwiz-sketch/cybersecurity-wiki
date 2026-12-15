#!/usr/bin/env python3
"""Exercise genuine TLS 1.3 post-handshake authentication with in-memory I/O."""
from dataclasses import dataclass
from pathlib import Path
import ssl
import subprocess
from tempfile import TemporaryDirectory


def openssl(root, *args):
    call = subprocess.run(["openssl", *args], cwd=root, capture_output=True, text=True)
    if call.returncode:
        raise RuntimeError(call.stderr.strip())


def certificates(root):
    openssl(root, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
            "-subj", "/CN=Temporary PHA Root", "-keyout", "ca.key", "-out", "ca.pem",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    for name, purpose in (("server", "serverAuth"), ("client", "clientAuth")):
        openssl(root, "req", "-new", "-newkey", "rsa:2048", "-nodes",
                "-subj", f"/CN={name}.example.test", "-keyout", f"{name}.key",
                "-out", f"{name}.csr")
        extension_file = root / f"{name}.ext"
        extension_file.write_text(f"basicConstraints=critical,CA:FALSE\n"
                                  f"extendedKeyUsage={purpose}\n"
                                  f"subjectAltName=DNS:{name}.example.test\n")
        openssl(root, "x509", "-req", "-in", f"{name}.csr", "-CA", "ca.pem", "-CAkey",
                "ca.key", "-CAcreateserial", "-days", "2", "-out", f"{name}.pem",
                "-extfile", extension_file.name)
    openssl(root, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
            "-subj", "/CN=Untrusted Test Client", "-keyout", "other.key", "-out",
            "other.pem", "-addext", "extendedKeyUsage=clientAuth")


@dataclass
class Endpoint:
    connection: ssl.SSLObject
    incoming: ssl.MemoryBIO
    outgoing: ssl.MemoryBIO

    def transfer_to(self, peer):
        pending = self.outgoing.read()
        if pending:
            peer.incoming.write(pending)


def endpoint(context, server=False):
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    name = None if server else "server.example.test"
    return Endpoint(context.wrap_bio(incoming, outgoing, server_side=server,
                                     server_hostname=name), incoming, outgoing)


def handshake(client, server):
    done = set()
    for _ in range(12):
        for label, current, peer in (("client", client, server), ("server", server, client)):
            if label not in done:
                try:
                    current.connection.do_handshake()
                except ssl.SSLWantReadError:
                    pass
                else:
                    done.add(label)
            current.transfer_to(peer)
        if len(done) == 2:
            return
    raise RuntimeError("initial handshake did not finish")


def run_case(root, offers, identity, required):
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    client_ctx = ssl.create_default_context(cafile=str(root / "ca.pem"))
    for ctx in (client_ctx, server_ctx):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3

    server_ctx.load_cert_chain(root / "server.pem", root / "server.key")
    server_ctx.load_verify_locations(root / "ca.pem")
    server_ctx.verify_mode = ssl.CERT_REQUIRED if required else ssl.CERT_OPTIONAL
    server_ctx.post_handshake_auth = True
    client_ctx.post_handshake_auth = offers
    if identity:
        client_ctx.load_cert_chain(root / f"{identity}.pem", root / f"{identity}.key")

    client, server = endpoint(client_ctx), endpoint(server_ctx, server=True)
    handshake(client, server)
    assert server.connection.version() == "TLSv1.3"
    assert server.connection.getpeercert() is None
    try:
        server.connection.verify_client_post_handshake()
    except ssl.SSLError as error:
        if error.reason == "EXTENSION_NOT_RECEIVED":
            return "request-blocked"
        raise

    # Use a marker to drive TLS I/O. Neither marker grants any application access.
    server.connection.write(b"?")
    server.transfer_to(client)
    assert client.connection.read(1) == b"?"
    client.connection.write(b"!")
    client.transfer_to(server)
    try:
        marker = server.connection.read(1)
    except ssl.SSLCertVerificationError:
        return "certificate-rejected"
    except ssl.SSLError as error:
        if error.reason == "PEER_DID_NOT_RETURN_A_CERTIFICATE":
            return "required-certificate-missing"
        raise
    assert marker == b"!"
    certificate = server.connection.getpeercert()
    if certificate is None:
        return "optional-certificate-missing"
    assert ("DNS", "client.example.test") in certificate["subjectAltName"]
    return "client-verified"


def main():
    if not ssl.HAS_TLSv1_3:
        raise SystemExit("This Python ssl build needs TLS 1.3 support.")
    cases = (
        ("trusted", True, "client", True, "client-verified"),
        ("no-offer", False, "client", True, "request-blocked"),
        ("required-empty", True, None, True, "required-certificate-missing"),
        ("optional-empty", True, None, False, "optional-certificate-missing"),
        ("untrusted", True, "other", True, "certificate-rejected"),
    )
    failures = 0
    with TemporaryDirectory() as directory:
        root = Path(directory)
        certificates(root)
        for name, offers, identity, required, expected in cases:
            result = run_case(root, offers, identity, required)
            failures += result != expected
            print(f"{'PASS' if result == expected else 'FAIL'} {name}: {result}")
    print(ssl.OPENSSL_VERSION)
    print(f"{len(cases) - failures}/{len(cases)} cases passed")
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
