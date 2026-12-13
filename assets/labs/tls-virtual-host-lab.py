#!/usr/bin/env python3
"""Exercise TLS identity checks, SNI routing and a toy HTTP host check in memory."""

from pathlib import Path
import ssl
import subprocess
from tempfile import TemporaryDirectory


def openssl(directory, *args):
    subprocess.run(
        ["openssl", *args],
        cwd=directory,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        timeout=10,
        check=True,
    )


def contexts(directory):
    openssl(
        directory, "req", "-x509", "-newkey", "ec",
        "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2",
        "-subj", "/CN=Virtual host training CA",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign",
        "-out", "ca.pem", "-keyout", "ca.key",
    )
    root = Path(directory)
    descriptions = [
        ("default", "fallback.example.test", "DNS:fallback.example.test,IP:127.0.0.1"),
        ("portal", "unused.example.test", "DNS:portal.example.test"),
        ("wildcard", "unused.example.test", "DNS:*.svc.example.test"),
        ("legacy", "legacy.example.test", None),
    ]
    servers = {}
    for serial, (label, common_name, san) in enumerate(descriptions, 2):
        openssl(
            directory, "req", "-new", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-subj", f"/CN={common_name}", "-out", "request.pem", "-keyout", "leaf.key",
        )
        extensions = "basicConstraints=critical,CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n"
        if san:
            extensions += f"subjectAltName={san}\n"
        (root / "extensions.cnf").write_text(extensions, encoding="ascii")
        openssl(
            directory, "x509", "-req", "-in", "request.pem",
            "-CA", "ca.pem", "-CAkey", "ca.key", "-set_serial", str(serial),
            "-days", "1", "-extfile", "extensions.cnf", "-out", "leaf.pem",
        )
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(root / "leaf.pem", root / "leaf.key")
        server.minimum_version = ssl.TLSVersion.TLSv1_3
        servers[label] = server

    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.load_verify_locations(root / "ca.pem")
    client.minimum_version = ssl.TLSVersion.TLSv1_3
    client.hostname_checks_common_name = False
    return client, servers


def transfer(source, destination):
    data = source.read()
    if data:
        destination.write(data)


def handshake(client, server, client_in, client_out, server_in, server_out):
    pending = [True, True]
    peers = [(client, client_out, server_in), (server, server_out, client_in)]
    for _ in range(20):
        for side, (peer, outgoing, remote) in enumerate(peers):
            if pending[side]:
                try:
                    peer.do_handshake()
                    pending[side] = False
                except ssl.SSLWantReadError:
                    pass
            transfer(outgoing, remote)
        if not any(pending):
            return
    raise RuntimeError("TLS handshake did not finish")


def run_case(client_context, server_contexts, reference, authority):
    observed = []

    def select(ssl_object, name, _context):
        route = "default"
        if name == "portal.example.test":
            route = "portal"
        elif name == "legacy.example.test":
            route = "legacy"
        elif name and name.endswith(".svc.example.test"):
            route = "wildcard"
        observed.append((name, route))
        ssl_object.context = server_contexts[route]

    default = server_contexts["default"]
    default.sni_callback = select
    client_in, client_out, server_in, server_out = (ssl.MemoryBIO() for _ in range(4))
    client = client_context.wrap_bio(client_in, client_out, server_hostname=reference)
    server = default.wrap_bio(server_in, server_out, server_side=True)
    try:
        handshake(client, server, client_in, client_out, server_in, server_out)
    except ssl.SSLCertVerificationError as exc:
        print(f"  certificate diagnostic: {exc.verify_message}")
        return (*observed[0], "certificate rejected")

    request = f"GET / HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode("ascii")
    client.write(request)
    transfer(client_out, server_in)
    host_header = server.read(4096).split(b"\r\n")[1]
    expected = f"Host: {reference}".encode("ascii")
    # This is a fixed teaching policy, not a general HTTP parser or router.
    status = b"200 OK" if host_header == expected else b"421 Misdirected Request"
    server.write(b"HTTP/1.1 " + status + b"\r\nContent-Length: 0\r\n\r\n")
    transfer(server_out, client_in)
    response = client.read(4096).split(b"\r\n")[0].decode("ascii")
    return (*observed[0], response)


def main():
    cases = [
        ("portal.example.test", "portal.example.test", ("portal.example.test", "portal", "HTTP/1.1 200 OK")),
        ("portal.example.test", "other.example.test", ("portal.example.test", "portal", "HTTP/1.1 421 Misdirected Request")),
        ("typo.example.test", "typo.example.test", ("typo.example.test", "default", "certificate rejected")),
        ("one.svc.example.test", "one.svc.example.test", ("one.svc.example.test", "wildcard", "HTTP/1.1 200 OK")),
        ("two.one.svc.example.test", "two.one.svc.example.test", ("two.one.svc.example.test", "wildcard", "certificate rejected")),
        ("127.0.0.1", "127.0.0.1", (None, "default", "HTTP/1.1 200 OK")),
        ("legacy.example.test", "legacy.example.test", ("legacy.example.test", "legacy", "certificate rejected")),
    ]
    if not ssl.HAS_NEVER_CHECK_COMMON_NAME:
        raise SystemExit("This lab requires working SAN-only verification support.")
    with TemporaryDirectory() as directory:
        client, servers = contexts(directory)
        for reference, authority, expected in cases:
            actual = run_case(client, servers, reference, authority)
            print(f"{reference} / Host={authority}: {actual}")
            if actual != expected:
                raise SystemExit(f"Expected {expected}, got {actual}")
    print("PASS: 7 TLS/HTTP controls")


if __name__ == "__main__":
    main()
